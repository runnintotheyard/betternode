"""Tests for network roles/fwmarks, nftables IPv4+IPv6+Docker guard, and scanner-clean fallback sites."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.config import load_config
from betternode.fallback import (
    SITE_PROFILES,
    audit_fallback_dict,
    render_fallback_files,
    render_nginx_config,
)
from betternode.firewall import parse_nft_counters_json, render_nftables_config
from betternode.models import HealthState, SecurityError
from betternode.network import (
    build_policy_routing_commands,
    parse_ip_addr_json,
    probe_egress_role,
    probe_transfer_matrix,
    render_egress_nft_table,
    validate_configured_addresses,
)
from betternode.shell import CommandResult


REPO_ROOT = Path(__file__).resolve().parents[1]


class SequenceRunner:
    def __init__(self, responses: list[CommandResult]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv, *, check=True, timeout=60.0, input_text=None, env=None, cwd=None):
        self.calls.append(tuple(str(x) for x in argv))
        return self.responses.pop(0)


class TestNetworkFirewallFallback(unittest.TestCase):
    def test_network_roles_policy_routing_and_egress_guard(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cmds = build_policy_routing_commands(cfg, "ens3", "198.51.100.1")
        joined = "\n".join(" ".join(c) for c in cmds)
        self.assertIn("fwmark 1296454481 table 101", joined)
        self.assertIn("src 198.51.100.78 table 101", joined)
        self.assertIn("fwmark 1296454482 table 102", joined)
        self.assertIn("src 198.51.100.74 table 102", joined)
        # Always purges stale priority/table even for unused spotify-egress (table 103)
        self.assertIn("ip -4 rule del priority 10103", joined)
        self.assertIn("ip -4 route flush table 103", joined)

        egress_nft = render_egress_nft_table(cfg, "ens3")
        self.assertIn("meta mark 1296454481 snat ip to 198.51.100.78", egress_nft)
        self.assertIn("meta mark 1296454482 snat ip to 198.51.100.74", egress_nft)
        self.assertIn("ipv6_egress_blocked drop", egress_nft)

        # Address validation against `ip -j addr show`
        sample_ip_json = json.dumps(
            [
                {
                    "ifname": "ens3",
                    "addr_info": [
                        {"family": "inet", "local": "198.51.100.74", "scope": "global"},
                        {"family": "inet", "local": "198.51.100.78", "scope": "global"},
                    ],
                }
            ]
        )
        local = parse_ip_addr_json(sample_ip_json)
        self.assertEqual(validate_configured_addresses(cfg, local), [])

    def test_geocheck_distinguishes_healthy_route_mismatch_and_unknown(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        ai_addr = cfg.addresses_for_role("ai-egress", family=4)[0]

        # Healthy
        r_ok = SequenceRunner(
            [
                CommandResult(("curl",), 0, '{"ip":"198.51.100.74"}', ""),
                CommandResult(("curl",), 0, '{"country":"PL","org":"AS12345 Xytor"}', ""),
            ]
        )
        res_ok = probe_egress_role("ai-egress", ai_addr, "PL", r_ok)
        self.assertEqual(res_ok.state, HealthState.HEALTHY)
        self.assertEqual(res_ok.country, "PL")

        # Route mismatch (.74 went out via .78)
        r_mis = SequenceRunner([CommandResult(("curl",), 0, '{"ip":"198.51.100.78"}', "")])
        res_mis = probe_egress_role("ai-egress", ai_addr, "PL", r_mis)
        self.assertEqual(res_mis.state, HealthState.ROUTE_MISMATCH)

        # Geo API failed -> UNKNOWN (NOT false GEO_MISMATCH!)
        r_unk = SequenceRunner(
            [
                CommandResult(("curl",), 0, '{"ip":"198.51.100.74"}', ""),
                CommandResult(("curl",), 28, "", "timeout"),
            ]
        )
        res_unk = probe_egress_role("ai-egress", ai_addr, "PL", r_unk)
        self.assertEqual(res_unk.state, HealthState.UNKNOWN)

    def test_transfer_matrix_detects_16kb_stall(self) -> None:
        def fake_fetch(url: str, timeout: int) -> bytes:
            size = int(url.rsplit("/", 1)[-1])
            return b"x" * (12600 if size >= 16384 else size)

        report = probe_transfer_matrix("https://probe.example/bytes/{bytes}", fetcher=fake_fetch)
        self.assertEqual(report["status"], HealthState.DEGRADED.value)
        self.assertEqual(report["stalled_at_bytes"], 12600)

    def test_nftables_rules_have_default_drop_docker_guard_and_counters(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        nft = render_nftables_config(cfg, egress_interface="ens3")
        self.assertIn("type filter hook input priority filter; policy drop;", nft)
        self.assertIn("chain forward {", nft)
        self.assertIn("forward_docker_drop drop", nft)
        self.assertIn("scanner_drop_v4 drop", nft)
        self.assertIn("scanner_drop_v6 drop", nft)
        self.assertIn("tcp dport 22220 accept", nft)
        self.assertIn("tcp dport 2222 ip saddr @panel_v4 accept", nft)
        self.assertIn("tcp dport 9443 ip saddr @core_v4 accept", nft)
        self.assertNotIn("synproxy", nft)  # opt-in only

        # Transition ports override opens both 22 and 22220
        nft_trans = render_nftables_config(cfg, ssh_ports_override=[22, 22220])
        self.assertIn("tcp dport { 22, 22220 } accept", nft_trans)

        parsed = parse_nft_counters_json(
            json.dumps(
                {
                    "nftables": [
                        {"counter": {"name": "scanner_drop_v4", "packets": 42, "bytes": 2520}},
                        {"counter": {"name": "input_policy_drop", "packets": 100, "bytes": 6000}},
                    ]
                }
            )
        )
        self.assertEqual(parsed["scanner_drop_v4"]["packets"], 42)

    def test_all_five_fallback_templates_have_zero_forbidden_terms(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        self.assertEqual(len(SITE_PROFILES), 5)
        rendered_indexes: set[str] = set()
        for tpl_key in SITE_PROFILES:
            cfg.fallback.template = tpl_key
            cfg.fallback.site_title = ""
            files = render_fallback_files(cfg)
            self.assertEqual(audit_fallback_dict(files), [], f"Template {tpl_key} leaked forbidden terms!")
            for required in ("index.html", "about.html", "contact.html", "privacy.html", "404.html", "styles.css", "robots.txt", "sitemap.xml", "favicon.svg"):
                self.assertIn(required, files)
            rendered_indexes.add(files["index.html"])
        # All 5 templates are distinct
        self.assertEqual(len(rendered_indexes), 5)

        # Reject custom title with forbidden words
        cfg.fallback.site_title = "BetterNode Cloud Portal"
        with self.assertRaises(SecurityError):
            render_fallback_files(cfg)

    def test_nginx_config_has_http01_fallback_metrics_and_mtls_proxy(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        nginx = render_nginx_config(cfg, include_mtls=True)
        self.assertIn("/.well-known/acme-challenge/", nginx)
        self.assertIn("listen 127.0.0.1:18080;", nginx)
        self.assertIn("listen unix:/run/betternode-fallback/nginx.sock proxy_protocol;", nginx)
        self.assertIn("listen unix:/run/betternode-fallback/nginx-h2.sock proxy_protocol;", nginx)
        self.assertIn("fallback-metrics.log", nginx)
        self.assertIn("listen 9443 ssl;", nginx)
        self.assertIn("ssl_protocols TLSv1.3;", nginx)
        self.assertIn("ssl_verify_client on;", nginx)
        self.assertIn("proxy_pass http://unix:/run/betternode/agent.sock:;", nginx)
        self.assertIn("server_tokens off;", nginx)
        # Without mTLS certs, :9443 block is safely omitted so nginx -t never breaks
        nginx_no_mtls = render_nginx_config(cfg, include_mtls=False)
        self.assertNotIn("listen 9443 ssl;", nginx_no_mtls)

    def test_ensure_nginx_socket_group_adds_nginx_to_www_data(self) -> None:
        from types import SimpleNamespace
        from betternode.fallback import _ensure_nginx_socket_group

        calls: list[list[str]] = []

        class _FakeRunner:
            def run(self, argv, *, check=True, timeout=60, **_kw):
                calls.append(list(argv))
                if argv[:2] == ["id", "-nG"]:
                    return SimpleNamespace(returncode=0, stdout="nginx\n", stderr="")
                if argv[:2] == ["getent", "group"]:
                    return SimpleNamespace(returncode=0, stdout="www-data:x:33:\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

        updated = _ensure_nginx_socket_group(_FakeRunner())  # type: ignore[arg-type]
        self.assertTrue(updated)
        self.assertIn(["usermod", "-aG", "www-data", "nginx"], calls)


if __name__ == "__main__":
    unittest.main()
