"""Tests for native IPv6 egress, SYNPROXY counters/verification, Reddit detour/WARP routing, and GeoCheck service packet loss."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.agent import NodeApiService
from betternode.config import AddressRole, Ipv6Policy, RedditRoutingConfig, dump_toml, load_config, parse_config_dict
from betternode.firewall import render_nftables_config, verify_synproxy_status
from betternode.network import (
    build_policy_routing_commands,
    probe_ipv6_egress,
    probe_popular_services,
    render_egress_nft_table,
)
from betternode.reddit_routing import (
    REDDIT_ROUTE_DETOUR,
    REDDIT_ROUTE_DIRECT,
    REDDIT_ROUTE_WARP,
    RedditProbeResult,
    classify_reddit_response,
    probe_reddit_no_login,
    reconcile_reddit_routing,
    render_reddit_xray_overlay,
)
from betternode.shell import CommandResult
from betternode.state import StateStore
from betternode.system import render_sysctl


REPO_ROOT = Path(__file__).resolve().parents[1]


class QueueRunner:
    def __init__(self, responses: list[CommandResult]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv, *, check=True, timeout=60.0, input_text=None, env=None, cwd=None):
        self.calls.append(tuple(str(x) for x in argv))
        if not self.responses:
            return CommandResult(tuple(str(x) for x in argv), 0, "", "")
        return self.responses.pop(0)


class TestIpv6SynproxyRedditGeocheck(unittest.TestCase):
    def test_ipv6_egress_policy_routing_snat_sysctl_and_probe(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cfg.network.ipv6 = Ipv6Policy(ingress="enabled", egress="enabled", reason="native_v6")
        cfg.network.addresses = cfg.network.addresses + (
            AddressRole(id="public-v6", ip="2001:db8:1::10", family=6, roles=("general-egress", "ingress")),
        )

        cmds = build_policy_routing_commands(cfg, "ens3", "198.51.100.1", gateway_v6="fe80::1")
        joined = "\n".join(" ".join(c) for c in cmds)
        self.assertIn("ip -6 rule add fwmark 1296454481 table 201 priority 10201", joined)
        self.assertIn("ip -6 route replace default via fe80::1 dev ens3 src 2001:db8:1::10 table 201", joined)
        # Unused IPv6 roles still have stale rules purged
        self.assertIn("ip -6 rule del priority 10202", joined)
        self.assertIn("ip -6 route flush table 202", joined)

        egress_nft = render_egress_nft_table(cfg, "ens3")
        self.assertIn("meta nfproto ipv6 meta mark 1296454481 snat ip6 to 2001:db8:1::10", egress_nft)
        self.assertNotIn("ipv6_egress_blocked drop", egress_nft)

        sysctl = render_sysctl(cfg, 2_097_152)
        self.assertIn("net.ipv6.conf.all.disable_ipv6 = 0", sysctl)
        self.assertIn("net.ipv6.conf.default.disable_ipv6 = 0", sysctl)

        # Probe IPv6 egress: working host vs host with no IPv6 default route
        ok_runner = QueueRunner(
            [
                CommandResult(("ip",), 0, '[{"dev":"ens3","gateway":"fe80::1"}]', ""),
                CommandResult(("ip",), 0, '[{"dev":"ens3","gateway":"fe80::1"}]', ""),
                CommandResult(("curl",), 0, '{"ip":"2001:db8:1::10"}', ""),
            ]
        )
        ok_probe = probe_ipv6_egress(ok_runner, source_ip="2001:db8:1::10")
        self.assertTrue(ok_probe["available"])
        self.assertEqual(ok_probe["observed_ip"], "2001:db8:1::10")
        self.assertEqual(ok_probe["gateway_v6"], "fe80::1")

        no_v6_runner = QueueRunner(
            [
                CommandResult(("ip",), 0, "[]", ""),
                CommandResult(("ip",), 0, "[]", ""),
            ]
        )
        no_v6 = probe_ipv6_egress(no_v6_runner)
        self.assertFalse(no_v6["available"])
        self.assertIn("No IPv6 default route", no_v6["error"])

    def test_synproxy_counters_ipv6_parity_and_active_verification(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cfg.firewall.synproxy = True
        cfg.network.ipv6.ingress = "enabled"

        rendered = render_nftables_config(cfg)
        self.assertIn("counter synproxy_raw_v4 {}", rendered)
        self.assertIn("counter synproxy_hit_v4 {}", rendered)
        self.assertIn("counter synproxy_raw_v6 {}", rendered)
        self.assertIn("counter synproxy_hit_v6 {}", rendered)
        self.assertIn("synproxy mss 1460 wscale 7 timestamp sack-perm", rendered)
        self.assertIn("synproxy mss 1440 wscale 7 timestamp sack-perm", rendered)
        self.assertIn("tcp flags & (fin | syn | rst | ack) == syn notrack counter name synproxy_raw_v4", rendered)
        self.assertIn("tcp flags & (fin | syn | rst | ack) == syn notrack counter name synproxy_raw_v6", rendered)

        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)
            (proc / "sys/net/netfilter").mkdir(parents=True)
            (proc / "sys/net/ipv4").mkdir(parents=True)
            (proc / "sys/net/netfilter/nf_conntrack_tcp_loose").write_text("0\n", encoding="utf-8")
            (proc / "sys/net/ipv4/tcp_syncookies").write_text("1\n", encoding="utf-8")
            (proc / "sys/net/ipv4/tcp_timestamps").write_text("1\n", encoding="utf-8")

            nft_json = json.dumps(
                {
                    "nftables": [
                        {"counter": {"name": "synproxy_raw_v4", "packets": 120, "bytes": 7200}},
                        {"counter": {"name": "synproxy_hit_v4", "packets": 118, "bytes": 7080}},
                    ]
                }
            )
            runner = QueueRunner(
                [
                    CommandResult(("nft",), 0, "table inet betternode { chain preraw { notrack } chain input { synproxy } }", ""),
                    CommandResult(("nft",), 0, nft_json, ""),
                ]
            )
            status = verify_synproxy_status(cfg, runner, proc_root=proc)
            self.assertTrue(status["enabled"])
            self.assertTrue(status["active"])
            self.assertTrue(status["processing_traffic"])
            self.assertEqual(status["issues"], [])

            # Bad sysctl (nf_conntrack_tcp_loose=1) must mark SYNPROXY inactive with clear issue
            (proc / "sys/net/netfilter/nf_conntrack_tcp_loose").write_text("1\n", encoding="utf-8")
            runner2 = QueueRunner(
                [
                    CommandResult(("nft",), 0, "table inet betternode { chain preraw { notrack } chain input { synproxy } }", ""),
                    CommandResult(("nft",), 0, nft_json, ""),
                ]
            )
            bad = verify_synproxy_status(cfg, runner2, proc_root=proc)
            self.assertFalse(bad["active"])
            self.assertTrue(any("nf_conntrack_tcp_loose=1" in x for x in bad["issues"]))

    def test_reddit_classification_socks5h_probe_and_detour_over_warp_priority(self) -> None:
        self.assertEqual(classify_reddit_response(200, '{"kind":"Listing","data":{}}')[0], "accessible")
        self.assertEqual(
            classify_reddit_response(403, "Whoa there, pardner! Your request has been blocked due to a network policy.")[0],
            "blocked_login_required",
        )
        self.assertEqual(classify_reddit_response(200, "<html>Please log in to view</html>")[0], "blocked_login_required")
        self.assertEqual(classify_reddit_response(0, "")[0], "error")

        # socks5:// must be upgraded to socks5h:// to prevent origin DNS/POP leaks
        probe_runner = QueueRunner(
            [CommandResult(("curl",), 0, '{"kind":"Listing","data":{}}\n__HTTP_CODE__:200', "")]
        )
        pr = probe_reddit_no_login(probe_runner, via=REDDIT_ROUTE_WARP, proxy_url="socks5://127.0.0.1:40000")
        self.assertTrue(pr.ok)
        self.assertIn("socks5h://127.0.0.1:40000", probe_runner.calls[0])

        # Reconcile: direct blocked -> prefers detour over WARP; second run is idempotent (no rebuild)
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cfg.reddit = RedditRoutingConfig(
            mode="auto",
            detour_outbound_tag="DETOUR-NL",
            warp_outbound_tag="WARP-OUT",
            warp_socks_proxy="127.0.0.1:40000",
        )
        # Verify TOML round-trip preserves [reddit]
        toml_txt = dump_toml(cfg)
        self.assertIn("[reddit]", toml_txt)
        self.assertIn('detour_outbound_tag = "DETOUR-NL"', toml_txt)

        with tempfile.TemporaryDirectory() as td:
            state = StateStore(Path(td) / "state")
            overlay_path = Path(td) / "reddit-xray-routing.json"

            def blocked_probe(runner, *, via=REDDIT_ROUTE_DIRECT, **_kw):
                return RedditProbeResult(via=via, status="blocked_login_required", http_code=403, reason="WAF")

            res1 = reconcile_reddit_routing(cfg, QueueRunner([]), state, overlay_path=overlay_path, probe_fn=blocked_probe)
            self.assertEqual(res1["route_mode"], REDDIT_ROUTE_DETOUR)
            self.assertEqual(res1["outbound_tag"], "DETOUR-NL")
            self.assertTrue(res1["config_rebuilt"])

            # Verify overlay uses AsIs domainStrategy and complete Reddit domain list
            overlay_doc = json.loads(overlay_path.read_text(encoding="utf-8"))
            self.assertEqual(overlay_doc["routing"]["domainStrategy"], "AsIs")
            self.assertIn("domain:redd.it", overlay_doc["routing"]["rules"][0]["domain"])
            self.assertIn("domain:redditstatic.com", overlay_doc["routing"]["rules"][0]["domain"])

            # Second identical run must not rebuild
            res2 = reconcile_reddit_routing(cfg, QueueRunner([]), state, overlay_path=overlay_path, probe_fn=blocked_probe)
            self.assertFalse(res2["config_rebuilt"])

            # Transient error must preserve prior detour route without flapping
            def err_probe(runner, *, via=REDDIT_ROUTE_DIRECT, **_kw):
                return RedditProbeResult(via=via, status="error", http_code=None, reason="timeout")

            res3 = reconcile_reddit_routing(cfg, QueueRunner([]), state, overlay_path=overlay_path, probe_fn=err_probe)
            self.assertEqual(res3["route_mode"], REDDIT_ROUTE_DETOUR)
            self.assertTrue(res3["warnings"])

            # Without detour tag, falls back to WARP (and probes WARP SOCKS5 proxy)
            cfg.reddit.detour_outbound_tag = ""
            res4 = reconcile_reddit_routing(cfg, QueueRunner([]), state, overlay_path=overlay_path, probe_fn=blocked_probe)
            self.assertEqual(res4["route_mode"], REDDIT_ROUTE_WARP)
            self.assertEqual(res4["outbound_tag"], "WARP-OUT")

            # Disabling Reddit routing must remove stale overlay and persist disabled/DIRECT state
            cfg.reddit.mode = "disabled"
            res5 = reconcile_reddit_routing(cfg, QueueRunner([]), state, overlay_path=overlay_path, probe_fn=blocked_probe)
            self.assertTrue(res5["config_rebuilt"])
            self.assertFalse(overlay_path.is_file())
            self.assertEqual(res5["route_mode"], REDDIT_ROUTE_DIRECT)
            self.assertEqual(res5["outbound_tag"], "DIRECT")

    def test_geocheck_popular_services_packet_loss_and_directness_score(self) -> None:
        # 3 services x 2 attempts each:
        # - tiktok: 1 ok, 1 fail => 50% packet loss (degraded, score 50)
        # - reddit: 2x HTTP 403 => 0% loss, blocked (score 25)
        # - youtube: 2x HTTP 200 => 0% loss, healthy (score 100)
        runner = QueueRunner(
            [
                CommandResult(("curl",), 0, "200 0.120", ""),
                CommandResult(("curl",), 28, "", "Connection timed out"),
                CommandResult(("curl",), 0, "403 0.080", ""),
                CommandResult(("curl",), 0, "403 0.090", ""),
                CommandResult(("curl",), 0, "200 0.050", ""),
                CommandResult(("curl",), 0, "200 0.060", ""),
            ]
        )
        svcs = (
            ("tiktok", "https://www.tiktok.com/"),
            ("reddit", "https://www.reddit.com/r/all/.json?limit=1"),
            ("youtube", "https://www.youtube.com/"),
        )
        res = probe_popular_services(
            runner,
            source_ip="198.51.100.78",
            probe_count=2,
            services=svcs,
            max_workers=1,
        )
        by_name = {s["service"]: s for s in res["services"]}
        self.assertEqual(by_name["tiktok"]["state"], "degraded")
        self.assertEqual(by_name["tiktok"]["packet_loss_pct"], 50.0)
        self.assertEqual(by_name["reddit"]["state"], "blocked")
        self.assertTrue(by_name["reddit"]["blocked"])
        self.assertEqual(by_name["youtube"]["state"], "healthy")
        self.assertEqual(by_name["youtube"]["packet_loss_pct"], 0.0)
        self.assertEqual(res["degraded_services"], ["tiktok", "reddit"])
        # Average of (50 + 25 + 100) / 3 = 58.33 -> 58
        self.assertEqual(res["directness_score"], 58)

    def test_agent_endpoints_expose_synproxy_and_reddit_route(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        with tempfile.TemporaryDirectory() as td:
            state = StateStore(Path(td) / "state")
            api = NodeApiService(cfg, QueueRunner([]), state)
            code_sp, body_sp = api.handle_request("GET", "/v1/synproxy")
            self.assertEqual(code_sp, 200)
            self.assertFalse(body_sp["enabled"])

            code_rd, body_rd = api.handle_request("GET", "/v1/reddit-route")
            self.assertEqual(code_rd, 200)
            self.assertEqual(body_rd["state"]["route_mode"], REDDIT_ROUTE_DIRECT)


if __name__ == "__main__":
    unittest.main()
