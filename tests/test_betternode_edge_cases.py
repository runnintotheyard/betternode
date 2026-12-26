"""Comprehensive edge-case tests for BetterNode standalone backend."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from betternode.config import (
    AddressRole,
    NetworkConfig,
    NodeConfig,
    NodeIdentity,
    RemnawaveApiConfig,
    SshConfig,
    dump_toml,
    parse_config_dict,
)
from betternode.firewall import render_nftables_config
from betternode.preflight import (
    check_domain_dns,
    clean_provider_name,
    detect_node_identity,
    resolve_panel_acl,
)
from betternode.remnawave_sync import (
    RemnawaveApiHttpError,
    export_standalone_profile,
    provision_or_adopt_node,
    render_sync_profile_systemd_units,
    resolve_unique_name,
    sync_profile_with_panel,
)
from betternode.state import StateStore


class _FakePanelFull:
    def __init__(self, nodes=None, profiles=None, secret_key="TEST_SECRET_KEY_123") -> None:
        self.nodes = deepcopy(nodes or [])
        self.profiles = deepcopy(profiles or [])
        self.secret_key = secret_key
        self.created_profiles: list[dict] = []
        self.created_nodes: list[dict] = []
        self.patched_profiles: list[dict] = []

    def list_nodes(self):
        return deepcopy(self.nodes)

    def list_config_profiles(self):
        return deepcopy(self.profiles)

    def get_config_profile(self, uuid):
        return deepcopy(next(p for p in self.profiles if p["uuid"] == uuid))

    def get_secret_key(self):
        return self.secret_key

    def create_config_profile(self, name, config):
        prof = {
            "uuid": f"prof-{len(self.profiles) + 1}",
            "name": name,
            "inbounds": [{"uuid": f"inb-{len(self.profiles) + 1}"}],
            "config": deepcopy(config),
        }
        self.profiles.append(prof)
        self.created_profiles.append(prof)
        return deepcopy(prof)

    def create_node(self, payload):
        node = {"uuid": f"node-{len(self.nodes) + 1}", **deepcopy(payload)}
        self.nodes.append(node)
        self.created_nodes.append(node)
        return deepcopy(node)

    def update_config_profile(self, uuid, config, *, name=None):
        self.patched_profiles.append({"uuid": uuid, "config": deepcopy(config), "name": name})
        for p in self.profiles:
            if p["uuid"] == uuid:
                p["config"] = deepcopy(config)
                if name:
                    p["name"] = name
                return deepcopy(p)
        raise KeyError(uuid)


class TestBetterNodeEdgeCases(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.state = StateStore(self.tmp / "state")

    def test_dns_verification_matrix_all_cases(self) -> None:
        # 1. No domain (pure IP Reality)
        r0 = check_domain_dns("", expected_v4="1.2.3.4")
        self.assertEqual(r0.status, "no_domain")
        self.assertFalse(r0.can_issue_le)

        # 2. Missing A record
        r1 = check_domain_dns("a.example.com", expected_v4="1.2.3.4", resolver=lambda _: ((), ()))
        self.assertEqual(r1.status, "missing_a")
        self.assertFalse(r1.can_issue_le)

        # 3. A record mismatch (points to wrong IPv4)
        r2 = check_domain_dns("a.example.com", expected_v4="1.2.3.4", resolver=lambda _: (("9.9.9.9",), ()))
        self.assertEqual(r2.status, "a_mismatch")
        self.assertFalse(r2.can_issue_le)

        # 4. AAAA exists while server IPv6 is dead/disabled
        r3 = check_domain_dns(
            "a.example.com",
            expected_v4="1.2.3.4",
            expected_v6=None,
            ipv6_egress_ok=False,
            resolver=lambda _: (("1.2.3.4",), ("2a01:db8::1",)),
        )
        self.assertEqual(r3.status, "aaaa_dead_ipv6")
        self.assertFalse(r3.can_issue_le)

        # 5. AAAA exists and IPv6 works, BUT AAAA points to WRONG IPv6
        r4 = check_domain_dns(
            "a.example.com",
            expected_v4="1.2.3.4",
            expected_v6="2a01:db8::1",
            ipv6_egress_ok=True,
            resolver=lambda _: (("1.2.3.4",), ("2a01:db8::999",)),
        )
        self.assertEqual(r4.status, "aaaa_mismatch")
        self.assertFalse(r4.can_issue_le)

        # 6. Both A and AAAA match working server IPs -> OK
        r5 = check_domain_dns(
            "a.example.com",
            expected_v4="1.2.3.4",
            expected_v6="2a01:db8::1",
            ipv6_egress_ok=True,
            resolver=lambda _: (("1.2.3.4",), ("2a01:db8::1",)),
        )
        self.assertEqual(r5.status, "ok")
        self.assertTrue(r5.can_issue_le)

    def test_panel_behind_cloudflare_proxy_is_detected_and_not_added_to_acl(self) -> None:
        res_cf = resolve_panel_acl(
            "https://panel.example.com",
            resolver=lambda _: (("104.21.10.5",), ()),
            header_probe=lambda _: True,
        )
        self.assertTrue(res_cf.behind_cloudflare_proxy)
        self.assertEqual(res_cf.resolved_v4, ())
        self.assertTrue(res_cf.warnings)

        res_direct = resolve_panel_acl(
            "https://panel.example.com",
            resolver=lambda _: (("198.51.100.55",), ()),
            header_probe=lambda _: False,
        )
        self.assertFalse(res_direct.behind_cloudflare_proxy)
        self.assertEqual(res_direct.resolved_v4, ("198.51.100.55",))

    def test_nat_mode_skips_public_snat_and_sendthrough(self) -> None:
        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="oracle-1", fqdn="", country="DE"),
            network=NetworkConfig(
                addresses=(AddressRole(id="nic-v4", ip="10.0.0.5", family=4, roles=("ingress", "general-egress")),),
                nat_mode=True,
            ),
        )
        nft = render_nftables_config(cfg, egress_interface="eth0")
        self.assertNotIn("table inet betternode_egress", nft)
        prof = export_standalone_profile(cfg, self.state)
        cd = next(ob for ob in prof["outbounds"] if ob["tag"] == "CLIENT-DIRECT")
        self.assertNotIn("sendThrough", cd)
        # WARP outbound MUST be present by default
        self.assertTrue(any(ob["tag"] == "WARP" and ob["protocol"] == "socks" for ob in prof["outbounds"]))

    def test_defaults_agent_disabled_warp_enabled_tls_under_etc_and_token_not_in_toml(self) -> None:
        cfg = parse_config_dict({"node": {"id": "de-1", "fqdn": ""}, "ssh": {"disable_password_auth": False}})
        self.assertFalse(cfg.agent.enabled)
        self.assertTrue(cfg.warp.enabled)
        self.assertEqual(cfg.reddit.mode, "auto")
        self.assertEqual(cfg.reddit.warp_outbound_tag, "WARP")
        cert, key = cfg.effective_tls_paths()
        self.assertTrue(cert.startswith("/etc/betternode/tls/"))
        self.assertTrue(key.startswith("/etc/betternode/tls/"))

        # Raw API token must NEVER appear in dump_toml() (prevents leak into revisions/)
        cfg.remnawave_api = RemnawaveApiConfig(
            enabled=True,
            panel_url="https://panel.example.com",
            api_token="SUPER_SECRET_RAW_TOKEN_999",
            api_token_file="/etc/betternode/remnawave.token",
        )
        dumped = dump_toml(cfg)
        self.assertNotIn("SUPER_SECRET_RAW_TOKEN_999", dumped)
        self.assertIn("api_token_file", dumped)

    def test_provision_and_adopt_preserves_existing_inbounds_bit_for_bit(self) -> None:
        secret_file = self.tmp / ".env"
        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="de-1", fqdn="de1.example.com", country="DE"),
            network=NetworkConfig(
                addresses=(AddressRole(id="p1", ip="198.51.100.10", family=4, roles=("ingress", "general-egress")),),
            ),
            remnawave_api=RemnawaveApiConfig(enabled=True, panel_url="https://panel.example.com"),
        )

        # 1) Fresh autopilot provisioning fetches SECRET_KEY, creates profile + node
        panel = _FakePanelFull()
        res = provision_or_adopt_node(cfg, self.state, node_name="DE Hetzner Frankfurt", client=panel, secret_key_path=secret_file)
        self.assertEqual(res["mode"], "created")
        self.assertTrue(res["secret_fetched"])
        self.assertIn("SECRET_KEY=TEST_SECRET_KEY_123", secret_file.read_text(encoding="utf-8"))
        self.assertEqual(len(panel.created_profiles), 1)
        self.assertEqual(len(panel.created_nodes), 1)

        # 2) Adopt existing node with custom Reality inbounds -> inbounds MUST stay bit-for-bit identical
        custom_inbounds = [
            {
                "tag": "REALITY-CUSTOM-TAG",
                "port": 443,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"privateKey": "KEEP_ME_INTACT", "shortIds": ["a1b2c3d4"]},
                },
            }
        ]
        existing_prof = {
            "uuid": "prof-existing",
            "name": "Existing Profile",
            "config": {
                "inbounds": deepcopy(custom_inbounds),
                "outbounds": [
                    {"tag": "DIRECT", "protocol": "freedom"},
                    {"tag": "BLOCK", "protocol": "blackhole"},
                    {"tag": "CLIENT-DIRECT", "protocol": "freedom"},
                ],
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [
                        {"type": "field", "inboundTag": ["REALITY-CUSTOM-TAG"], "network": "tcp,udp", "outboundTag": "CLIENT-DIRECT"},
                        {"type": "field", "ip": ["geoip:private"], "outboundTag": "BLOCK"},
                    ],
                },
            },
        }
        panel2 = _FakePanelFull(
            nodes=[{"uuid": "node-existing", "name": "Old Node", "address": "198.51.100.10", "configProfile": {"activeConfigProfileUuid": "prof-existing"}}],
            profiles=[existing_prof],
        )
        state2 = StateStore(self.tmp / "state2")
        adopted = provision_or_adopt_node(cfg, state2, node_name="Old Node", adopt=True, client=panel2, secret_key_path=secret_file)
        self.assertEqual(adopted["mode"], "adopted")
        self.assertEqual(len(panel2.created_nodes), 0)
        self.assertEqual(len(panel2.created_profiles), 0)
        self.assertEqual(panel2.get_config_profile("prof-existing")["config"]["inbounds"], custom_inbounds)

    def test_geoip_cascade_provider_cleanup_unique_names_and_sync_timer(self) -> None:
        self.assertEqual(clean_provider_name("AS24940 Hetzner Online GmbH"), "Hetzner Online")
        self.assertEqual(resolve_unique_name("DE Hetzner", {"DE Hetzner", "DE Hetzner 2"}), "DE Hetzner 3")

        # First provider fails -> seamlessly falls back to second
        calls = []

        def fake_get(url):
            calls.append(url)
            if "ipinfo" in url:
                raise RuntimeError("429 Too Many Requests")
            return {"query": "198.51.100.77", "countryCode": "NL", "city": "Amsterdam", "org": "AS1234 Example Hosting LLC"}

        ident = detect_node_identity(http_get=fake_get)
        self.assertEqual(ident["country"], "NL")
        self.assertEqual(ident["public_ip"], "198.51.100.77")
        self.assertEqual(len(calls), 2)

        cfg = parse_config_dict({"node": {"id": "nl-1", "fqdn": "nl1.example.com"}, "ssh": {"disable_password_auth": False}})
        units = render_sync_profile_systemd_units(cfg)
        self.assertIn("betternode-sync-profile.timer", units)
        self.assertIn("betternode sync-profile", units["betternode-sync-profile.service"])

    def test_warp_compose_and_plan_only_without_domain_and_nat_create_node_uses_public_ip(self) -> None:
        from betternode.apply import apply_config
        from betternode.shell import CommandResult
        from betternode.warp import apply_warp, render_warp_compose

        class StubRunner:
            def run(self, argv, *, check=False, timeout=30.0, input_text=None, env=None):
                return CommandResult(list(argv), 0, "", "")

        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="nat-1", fqdn="", country="DE", public_ip="198.51.100.88"),
            ssh=SshConfig(disable_password_auth=False),
            network=NetworkConfig(
                addresses=(AddressRole(id="nic", ip="10.0.0.5", family=4, roles=("ingress", "general-egress")),),
                nat_mode=True,
            ),
            remnawave_api=RemnawaveApiConfig(enabled=True, panel_url="https://panel.example.com"),
        )

        # 1. WARP compose binds strictly to loopback 127.0.0.1:40000
        compose = render_warp_compose(cfg)
        self.assertIn("127.0.0.1:40000:1080", compose)
        wstep = apply_warp(cfg, StubRunner(), compose_dir=self.tmp / "warp", dry_run=True)
        self.assertEqual(wstep.component, "warp")

        # 2. plan_only with fqdn="" skips nginx/tls cleanly and includes warp
        plan = apply_config(cfg, StubRunner(), self.state, plan_only=True, skip_packages=True)
        self.assertTrue(plan.ok)
        self.assertFalse(any(s.component == "fallback" for s in plan.steps))
        self.assertTrue(any(s.component == "warp" for s in plan.steps))

        # 3. 1:1 NAT create_node uses public_ip (198.51.100.88), NEVER private 10.0.0.5
        panel = _FakePanelFull()
        prov = provision_or_adopt_node(
            cfg,
            self.state,
            node_name="DE Oracle NAT",
            client=panel,
            secret_key_path=self.tmp / "nat.env",
        )
        self.assertEqual(prov["mode"], "created")
        self.assertEqual(panel.created_nodes[0]["address"], "198.51.100.88")

    def test_ech_generation_and_canonical_v1617_profile_invariants(self) -> None:
        from betternode.ech import ensure_ech_keypair, parse_xray_ech_output
        from betternode.shell import CommandResult

        sample_stdout = (
            "ECH config list: \n"
            "AGj+DQBkAAAgTestConfigListBase64==\n"
            "ECH server keys: \n"
            "ACB8tDJCwBkTestServerKeysBase64==\n"
        )
        cl, sk = parse_xray_ech_output(sample_stdout)
        self.assertEqual(cl, "AGj+DQBkAAAgTestConfigListBase64==")
        self.assertEqual(sk, "ACB8tDJCwBkTestServerKeysBase64==")

        class StubEchRunner:
            def __init__(self) -> None:
                self.calls = 0

            def run(self, argv, *, check=False, timeout=30.0, input_text=None, env=None):
                self.calls += 1
                return CommandResult(list(argv), 0, sample_stdout, "")

        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="nl-1", fqdn="nl1.example.com", country="NL"),
            ssh=SshConfig(disable_password_auth=False),
            network=NetworkConfig(
                addresses=(AddressRole(id="eg", ip="198.51.100.10", family=4, roles=("ingress", "general-egress")),),
            ),
        )
        ech_root = self.tmp / "ech"
        runner = StubEchRunner()
        step1, pair1 = ensure_ech_keypair(cfg, runner, ech_root=ech_root)
        self.assertTrue(step1.changed)
        self.assertIsNotNone(pair1)
        assert pair1 is not None
        self.assertEqual(runner.calls, 1)

        # Second call reuses persisted ECH keypair (no docker run)
        step2, pair2 = ensure_ech_keypair(cfg, runner, ech_root=ech_root)
        self.assertFalse(step2.changed)
        self.assertEqual(runner.calls, 1)
        assert pair2 is not None

        # Canonical v1.6.17 profile checks: ECH, finalmask, single nginx.sock xver=2, 4 Tier-1 BLOCK rules, sockopt.mark
        prof = export_standalone_profile(cfg, self.state, ech_keypair=pair2)
        inb = prof["inbounds"][0]
        self.assertEqual(inb["settings"]["fallbacks"], [{"dest": "/run/betternode-fallback/nginx.sock", "xver": 2}])
        self.assertEqual(inb["streamSettings"]["network"], "raw")
        self.assertEqual(inb["streamSettings"]["finalmask"]["tcp"][0]["type"], "fragment")
        tls = inb["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["alpn"], ["h2", "http/1.1"])
        self.assertEqual(tls["minVersion"], "1.3")
        self.assertEqual(tls["echConfigList"], "AGj+DQBkAAAgTestConfigListBase64==")
        self.assertEqual(tls["echServerKeys"], "ACB8tDJCwBkTestServerKeysBase64==")

        cd = next(ob for ob in prof["outbounds"] if ob["tag"] == "CLIENT-DIRECT")
        self.assertEqual(cd["streamSettings"]["sockopt"]["mark"], 1296454481)

        block_rules = [r for r in prof["routing"]["rules"] if r.get("outboundTag") == "BLOCK"]
        self.assertEqual(len(block_rules), 4)
        self.assertEqual(len(block_rules[0]["ip"]), 8)


if __name__ == "__main__":
    unittest.main()
