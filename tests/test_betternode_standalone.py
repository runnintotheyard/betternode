"""Unit tests for BetterNode standalone features:
- Single-IPv4 <-> Dual-IPv4 topology adaptation (new IP -> ingress, old IP -> egress)
- Egress-first priority for trusted YouTube Google RU routing (egress before ingress)
- Standalone Xray Config Profile export & vanilla Remnawave REST API sync
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from betternode.config import (
    AddressRole,
    AgentConfig,
    NetworkConfig,
    NodeConfig,
    NodeIdentity,
    RemnawaveApiConfig,
)
from betternode.network import reconcile_ipv4_topology
from betternode.remnawave_sync import export_standalone_profile, sync_profile_with_panel
from betternode.routing_compiler import validate_xray_routing
from betternode.shell import CommandResult
from betternode.state import StateStore
from betternode.youtube_routing import (
    GeoCheckOutcome,
    discover_candidate_addresses,
    reconcile_youtube_routing,
)


class _StubRunner:
    def run(self, argv, *, check=False, timeout=30.0, input_text=None, env=None):
        return CommandResult(list(argv), 0, "", "")


class _FakePanel:
    def __init__(self, nodes: list[dict], profile: dict) -> None:
        self._nodes = deepcopy(nodes)
        self._profile = deepcopy(profile)
        self.patches: list[dict] = []

    def list_nodes(self) -> list[dict]:
        return deepcopy(self._nodes)

    def get_config_profile(self, profile_uuid: str) -> dict:
        return deepcopy(self._profile)

    def update_config_profile(self, profile_uuid: str, config: dict) -> dict:
        self.patches.append({"uuid": profile_uuid, "config": deepcopy(config)})
        self._profile["config"] = deepcopy(config)
        return deepcopy(self._profile)


class TestBetterNodeStandalone(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = StateStore(Path(self._tmp.name) / "state")

    def test_single_to_dual_ipv4_puts_new_ip_as_ingress_and_keeps_old_as_egress(self) -> None:
        # Start with 1 IPv4 (198.51.100.10)
        single = reconcile_ipv4_topology((), ["198.51.100.10"])
        self.assertEqual(len(single), 1)
        self.assertEqual(single[0].ip, "198.51.100.10")
        self.assertEqual(set(single[0].roles), {"ingress", "general-egress"})

        # Second IPv4 (198.51.100.20) appears -> MUST become ingress; old stays general-egress
        dual = reconcile_ipv4_topology(single, ["198.51.100.10", "198.51.100.20"])
        by_ip = {a.ip: a.roles for a in dual}
        self.assertEqual(by_ip["198.51.100.20"], ("ingress",))
        self.assertEqual(by_ip["198.51.100.10"], ("general-egress",))

        # Second IPv4 disappears -> cleanly collapses back to single-IPv4 on surviving address
        collapsed = reconcile_ipv4_topology(dual, ["198.51.100.10"])
        self.assertEqual(len(collapsed), 1)
        self.assertEqual(collapsed[0].ip, "198.51.100.10")
        self.assertEqual(set(collapsed[0].roles), {"ingress", "general-egress"})

    def test_youtube_ru_prefers_egress_over_ingress_when_both_are_ru(self) -> None:
        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="de-1", fqdn="de1.example.com", country="DE"),
            network=NetworkConfig(
                addresses=(
                    AddressRole(id="ingress-v4", ip="198.51.100.20", family=4, roles=("ingress",)),
                    AddressRole(id="egress-v4", ip="198.51.100.10", family=4, roles=("general-egress",)),
                )
            ),
            agent=AgentConfig(enabled=False),
        )
        cands = discover_candidate_addresses(cfg, _StubRunner())
        # Egress MUST come before ingress
        self.assertEqual([c.ip for c in cands], ["198.51.100.10", "198.51.100.20"])

        # Both are RU -> picks egress (198.51.100.10)
        res_both = reconcile_youtube_routing(
            cfg,
            _StubRunner(),
            self.state,
            probe_fn=lambda addr: GeoCheckOutcome(
                ip=addr.ip,
                address_id=addr.id,
                family=addr.family,
                ok=True,
                reachable=True,
                google_geo="RU",
                observed_ip=addr.ip,
            ),
            apply_routing_fn=lambda *_: None,
        )
        self.assertEqual(res_both.route_mode, "local_ip")
        self.assertEqual(res_both.selected_ip, "198.51.100.10")

        # Egress loses RU (DE), ingress still RU -> falls back to trusted ingress (198.51.100.20)
        res_fallback = reconcile_youtube_routing(
            cfg,
            _StubRunner(),
            self.state,
            probe_fn=lambda addr: GeoCheckOutcome(
                ip=addr.ip,
                address_id=addr.id,
                family=addr.family,
                ok=True,
                reachable=True,
                google_geo="DE" if addr.ip == "198.51.100.10" else "RU",
                observed_ip=addr.ip,
            ),
            apply_routing_fn=lambda *_: None,
        )
        self.assertEqual(res_fallback.route_mode, "local_ip")
        self.assertEqual(res_fallback.selected_ip, "198.51.100.20")

    def test_export_and_sync_profile_with_vanilla_remnawave(self) -> None:
        cfg = NodeConfig(
            schema_version=1,
            node=NodeIdentity(id="de-1", fqdn="de1.example.com", country="DE"),
            network=NetworkConfig(
                addresses=(
                    AddressRole(id="ingress-v4", ip="198.51.100.20", family=4, roles=("ingress",)),
                    AddressRole(id="egress-v4", ip="198.51.100.10", family=4, roles=("general-egress",)),
                )
            ),
            agent=AgentConfig(enabled=False),
            remnawave_api=RemnawaveApiConfig(
                enabled=True,
                panel_url="https://panel.example.com",
                api_token="test-token",
                config_profile_uuid="prof-1",
            ),
        )
        exported = export_standalone_profile(cfg, self.state)
        self.assertEqual(validate_xray_routing(exported), [])
        # When FQDN is set, inbound MUST configure real TLS + certificates + nginx fallback
        inb = exported["inbounds"][0]
        self.assertEqual(inb["streamSettings"]["security"], "tls")
        self.assertEqual(inb["streamSettings"]["tlsSettings"]["serverName"], "de1.example.com")
        self.assertEqual(
            inb["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"],
            "/var/lib/remnawave/configs/xray/ssl/de1.example.com/fullchain.pem",
        )
        self.assertTrue(inb["settings"]["fallbacks"])
        # General DIRECT outbound must use egress IP, NEVER ingress IP
        client_direct = next(ob for ob in exported["outbounds"] if ob["tag"] == "CLIENT-DIRECT")
        self.assertEqual(client_direct["sendThrough"], "198.51.100.10")

        # Simulate RU YouTube discovery on egress
        reconcile_youtube_routing(
            cfg,
            _StubRunner(),
            self.state,
            probe_fn=lambda addr: GeoCheckOutcome(
                ip=addr.ip,
                address_id=addr.id,
                family=addr.family,
                ok=True,
                reachable=True,
                google_geo="RU",
                observed_ip=addr.ip,
            ),
            apply_routing_fn=lambda *_: None,
        )

        panel = _FakePanel(
            nodes=[{"address": "de1.example.com", "configProfile": {"activeConfigProfileUuid": "prof-1"}}],
            profile={"uuid": "prof-1", "config": exported},
        )
        res1 = sync_profile_with_panel(cfg, self.state, client=panel)
        self.assertTrue(res1["applied"])
        self.assertEqual(len(panel.patches), 1)

        # Second sync is strict no-op (0 extra PATCH calls)
        res2 = sync_profile_with_panel(cfg, self.state, client=panel)
        self.assertFalse(res2["changed"])
        self.assertFalse(res2["applied"])
        self.assertEqual(len(panel.patches), 1)

        # Shared profile (>1 node) is refused safely
        panel._nodes.append({"address": "de2.example.com", "configProfile": {"activeConfigProfileUuid": "prof-1"}})
        res3 = sync_profile_with_panel(cfg, self.state, client=panel)
        self.assertFalse(res3["applied"])
        self.assertIn("shared_profile:2_nodes", res3["skipped_reasons"])


if __name__ == "__main__":
    unittest.main()
