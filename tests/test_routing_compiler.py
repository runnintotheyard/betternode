"""Tests for unified Xray routing compiler, 1.6.17->1.6.18 migration, and hard invariants."""

from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.models import ValidationError
from betternode.reddit_routing import REDDIT_ROUTE_DETOUR, build_reddit_service_override
from betternode.routing_compiler import (
    ServiceRouteOverride,
    compile_xray_config,
    validate_xray_routing,
)
from betternode.youtube_routing import ROUTE_MODE_LOCAL, build_youtube_service_override


def _make_legacy_vienna_1617_config() -> dict:
    """Mirrors real 1-6-17 Example Host Vienna where OUT-REDDIT was dead after catch-all."""
    return {
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "ip": ["geoip:private"], "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "port": "22,23,25", "network": "tcp", "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "port": "17,19,123", "network": "udp", "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "protocol": ["bittorrent"], "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "network": "tcp,udp", "domain": ["domain:spotify.com"], "outboundTag": "OUT-SPOTIFY"},
                {"type": "field", "domain": ["domain:youtube.com", "domain:googlevideo.com"], "outboundTag": "OUT-YOUTUBE"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "network": "tcp,udp", "domain": ["domain:gemini.google.com"], "outboundTag": "OUT-AI"},
                {"type": "field", "inboundTag": ["AT-HohlITeU-443"], "network": "tcp,udp", "outboundTag": "CLIENT-DIRECT"},
                # BUG in 1.6.17: OUT-REDDIT placed AFTER catch-all!
                {"type": "field", "domain": ["domain:reddit.com", "domain:redd.it"], "outboundTag": "OUT-REDDIT"},
            ],
        },
        "outbounds": [
            {"tag": "DIRECT", "protocol": "freedom"},
            {"tag": "WARP", "protocol": "socks"},
            {"tag": "BLOCK", "protocol": "blackhole"},
            {"tag": "CLIENT-DIRECT", "protocol": "freedom"},
            {"tag": "OUT-SPOTIFY", "protocol": "vless"},
            {"tag": "OUT-AI", "protocol": "vless"},
            {"tag": "OUT-YOUTUBE", "protocol": "vless"},
            {"tag": "OUT-REDDIT", "protocol": "vless"},
        ],
    }


def _make_legacy_warsaw_1617_config() -> dict:
    """Mirrors real 1-6-17 Example Node Warsaw where OUT-AI was after IPv6 ::/0 catch-all."""
    return {
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "ip": ["geoip:private"], "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "protocol": ["bittorrent"], "outboundTag": "BLOCK"},
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "domain": ["domain:spotify.com"], "outboundTag": "OUT-SPOTIFY"},
                {"type": "field", "domain": ["domain:youtube.com"], "outboundTag": "OUT-YOUTUBE"},
                {"type": "field", "domain": ["domain:reddit.com"], "outboundTag": "OUT-REDDIT"},
                # Custom operator rule that must be preserved in Tier 3 before catch-alls
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "domain": ["domain:custom-corp.example"], "outboundTag": "DIRECT"},
                # BUG in 1.6.17: IPv6 ::/0 catch-all placed BEFORE OUT-AI!
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "network": "tcp,udp", "ip": ["::/0"], "outboundTag": "CLIENT-DIRECT-V6"},
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "network": "tcp,udp", "domain": ["domain:gemini.google.com"], "outboundTag": "OUT-AI"},
                {"type": "field", "inboundTag": ["PL-IlliaKravtsov-443"], "network": "tcp,udp", "outboundTag": "DIRECT-179.253.179.78"},
            ],
        },
        "outbounds": [
            {"tag": "DIRECT", "protocol": "freedom"},
            {"tag": "BLOCK", "protocol": "blackhole"},
            {"tag": "DIRECT-179.253.179.78", "protocol": "freedom", "sendThrough": "179.253.179.78"},
            {"tag": "OUT-SPOTIFY", "protocol": "vless"},
            {"tag": "CLIENT-DIRECT-V6", "protocol": "freedom"},
            {"tag": "OUT-AI", "protocol": "freedom", "sendThrough": "179.253.179.74"},
            {"tag": "OUT-YOUTUBE", "protocol": "vless"},
            {"tag": "OUT-REDDIT", "protocol": "vless"},
        ],
    }


class TestRoutingCompiler(unittest.TestCase):
    def test_detects_and_repairs_dead_reddit_rule_from_1617_vienna(self) -> None:
        raw = _make_legacy_vienna_1617_config()
        pre = validate_xray_routing(raw)
        self.assertTrue(any("OUT-REDDIT" in v and "catch-all" in v for v in pre))

        report = compile_xray_config(raw)
        self.assertEqual(validate_xray_routing(report.config), [])
        self.assertTrue(report.repaired_violations)
        self.assertEqual(
            report.recognized_slots,
            {
                "spotify": "OUT-SPOTIFY",
                "ai": "OUT-AI",
                "youtube": "OUT-YOUTUBE",
                "reddit": "OUT-REDDIT",
            },
        )
        rules = report.config["routing"]["rules"]
        tags = [r["outboundTag"] for r in rules]
        # Security blocks first, then spotify -> ai -> youtube -> reddit, then catch-all last
        self.assertEqual(tags[:4], ["BLOCK", "BLOCK", "BLOCK", "BLOCK"])
        self.assertEqual(tags[4:8], ["OUT-SPOTIFY", "OUT-AI", "OUT-YOUTUBE", "OUT-REDDIT"])
        self.assertEqual(tags[-1], "CLIENT-DIRECT")

    def test_repairs_ipv6_catchall_before_ai_and_preserves_custom_rules(self) -> None:
        raw = _make_legacy_warsaw_1617_config()
        pre = validate_xray_routing(raw)
        self.assertTrue(any("OUT-AI" in v and "IPv6 catch-all" in v for v in pre))

        report = compile_xray_config(raw)
        self.assertEqual(validate_xray_routing(report.config), [])
        self.assertEqual(report.preserved_custom_rules, 1)

        rules = report.config["routing"]["rules"]
        tags = [r["outboundTag"] for r in rules]
        self.assertEqual(tags[0:2], ["BLOCK", "BLOCK"])
        self.assertEqual(tags[2:6], ["OUT-SPOTIFY", "OUT-AI", "OUT-YOUTUBE", "OUT-REDDIT"])
        # Custom rule in Tier 3, strictly BEFORE ::/0 and default catch-all
        self.assertEqual(tags[6], "DIRECT")
        self.assertEqual(tags[7], "CLIENT-DIRECT-V6")
        self.assertEqual(tags[8], "DIRECT-179.253.179.78")

    def test_combined_youtube_local_ru_and_reddit_detour_overrides(self) -> None:
        raw = _make_legacy_vienna_1617_config()
        yt_ov = build_youtube_service_override(
            route_mode=ROUTE_MODE_LOCAL,
            selected_ip="198.51.100.74",
            selected_family=4,
        )
        rd_ov = build_reddit_service_override(
            route_mode=REDDIT_ROUTE_DETOUR,
            outbound_tag="OUT-REDDIT",
        )
        report = compile_xray_config(raw, service_overrides=(yt_ov, rd_ov))
        self.assertEqual(validate_xray_routing(report.config), [])
        self.assertEqual(report.recognized_slots["youtube"], "YT-LOCAL-EGRESS")
        self.assertEqual(report.recognized_slots["reddit"], "OUT-REDDIT")

        # YT-LOCAL-EGRESS outbound was automatically added with sendThrough=198.51.100.74
        ob_by_tag = {o["tag"]: o for o in report.config["outbounds"]}
        self.assertIn("YT-LOCAL-EGRESS", ob_by_tag)
        self.assertEqual(ob_by_tag["YT-LOCAL-EGRESS"]["sendThrough"], "198.51.100.74")

        # Reddit rule got expanded domain list and stayed strictly before catch-all
        rules = report.config["routing"]["rules"]
        rd_rule = next(r for r in rules if r["outboundTag"] == "OUT-REDDIT")
        self.assertIn("domain:redditstatic.com", rd_rule["domain"])
        self.assertIn("domain:sendbird.com", rd_rule["domain"])
        self.assertLess(rules.index(rd_rule), len(rules) - 1)

    def test_validator_rejects_dangling_outbound_tag_in_strict_mode(self) -> None:
        raw = copy.deepcopy(_make_legacy_vienna_1617_config())
        bad_ov = ServiceRouteOverride(
            slot="reddit",
            outbound_tag="NON-EXISTENT-OUTBOUND",
            domains=("domain:reddit.com",),
        )
        with self.assertRaises(ValidationError):
            compile_xray_config(raw, service_overrides=(bad_ov,), strict=True)

    def test_domain_block_user_filter_and_multi_inbound_scopes(self) -> None:
        # 1) Domain BLOCK for ads.youtube.com must NOT evict real youtube slot
        # 2) Rule with `user` filter must NOT be misclassified as catch-all
        # 3) Multi-inbound config: catch-all for inbound A must NOT flag inbound B rules as unreachable
        cfg = {
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                    {"type": "field", "inboundTag": ["IN-A"], "domain": ["domain:ads.youtube.com"], "outboundTag": "BLOCK"},
                    {"type": "field", "inboundTag": ["IN-A"], "domain": ["domain:youtube.com"], "outboundTag": "OUT-YOUTUBE"},
                    {"type": "field", "inboundTag": ["IN-A"], "user": ["vip@betternode"], "outboundTag": "DIRECT"},
                    {"type": "field", "inboundTag": ["IN-A"], "network": "tcp,udp", "outboundTag": "DIRECT"},
                    {"type": "field", "inboundTag": ["IN-B"], "domain": ["domain:reddit.com"], "outboundTag": "OUT-REDDIT"},
                    {"type": "field", "inboundTag": ["IN-B"], "network": "tcp,udp", "outboundTag": "DIRECT"},
                ],
            },
            "outbounds": [
                {"tag": "DIRECT", "protocol": "freedom"},
                {"tag": "BLOCK", "protocol": "blackhole"},
                {"tag": "OUT-YOUTUBE", "protocol": "vless"},
                {"tag": "OUT-REDDIT", "protocol": "vless"},
            ],
        }
        self.assertEqual(validate_xray_routing(cfg), [])
        report = compile_xray_config(cfg)
        self.assertEqual(validate_xray_routing(report.config), [])
        self.assertEqual(report.recognized_slots["youtube"], "OUT-YOUTUBE")
        self.assertEqual(report.recognized_slots["reddit"], "OUT-REDDIT")
        # Both domain-BLOCK and user-filtered rule preserved in Tier 3 custom_rules
        self.assertEqual(report.preserved_custom_rules, 2)

    def test_youtube_detour_mode_excludes_googlevideo_media(self) -> None:
        # 2026-12-25 RCA: detour outbound must route YouTube API/UI without googlevideo.com
        # to avoid ~8s RU GGC stall while keeping ad-free playback.
        detour_ov = build_youtube_service_override(route_mode="detour")
        self.assertNotIn("domain:googlevideo.com", detour_ov.domains)
        self.assertNotIn("geosite:youtube", detour_ov.domains)
        self.assertIn("domain:youtubei.googleapis.com", detour_ov.domains)
        self.assertIn("domain:youtube.com", detour_ov.domains)

        local_ov = build_youtube_service_override(route_mode="local_ip", selected_ip="198.51.100.10", selected_family=4)
        self.assertIn("domain:googlevideo.com", local_ov.domains)


if __name__ == "__main__":
    unittest.main()
