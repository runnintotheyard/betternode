"""Tests for automatic YouTube egress routing (Google GeoCheck, stickiness, events, stale safety, idempotency)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.agent import NodeApiService
from betternode.apply import _install_systemd_units, apply_config
from betternode.cli import main as cli_main
from betternode.config import AddressRole, load_config
from betternode.models import ValidationError
from betternode.shell import CommandResult
from betternode.state import StateStore
from betternode.youtube_routing import (
    DEFAULT_IP_PROBE_URL_V6,
    ROUTE_MODE_DETOUR,
    ROUTE_MODE_LOCAL,
    CandidateAddress,
    GeoCheckOutcome,
    discover_candidate_addresses,
    inspect_youtube_routing,
    make_default_apply_routing_fn,
    parse_google_geo_response,
    probe_google_geo_for_address,
    reconcile_youtube_routing,
    render_youtube_route_systemd_units,
    validate_youtube_xray_routing,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
IP_A = "198.51.100.74"
IP_B = "198.51.100.78"


class DynamicRunner:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv, *, check=True, timeout=60.0, input_text=None, env=None, cwd=None):
        cmd = tuple(str(x) for x in argv)
        self.calls.append(cmd)
        res = self.handler(cmd, input_text)
        if check and not res.ok:
            raise RuntimeError(f"Command failed: {' '.join(cmd)}")
        return res


def _outcome(
    ip: str,
    *,
    address_id: str | None = None,
    ok: bool = True,
    reachable: bool = True,
    geo: str | None = "DE",
    error: str | None = None,
) -> GeoCheckOutcome:
    return GeoCheckOutcome(
        ip=ip,
        address_id=address_id,
        family=4,
        ok=ok,
        reachable=reachable,
        google_geo=geo,
        observed_ip=ip if reachable else None,
        error=error,
        checked_at="2026-12-23T20:00:00Z",
    )


class TestYoutubeRouting(unittest.TestCase):
    def test_parse_google_geo_and_curl_probe_formats(self) -> None:
        self.assertEqual(parse_google_geo_response('{"INNERTUBE_CONTEXT_GL":"ru"}'), "RU")
        self.assertEqual(parse_google_geo_response('<script>ytcfg.set({"countryCode":"DE"});</script>'), "DE")
        self.assertEqual(parse_google_geo_response("https://consent.youtube.com/m?continue=...&gl=NL"), "NL")
        self.assertEqual(parse_google_geo_response('{"country":"ru"}'), "RU")
        self.assertIsNone(parse_google_geo_response("<html>no country</html>"))

        cand = CandidateAddress(id="public-a", ip=IP_A, family=4, roles=("ingress", "ai-egress"))

        def curl_ru_handler(cmd, _inp):
            if "ipify" in cmd[-1]:
                return CommandResult(cmd, 0, f'{{"ip":"{IP_A}"}}', "")
            return CommandResult(cmd, 0, '<script>"INNERTUBE_CONTEXT_GL":"RU"</script>', "")

        res_ru = probe_google_geo_for_address(cand, DynamicRunner(curl_ru_handler))
        self.assertTrue(res_ru.is_ru_eligible)
        self.assertEqual(res_ru.google_geo, "RU")
        self.assertEqual(res_ru.observed_ip, IP_A)

        # Route mismatch (egress went out via IP_B instead of IP_A) -> reachable=False, NOT eligible
        def curl_mismatch_handler(cmd, _inp):
            return CommandResult(cmd, 0, f'{{"ip":"{IP_B}"}}', "")

        res_mis = probe_google_geo_for_address(cand, DynamicRunner(curl_mismatch_handler))
        self.assertTrue(res_mis.ok)
        self.assertFalse(res_mis.reachable)
        self.assertFalse(res_mis.is_ru_eligible)

    def test_candidate_discovery_prefers_egress_roles_and_falls_back_to_live_nics(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))
        cands = discover_candidate_addresses(cfg, runner)
        self.assertEqual([c.ip for c in cands], [IP_A, IP_B])

        # Fallback to live `ip -j addr show` when node.toml has no configured addresses
        cfg.network.addresses = ()
        live_json = json.dumps(
            [
                {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "scope": "host"}]},
                {
                    "ifname": "ens3",
                    "addr_info": [
                        {"family": "inet", "local": IP_A, "scope": "global"},
                        {"family": "inet6", "local": "fe80::1", "scope": "link"},
                    ],
                },
            ]
        )
        live_runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, live_json, ""))
        live_cands = discover_candidate_addresses(cfg, live_runner)
        self.assertEqual([c.ip for c in live_cands], [IP_A])

    def test_ru_local_vs_detour_fallback(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))

        # Case 1: At least one IP has Google Geo == RU -> route via local_ip
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            res_local = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU" if c.ip == IP_B else "DE"),
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(res_local.route_mode, ROUTE_MODE_LOCAL)
            self.assertEqual(res_local.selected_ip, IP_B)
            self.assertTrue(res_local.config_rebuilt)
            xray_cfg = json.loads(Path(res_local.routing_config_path).read_text(encoding="utf-8"))
            self.assertEqual(xray_cfg["outbound"]["sendThrough"], IP_B)
            self.assertEqual(xray_cfg["routing_rule"]["outboundTag"], "youtube-local")

        # Case 2: No local IP has Google Geo == RU -> detour
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            res_detour = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="PL" if c.ip == IP_A else "DE"),
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(res_detour.route_mode, ROUTE_MODE_DETOUR)
            self.assertIsNone(res_detour.selected_ip)
            xray_cfg = json.loads(Path(res_detour.routing_config_path).read_text(encoding="utf-8"))
            self.assertIsNone(xray_cfg["outbound"])
            self.assertEqual(xray_cfg["routing_rule"]["outboundTag"], ROUTE_MODE_DETOUR)

    def test_stickiness_keeps_active_ru_ip_and_avoids_rebuild(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))
        apply_calls: list[tuple[str, str | None]] = []
        events: list[dict] = []

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            # Initially only IP_B is RU -> selects IP_B
            r1 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU" if c.ip == IP_B else "DE"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=events.append,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(r1.selected_ip, IP_B)
            self.assertEqual(len(apply_calls), 1)

            # Now IP_A ALSO becomes RU (and appears earlier in config), while IP_B stays RU -> stickiness keeps IP_B!
            r2 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=events.append,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(r2.route_mode, ROUTE_MODE_LOCAL)
            self.assertEqual(r2.selected_ip, IP_B)
            self.assertFalse(r2.route_changed)
            self.assertFalse(r2.config_rebuilt)
            self.assertEqual(len(apply_calls), 1)  # Never rebuilt!
            # IP_A geo changed DE -> RU so geo_changed event emitted without rebuilding route config
            self.assertTrue(r2.geo_changed)
            self.assertEqual(events[-1]["event_type"], "geo_changed")

            # Subsequent check with identical geos -> complete no-op (no event, no rebuild)
            r3 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=events.append,
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(r3.route_changed)
            self.assertFalse(r3.geo_changed)
            self.assertFalse(r3.config_rebuilt)
            self.assertEqual(len(apply_calls), 1)
            self.assertEqual(len(events), 1)

    def test_transitions_ru1_to_ru2_to_detour_and_back_with_events(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))
        emitted: list[dict] = []
        apply_calls: list[tuple[str, str | None]] = []

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            # Step 1: Both RU -> selects first (IP_A)
            r1 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=emitted.append,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(r1.selected_ip, IP_A)
            self.assertEqual(len(emitted), 0)

            # Step 2: IP_A changes RU -> DE, IP_B still RU -> switches IP_A -> IP_B
            r2 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="DE" if c.ip == IP_A else "RU"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=emitted.append,
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(r2.route_changed)
            self.assertTrue(r2.config_rebuilt)
            self.assertEqual(r2.selected_ip, IP_B)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(emitted[0]["event_type"], "route_changed")
            self.assertEqual(emitted[0]["old_ip"], IP_A)
            self.assertEqual(emitted[0]["new_ip"], IP_B)
            self.assertEqual(emitted[0]["old_route"], ROUTE_MODE_LOCAL)
            self.assertEqual(emitted[0]["new_route"], ROUTE_MODE_LOCAL)

            # Step 3: IP_B changes RU -> DE -> falls back to detour
            r3 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="DE"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=emitted.append,
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(r3.route_changed)
            self.assertTrue(r3.config_rebuilt)
            self.assertEqual(r3.route_mode, ROUTE_MODE_DETOUR)
            self.assertIsNone(r3.selected_ip)
            self.assertEqual(len(emitted), 2)
            self.assertEqual(emitted[1]["old_route"], ROUTE_MODE_LOCAL)
            self.assertEqual(emitted[1]["old_ip"], IP_B)
            self.assertEqual(emitted[1]["new_route"], ROUTE_MODE_DETOUR)
            self.assertIsNone(emitted[1]["new_ip"])

            # Step 4: IP_A returns to RU -> switches detour -> IP_A
            r4 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU" if c.ip == IP_A else "DE"),
                apply_routing_fn=lambda st, _cfg: apply_calls.append((st.route_mode, st.selected_ip)),
                event_callback=emitted.append,
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(r4.route_changed)
            self.assertEqual(r4.route_mode, ROUTE_MODE_LOCAL)
            self.assertEqual(r4.selected_ip, IP_A)
            self.assertEqual(len(emitted), 3)
            self.assertEqual(emitted[2]["old_route"], ROUTE_MODE_DETOUR)
            self.assertEqual(emitted[2]["new_ip"], IP_A)
            self.assertEqual(len(apply_calls), 4)

    def test_geocheck_retry_backoff_and_error_preserves_route_as_stale_without_rebuild(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            t0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)

            # Confirm IP_A as RU
            r1 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="RU" if c.ip == IP_A else "DE"),
                now=t0,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(r1.selected_ip, IP_A)
            self.assertFalse(r1.stale)

            # Transient error on attempts 1 & 2, succeeds on attempt 3 -> backoff sleeps [1.0, 2.0], not stale!
            attempts_by_ip: dict[str, int] = {}
            sleeps: list[float] = []

            def flaky_probe(c: CandidateAddress) -> GeoCheckOutcome:
                attempts_by_ip[c.ip] = attempts_by_ip.get(c.ip, 0) + 1
                if c.ip == IP_A and attempts_by_ip[c.ip] < 3:
                    return _outcome(c.ip, address_id=c.id, ok=False, reachable=False, geo=None, error="timeout")
                return _outcome(c.ip, address_id=c.id, geo="RU" if c.ip == IP_A else "DE")

            r2 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=flaky_probe,
                max_attempts=3,
                backoff_base_sec=1.0,
                sleep_fn=sleeps.append,
                now=t0 + timedelta(hours=24),
            )
            self.assertEqual(sleeps, [1.0, 2.0])
            self.assertFalse(r2.stale)
            self.assertFalse(r2.config_rebuilt)
            self.assertEqual(r2.selected_ip, IP_A)
            self.assertEqual(r2.probes[0].attempts, 3)

            # Persistent GeoCheck failure across all retries -> NOT treated as country change!
            events: list[dict] = []
            rebuilds: list[str] = []
            r3 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(
                    c.ip,
                    address_id=c.id,
                    ok=False,
                    reachable=False,
                    geo=None,
                    error="dns resolution failed",
                ),
                max_attempts=3,
                backoff_base_sec=0.0,
                sleep_fn=lambda _s: None,
                apply_routing_fn=lambda st, _cfg: rebuilds.append(st.route_mode),
                event_callback=events.append,
                now=t0 + timedelta(hours=48),
            )
            self.assertEqual(r3.route_mode, ROUTE_MODE_LOCAL)
            self.assertEqual(r3.selected_ip, IP_A)  # Preserved!
            self.assertTrue(r3.stale)
            self.assertTrue(r3.warnings)
            self.assertFalse(r3.route_changed)
            self.assertFalse(r3.geo_changed)
            self.assertFalse(r3.config_rebuilt)
            self.assertEqual(events, [])
            self.assertEqual(rebuilds, [])

            # Even without probing, inspect_youtube_routing flags age > 48h as stale
            inspected = inspect_youtube_routing(store, now=t0 + timedelta(hours=80))
            self.assertTrue(inspected["state"]["stale"])
            self.assertEqual(inspected["state"]["selected_ip"], IP_A)

    def test_systemd_timer_apply_cli_and_agent_api_integration(self) -> None:
        units = render_youtube_route_systemd_units()
        self.assertIn("betternode-youtube-route.service", units)
        self.assertIn("betternode-youtube-route.timer", units)
        self.assertIn("OnUnitActiveSec=24h", units["betternode-youtube-route.timer"])
        self.assertIn("RandomizedDelaySec=15m", units["betternode-youtube-route.timer"])
        self.assertIn("TimeoutStartSec=5min", units["betternode-youtube-route.service"])
        self.assertIn("youtube-route --check", units["betternode-youtube-route.service"])

        cfg = load_config(REPO_ROOT / "node.toml.example")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            systemd_dir = tmp_path / "systemd"
            state_dir = tmp_path / "state"
            store = StateStore(state_dir)
            runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))

            step = _install_systemd_units(cfg, runner, systemd_dir=systemd_dir, dry_run=False)
            self.assertTrue(step.changed)
            self.assertTrue((systemd_dir / "betternode-youtube-route.timer").is_file())
            self.assertTrue(
                any(
                    cmd == ("systemctl", "enable", "--now", "betternode-youtube-route.timer")
                    for cmd in runner.calls
                )
            )

            # apply --plan includes youtube_routing step
            plan_res = apply_config(cfg, runner, store, plan_only=True, skip_packages=True)
            self.assertTrue(any(s.component == "youtube_routing" for s in plan_res.steps))

            # CLI youtube-route --check --json & read-only youtube-route --json
            def cli_curl_handler(cmd, _inp):
                if cmd[:2] == ("curl", "-4") and "ipify" in cmd[-1]:
                    iface_idx = cmd.index("--interface") + 1
                    return CommandResult(cmd, 0, f'{{"ip":"{cmd[iface_idx]}"}}', "")
                if cmd[:2] == ("curl", "-4") and "youtube" in cmd[-1]:
                    iface_idx = cmd.index("--interface") + 1
                    gl = "RU" if cmd[iface_idx] == IP_A else "DE"
                    return CommandResult(cmd, 0, f'"INNERTUBE_CONTEXT_GL":"{gl}"', "")
                return CommandResult(cmd, 0, "", "")

            cli_runner = DynamicRunner(cli_curl_handler)
            cfg_path = str(REPO_ROOT / "node.toml.example")
            self.assertEqual(
                cli_main(["--config", cfg_path, "--state-dir", str(state_dir), "youtube-route", "--check", "--json"], runner=cli_runner),
                0,
            )
            self.assertEqual(
                cli_main(["--config", cfg_path, "--state-dir", str(state_dir), "youtube-route", "--json"], runner=cli_runner),
                0,
            )

            # Agent Unix-socket API exposes /v1/youtube-route, /v1/status summary, /v1/geocheck, and /v1/youtube-route/check
            received_events: list[dict] = []
            api = NodeApiService(cfg, cli_runner, store, xray_fetcher=lambda: {}, youtube_event_callback=received_events.append)
            code_yt, yt_payload = api.handle_request("GET", "/v1/youtube-route")
            self.assertEqual(code_yt, 200)
            self.assertEqual(yt_payload["state"]["route_mode"], ROUTE_MODE_LOCAL)
            self.assertEqual(yt_payload["state"]["selected_ip"], IP_A)

            code_st, status_payload = api.handle_request("GET", "/v1/status")
            self.assertEqual(code_st, 200)
            self.assertEqual(status_payload["youtube_routing"]["selected_ip"], IP_A)

            code_geo, geo_payload = api.handle_request("GET", "/v1/geocheck")
            self.assertEqual(code_geo, 200)
            self.assertIn("youtube_routing", geo_payload)

            # Simulate geo flip on IP_A -> DE via POST /v1/youtube-route/check and verify Core callback fires
            def flipped_handler(cmd, _inp):
                if cmd[:2] == ("curl", "-4") and "ipify" in cmd[-1]:
                    iface_idx = cmd.index("--interface") + 1
                    return CommandResult(cmd, 0, f'{{"ip":"{cmd[iface_idx]}"}}', "")
                if cmd[:2] == ("curl", "-4") and "youtube" in cmd[-1]:
                    return CommandResult(cmd, 0, '"INNERTUBE_CONTEXT_GL":"DE"', "")
                return CommandResult(cmd, 0, "", "")

            api.runner = DynamicRunner(flipped_handler)
            code_chk, chk_payload = api.handle_request("POST", "/v1/youtube-route/check")
            self.assertEqual(code_chk, 200)
            self.assertEqual(chk_payload["route_mode"], ROUTE_MODE_DETOUR)
            self.assertTrue(chk_payload["route_changed"])
            self.assertEqual(len(received_events), 1)
            self.assertEqual(received_events[0]["old_ip"], IP_A)
            self.assertEqual(received_events[0]["new_route"], ROUTE_MODE_DETOUR)

    def test_ipv6_candidate_normalization_api6_ipify_and_use_ipv6(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cfg.network.ipv6.egress = "enabled"
        expanded_v6 = "2001:0db8:0000:0000:0000:0000:0000:0010"
        compressed_v6 = "2001:db8::10"
        # Include expanded + compressed duplicate in config to verify ipaddress normalization & dedup
        cfg.network.addresses = (
            AddressRole(id="v6-expanded", ip=expanded_v6, family=6, roles=("general-egress",)),
            AddressRole(id="v6-compressed", ip=compressed_v6, family=6, roles=("ai-egress",)),
        )
        live_json = json.dumps(
            [
                {
                    "ifname": "ens3",
                    "addr_info": [{"family": "inet6", "local": compressed_v6, "scope": "global"}],
                }
            ]
        )

        def v6_handler(cmd, _inp):
            if cmd[:3] == ("ip", "-j", "addr"):
                return CommandResult(cmd, 0, live_json, "")
            if cmd[:2] == ("curl", "-6") and DEFAULT_IP_PROBE_URL_V6 in cmd:
                return CommandResult(cmd, 0, f'{{"ip":"{compressed_v6}"}}', "")
            if cmd[:2] == ("curl", "-6") and "youtube" in cmd[-1]:
                return CommandResult(cmd, 0, '"INNERTUBE_CONTEXT_GL":"RU"', "")
            return CommandResult(cmd, 1, "", "unexpected cmd")

        runner = DynamicRunner(v6_handler)
        cands = discover_candidate_addresses(cfg, runner)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].ip, compressed_v6)
        self.assertEqual(cands[0].family, 6)

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            res = reconcile_youtube_routing(cfg, runner, store, sleep_fn=lambda _s: None)
            self.assertEqual(res.route_mode, ROUTE_MODE_LOCAL)
            self.assertEqual(res.selected_ip, compressed_v6)
            self.assertEqual(res.selected_family, 6)
            self.assertTrue(any(DEFAULT_IP_PROBE_URL_V6 in cmd and "-6" in cmd for cmd in runner.calls))
            xray_cfg = json.loads(Path(res.routing_config_path).read_text(encoding="utf-8"))
            self.assertEqual(xray_cfg["outbound"]["sendThrough"], compressed_v6)
            self.assertEqual(xray_cfg["outbound"]["settings"]["domainStrategy"], "UseIPv6")

    def test_default_apply_routing_fn_validates_detour_and_reload_hook(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            store = StateStore(tmp_path / "state")
            xray_cfg = tmp_path / "xray-config.json"
            xray_cfg.write_text(
                json.dumps({"outbounds": [{"tag": "direct"}, {"tag": "detour"}]}),
                encoding="utf-8",
            )
            runner = DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", ""))
            overlay = tmp_path / "overlay.json"
            apply_fn = make_default_apply_routing_fn(
                runner,
                store,
                overlay_path=overlay,
                detour_tag="detour",
                xray_config_path=xray_cfg,
                reload_cmd=("systemctl", "reload", "remnanode-xray"),
            )

            # All DE -> selects detour, validates tag in xray-config.json, writes overlay, runs reload_cmd
            r1 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="DE"),
                apply_routing_fn=apply_fn,
                routing_config_path=overlay,
                xray_config_path=xray_cfg,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(r1.route_mode, ROUTE_MODE_DETOUR)
            self.assertTrue(r1.config_rebuilt)
            self.assertTrue(overlay.is_file())
            self.assertEqual(
                [c for c in runner.calls if c == ("systemctl", "reload", "remnanode-xray")],
                [("systemctl", "reload", "remnanode-xray")],
            )

            # Second unchanged run -> no-op, reload_cmd NOT invoked again!
            r2 = reconcile_youtube_routing(
                cfg,
                runner,
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="DE"),
                apply_routing_fn=apply_fn,
                routing_config_path=overlay,
                xray_config_path=xray_cfg,
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(r2.config_rebuilt)
            self.assertEqual(
                len([c for c in runner.calls if c == ("systemctl", "reload", "remnanode-xray")]),
                1,
            )

            # Missing detour tag in xray-config.json raises ValidationError
            bad_xray = tmp_path / "bad-xray.json"
            bad_xray.write_text(json.dumps({"outbounds": [{"tag": "direct"}]}), encoding="utf-8")
            with self.assertRaises(ValidationError):
                validate_youtube_xray_routing(overlay.read_text(encoding="utf-8"), xray_config_path=bad_xray)

    def test_dedicated_lock_returns_409_conflict_and_callback_error_is_safe(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        entered = threading.Event()
        release = threading.Event()

        def blocking_curl_handler(cmd, _inp):
            if cmd[:2] == ("curl", "-4") and "ipify" in cmd[-1]:
                entered.set()
                release.wait(timeout=5.0)
                iface_idx = cmd.index("--interface") + 1
                return CommandResult(cmd, 0, f'{{"ip":"{cmd[iface_idx]}"}}', "")
            if cmd[:2] == ("curl", "-4") and "youtube" in cmd[-1]:
                return CommandResult(cmd, 0, '"INNERTUBE_CONTEXT_GL":"RU"', "")
            return CommandResult(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            api = NodeApiService(cfg, DynamicRunner(blocking_curl_handler), store, xray_fetcher=lambda: {})

            # Verify global state.lock() is NOT held while YouTube curl check is running
            state_lock_ok = [False]
            first_result: list[tuple[int, dict]] = []

            def run_first() -> None:
                first_result.append(api.handle_request("POST", "/v1/youtube-route/check"))

            t1 = threading.Thread(target=run_first)
            t1.start()
            self.assertTrue(entered.wait(timeout=3.0))

            with store.lock():
                state_lock_ok[0] = True
            self.assertTrue(state_lock_ok[0])

            # Concurrent POST /v1/youtube-route/check gets 409 Conflict immediately
            code_busy, busy_payload = api.handle_request("POST", "/v1/youtube-route/check")
            self.assertEqual(code_busy, 409)
            self.assertTrue(busy_payload.get("busy"))
            self.assertEqual(busy_payload.get("code"), "YOUTUBE_ROUTING_BUSY")

            release.set()
            t1.join(timeout=5.0)
            self.assertEqual(first_result[0][0], 200)

            # Failing event_callback does not break reconciliation and adds warning
            def broken_callback(_evt: dict) -> None:
                raise RuntimeError("core webhook down")

            res_cb = reconcile_youtube_routing(
                cfg,
                DynamicRunner(lambda cmd, _inp: CommandResult(cmd, 0, "", "")),
                store,
                probe_fn=lambda c: _outcome(c.ip, address_id=c.id, geo="DE"),
                event_callback=broken_callback,
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(res_cb.ok)
            self.assertTrue(res_cb.route_changed)
            self.assertTrue(any("callback failed" in w.lower() for w in res_cb.warnings))


if __name__ == "__main__":
    unittest.main()
