"""Clean, operator-first CLI for BetterNode 1.6.18 Stable."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from betternode import EDITION, __version__
from betternode.progress import emit
from betternode.agent import NodeApiService, serve_unix_agent
from betternode.apply import apply_config, rollback_revision, run_probes
from betternode.config import (
    DEFAULT_CONFIG_PATH,
    AddressRole,
    AgentConfig,
    FallbackConfig,
    FirewallConfig,
    KernelConfig,
    NetworkConfig,
    NodeConfig,
    NodeIdentity,
    RemnanodeConfig,
    RemnawaveApiConfig,
    SshConfig,
    dump_toml,
    load_config,
)
from betternode.deploy import build_release_bundle
from betternode.doctor import format_doctor_human, repair_node, run_doctor
from betternode.models import BetterNodeError
from betternode.network import apply_network_policy, probe_ipv6_egress, probe_popular_services, reconcile_ipv4_topology
from betternode.reddit_routing import inspect_reddit_routing, reconcile_reddit_routing
from betternode.remnawave_sync import (
    REQUIRED_REMNAWAVE_SCOPES,
    export_standalone_profile,
    sync_profile_with_panel,
)
from betternode.routing_compiler import compile_xray_config, validate_xray_routing
from betternode.remnanode import safe_update_remnanode
from betternode.shell import CommandRunner, SubprocessRunner
from betternode.ssh import render_ssh_config_snippet
from betternode.state import DEFAULT_STATE_DIR, StateStore, atomic_write_text
from betternode.telemetry import XraySessionTracker, collect_full_metrics
from betternode.youtube_routing import (
    inspect_youtube_routing,
    make_default_apply_routing_fn,
    reconcile_youtube_routing,
)


def _print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _format_status_human(doc: dict, metrics: dict) -> str:
    sess = metrics.get("sessions", {})
    sys_m = metrics.get("system", {})
    cpu = sys_m.get("cpu", {})
    mem = sys_m.get("memory", {})
    ct = sys_m.get("conntrack", {})
    lines = [
        f"BetterNode {doc['version']} · {doc['node_id']} ({doc['fqdn']}) · {doc['overall']}",
        f"  Revision : {doc.get('revision') or 'none'}   Paused: {'YES (manual debug)' if doc.get('paused') else 'no'}",
        f"  Health   : {doc['errors']} error(s), {doc['warnings']} warning(s)",
        f"  CPU/RAM  : CPU {cpu.get('usage_pct', 0)}% (steal {cpu.get('steal_pct', 0)}%) | RAM avail {mem.get('mem_available_pct', 0)}% | Conntrack {ct.get('count', 0)}/{ct.get('max', 0)}",
        f"  Clients  : real_active={sess.get('real_active_users', 0)} | probe_only={sess.get('probe_only_users', 0)} | tcp443={sess.get('tcp_443_established', 0)}",
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="betternode",
        description="BetterNode 1.6.18 — simple, transparent node management.",
    )
    parser.add_argument("--version", action="version", version=f"betternode {__version__} ({EDITION})")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Path to node.toml")
    parser.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="Path to state directory")

    sub = parser.add_subparsers(dest="command", required=False)

    p_status = sub.add_parser("status", help="Compact node health, resources, and active client summary")
    p_status.add_argument("--json", action="store_true")

    p_doctor = sub.add_parser("doctor", help="Full diagnostic check of locale, kernel, SSH, firewall, fallback, and remnanode")
    p_doctor.add_argument("--json", action="store_true")

    p_apply = sub.add_parser("apply", help="Idempotently reconcile node to node.toml")
    p_apply.add_argument("--plan", action="store_true", help="Preview changes without modifying the host")
    p_apply.add_argument("--progress", action="store_true", help="Emit structured progress on stderr during apply")
    p_apply.add_argument("--skip-packages", action="store_true", help="Skip apt package install step")
    p_apply.add_argument("--json", action="store_true")

    p_repair = sub.add_parser("repair", help="Safely restore managed nftables, routing, nginx, and remnanode")
    p_repair.add_argument("--force", action="store_true", help="Run even if paused or degraded")
    p_repair.add_argument("--json", action="store_true")

    p_probe = sub.add_parser("probe", help="Check real external egress IPs, geo, service packet loss, and IPv6 egress")
    p_probe.add_argument("--services", action="store_true", help="Also probe popular services (TikTok/X/Reddit/etc.) for packet loss and directness score")
    p_probe.add_argument("--json", action="store_true")

    p_yt = sub.add_parser("youtube-route", help="Inspect or reconcile YouTube egress routing via Google GeoCheck")
    p_yt.add_argument("--check", action="store_true", help="Run Google GeoCheck now and reconcile YouTube route")
    p_yt.add_argument("--json", action="store_true")

    p_rd = sub.add_parser("reddit-route", help="Inspect or reconcile Reddit egress routing (detour primary, WARP fallback)")
    p_rd.add_argument("--check", action="store_true", help="Run Reddit no-login probe and reconcile route overlay")
    p_rd.add_argument("--json", action="store_true")

    p_comp = sub.add_parser("compile-routing", help="Validate or canonically compile/migrate an Xray JSON config (1.6.17 -> 1.6.18)")
    p_comp.add_argument("input_path", help="Path to input Xray JSON config")
    p_comp.add_argument("--output", default="", help="Optional output path for compiled JSON")
    p_comp.add_argument("--validate-only", action="store_true", help="Only check routing invariants without compiling")
    p_comp.add_argument("--json", action="store_true")

    p_rollback = sub.add_parser("rollback", help="Roll back to a previous applied node.toml revision")
    p_rollback.add_argument("revision", nargs="?", default=None)
    p_rollback.add_argument("--json", action="store_true")

    p_pause = sub.add_parser("pause", help="Pause auto-repair & auto-updates for manual SSH debugging")
    p_pause.add_argument("reason", nargs="?", default="manual debugging")

    sub.add_parser("resume", help="Resume automatic repair & updates after manual debugging")
    sub.add_parser("init", help="Interactive wizard to create /etc/betternode/node.toml")
    sub.add_parser("setup", help="Alias for init")
    sub.add_parser("agent", help="Run optional Unix-socket HTTP API daemon")
    sub.add_parser("apply-network", help="Restore managed policy routing rules/tables (used at boot)")

    p_exp = sub.add_parser("export-profile", help="Export a validated Xray Config Profile JSON for vanilla Remnawave")
    p_exp.add_argument("--output", default="", help="Write JSON to file (defaults to stdout)")

    p_sync = sub.add_parser("sync-profile", help="Sync compiled Xray Config Profile to Remnawave panel via REST API")
    p_sync.add_argument("--dry-run", action="store_true", help="Preview diff without calling PATCH")
    p_sync.add_argument("--json", action="store_true")

    p_rn = sub.add_parser("remnanode-update", help="Prefetch or safely update remnanode with auto-rollback")
    p_rn.add_argument("--prefetch-only", action="store_true")
    p_rn.add_argument("--json", action="store_true")

    p_bundle = sub.add_parser("build-bundle", help="Build a self-contained tar.gz release bundle (zero GitHub PAT)")
    p_bundle.add_argument("--repo-root", default=".")
    p_bundle.add_argument("--output", default=f"dist/betternode-{__version__}-bundle.tar.gz")

    p_sshcfg = sub.add_parser("ssh-config", help="Print Termius/OpenSSH Host snippet for this node")
    p_sshcfg.add_argument("--host", required=True, help="Public IP or hostname")
    p_sshcfg.add_argument("--identity-file", default="~/.ssh/id_ed25519")

    return parser


def main(argv: Sequence[str] | None = None, *, runner: CommandRunner | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cmd_runner = runner or SubprocessRunner()
    config_path = Path(args.config)
    state = StateStore(args.state_dir)

    try:
        if args.command is None:
            from betternode.tui import run_management_menu

            return run_management_menu(config_path, args.state_dir, runner=cmd_runner)

        if args.command in ("init", "setup"):
            from betternode.tui import run_interactive_wizard

            run_interactive_wizard(config_path, args.state_dir, runner=cmd_runner)
            return 0

        if args.command == "build-bundle":
            res = build_release_bundle(Path(args.repo_root).resolve(), Path(args.output).resolve())
            _print_json(res)
            return 0

        if args.command == "compile-routing":
            in_path = Path(args.input_path)
            raw_cfg = json.loads(in_path.read_text(encoding="utf-8"))
            if args.validate_only:
                violations = validate_xray_routing(raw_cfg)
                payload = {"ok": len(violations) == 0, "violations": violations}
                if args.json:
                    _print_json(payload)
                else:
                    if not violations:
                        print(f"[OK] {in_path}: all routing invariants passed")
                    else:
                        for v in violations:
                            print(f"[ERR] {v}")
                return 0 if not violations else 1
            report = compile_xray_config(raw_cfg)
            if args.output:
                Path(args.output).write_text(
                    json.dumps(report.config, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
            if args.json:
                _print_json({"ok": True, **report.to_dict(), "output": args.output or None})
            else:
                print(
                    f"[OK] Compiled {in_path}: slots={report.recognized_slots}, "
                    f"custom_rules={report.preserved_custom_rules}, "
                    f"repaired={len(report.repaired_violations)}"
                )
            return 0

        if args.command == "pause":
            with state.lock():
                info = state.pause(args.reason)
            print(f"Paused auto-repair and auto-updates ({info['reason']}). Run 'betternode resume' when done.")
            return 0

        if args.command == "resume":
            with state.lock():
                existed = state.resume()
            print("Resumed automatic operations." if existed else "Node was not paused.")
            return 0

        cfg = load_config(config_path)

        if args.command == "ssh-config":
            print(render_ssh_config_snippet([(cfg.node.id, args.host, cfg.ssh.port)], identity_file=args.identity_file))
            return 0

        if args.command == "doctor":
            report = run_doctor(cfg, cmd_runner, state)
            if args.json:
                _print_json(report)
            else:
                print(format_doctor_human(report))
            return 0 if report["errors"] == 0 else 1

        if args.command == "status":
            doc = run_doctor(cfg, cmd_runner, state)
            tracker = XraySessionTracker(
                real_user_bytes_threshold=cfg.telemetry.real_user_bytes_threshold,
                probe_bytes_ceiling=cfg.telemetry.probe_bytes_ceiling,
                long_session_min_sec=cfg.telemetry.long_session_min_sec,
            )
            metrics, _ = collect_full_metrics(cfg, cmd_runner, tracker)
            if args.json:
                _print_json({"doctor": doc, "metrics": metrics})
            else:
                print(_format_status_human(doc, metrics))
            return 0 if doc["errors"] == 0 else 1

        if args.command == "apply":
            res = apply_config(cfg, cmd_runner, state, plan_only=args.plan, skip_packages=args.skip_packages,
                               progress=emit if args.progress and not args.plan else None)
            if args.json:
                _print_json(res.to_dict())
            else:
                mode = "PLAN" if args.plan else ("APPLIED" if res.ok else "FAILED")
                print(f"BetterNode {__version__} [{mode}] node={cfg.node.id} rev={res.revision or '-'}")
                for step in res.steps:
                    tag = "CHANGE" if step.changed else "  OK  "
                    print(f"  [{tag}] {step.component}.{step.action}: {step.description}")
                for w in res.warnings:
                    print(f"  [WARN] {w}")
                for e in res.errors:
                    print(f"  [FAIL] {e}")
                if res.reboot_required:
                    print("  [INFO] Reboot required to activate XanMod kernel: sudo systemctl reboot")
            return 0 if res.ok else 1

        if args.command == "repair":
            with state.lock():
                res = repair_node(cfg, cmd_runner, state, force=args.force)
            if args.json:
                _print_json(res)
            else:
                if res.get("skipped"):
                    print(f"[SKIP] {res.get('reason')}")
                else:
                    print(f"[{'OK' if res['ok'] else 'FAIL'}] Actions: {', '.join(res.get('actions', [])) or 'none'}")
                    for err in res.get("errors", []):
                        print(f"  [ERR] {err}")
            return 0 if res["ok"] else 1

        if args.command == "probe":
            res = run_probes(cfg, cmd_runner)
            if getattr(args, "services", False):
                general_v4 = cfg.addresses_for_role("general-egress", family=4)
                res["service_quality"] = probe_popular_services(
                    cmd_runner,
                    source_ip=general_v4[0].ip if general_v4 else None,
                    family=4,
                )
            if cfg.network.ipv6.egress != "disabled":
                v6_addrs = cfg.addresses_for_role("general-egress", family=6)
                res["ipv6_egress"] = probe_ipv6_egress(
                    cmd_runner,
                    source_ip=v6_addrs[0].ip if v6_addrs else None,
                )
            if args.json:
                _print_json(res)
            else:
                print(f"Egress probes for {cfg.node.id} ({cfg.node.fqdn}):")
                for row in res["egress_roles"]:
                    print(
                        f"  {row['role']:<16} expected={row['expected_ip'] or '-':<16} "
                        f"observed={row['observed_ip'] or '-':<16} country={row['country'] or '-':<4} [{row['state']}]"
                    )
                if "service_quality" in res:
                    sq = res["service_quality"]
                    print(
                        f"Service quality: directness_score={sq['directness_score']}/100, "
                        f"avg_packet_loss={sq['avg_packet_loss_pct']}%, "
                        f"degraded={', '.join(sq['degraded_services']) or 'none'}"
                    )
                    for svc in sq["services"]:
                        print(
                            f"  {svc['service']:<12} state={svc['state']:<11} "
                            f"loss={svc['packet_loss_pct']}% http={svc['http_status'] or '-'} "
                            f"lat={svc['avg_latency_ms'] or '-'}ms"
                        )
            return 0

        if args.command == "reddit-route":
            if args.check:
                rd_res = reconcile_reddit_routing(cfg, cmd_runner, state)
                if args.json:
                    _print_json(rd_res)
                else:
                    print(
                        f"Reddit route: {rd_res['route_mode']} -> {rd_res['outbound_tag']} "
                        f"(rebuilt={rd_res['config_rebuilt']})"
                    )
                    for probe in rd_res["probes"]:
                        print(
                            f"  via={probe['via']:<8} status={probe['status']:<23} "
                            f"http={probe['http_code'] or '-'} reason={probe['reason'] or '-'}"
                        )
                    for warn in rd_res["warnings"]:
                        print(f"  [WARN] {warn}")
                return 0
            rd_info = inspect_reddit_routing(state)
            if args.json:
                _print_json(rd_info)
            else:
                st = rd_info["state"]
                print(f"Reddit route: {st.get('route_mode')} -> {st.get('outbound_tag')}")
            return 0

        if args.command == "youtube-route":
            if args.check:
                yt_res = reconcile_youtube_routing(
                    cfg,
                    cmd_runner,
                    state,
                    apply_routing_fn=make_default_apply_routing_fn(cmd_runner, state),
                )
                if args.json:
                    _print_json(yt_res.to_dict())
                else:
                    target = yt_res.selected_ip or yt_res.route_mode
                    print(
                        f"YouTube route: {yt_res.route_mode} (target={target}, "
                        f"changed={yt_res.route_changed}, rebuilt={yt_res.config_rebuilt}, stale={yt_res.stale})"
                    )
                    for probe in yt_res.probes:
                        print(
                            f"  ip={probe.ip:<16} ok={probe.ok} reachable={probe.reachable} "
                            f"google_geo={probe.google_geo or '-'} attempts={probe.attempts}"
                        )
                    for warn in yt_res.warnings:
                        print(f"  [WARN] {warn}")
                    for evt in yt_res.events:
                        print(f"  [EVENT] {evt.event_type}: {evt.reason}")
                return 0

            yt_info = inspect_youtube_routing(state)
            if args.json:
                _print_json(yt_info)
            else:
                st = yt_info["state"]
                target = st.get("selected_ip") or st.get("route_mode")
                print(
                    f"YouTube route: {st.get('route_mode')} (target={target}, "
                    f"geo={st.get('selected_geo') or '-'}, stale={st.get('stale')})"
                )
                print(
                    f"  last_checked={st.get('last_checked_at') or '-'} | "
                    f"last_confirmed={st.get('last_confirmed_at') or '-'}"
                )
                for warn in st.get("warnings", []):
                    print(f"  [WARN] {warn}")
                print(f"  recent_events={len(yt_info.get('events', []))}")
            return 0

        if args.command == "rollback":
            res = rollback_revision(cmd_runner, state, config_path=config_path, target_revision=args.revision)
            if args.json:
                _print_json(res.to_dict())
            else:
                print(f"Rolled back to revision {res.revision} (ok={res.ok})")
            return 0 if res.ok else 1

        if args.command == "remnanode-update":
            outcome = safe_update_remnanode(cfg, cmd_runner, state, prefetch_only=args.prefetch_only)
            if args.json:
                _print_json(outcome.to_dict())
            else:
                print(outcome.message)
            return 0 if (outcome.updated or args.prefetch_only or not outcome.rolled_back) else 1

        if args.command == "agent":
            service = NodeApiService(cfg, cmd_runner, state, config_path=args.config)
            serve_unix_agent(service)
            return 0

        if args.command == "export-profile":
            profile_json = export_standalone_profile(cfg, state)
            rendered = json.dumps(profile_json, indent=2, ensure_ascii=False) + "\n"
            if args.output:
                Path(args.output).write_text(rendered, encoding="utf-8")
                print(f"Exported Xray Config Profile to {args.output}")
            else:
                print(rendered, end="")
            return 0

        if args.command == "sync-profile":
            res = sync_profile_with_panel(cfg, state, dry_run=args.dry_run)
            if args.json:
                _print_json(res)
            else:
                print(
                    f"Profile {res.get('profile_uuid') or '-'}: "
                    f"changed={res.get('changed')} applied={res.get('applied')} "
                    f"skipped={res.get('skipped_reasons') or []}"
                )
            return 0

        if args.command == "apply-network":
            step = apply_network_policy(cfg, cmd_runner, dry_run=False)
            print(step.description)
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except BetterNodeError as exc:
        print(f"[ERROR:{exc.code}] {exc.message}", file=sys.stderr)
        if exc.hint:
            print(f"  Hint: {exc.hint}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
