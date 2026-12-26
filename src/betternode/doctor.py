"""Human-readable node diagnostics (doctor), status formatting, and safe self-healing repair."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import platform
from typing import Any

from betternode import __version__
from betternode.config import NodeConfig
from betternode.fallback import FALLBACK_ROOT, audit_fallback_dir, mtls_certs_present
from betternode.firewall import NFT_RULES_PATH, apply_firewall, verify_synproxy_status
from betternode.models import CheckResult, RebootState, Severity
from betternode.network import (
    apply_network_policy,
    detect_default_interface,
    discover_local_addresses,
    probe_ipv6_egress,
    validate_configured_addresses,
)
from betternode.remnanode import inspect_remnanode
from betternode.shell import CommandRunner
from betternode.ssh import ROOT_AUTHORIZED_KEYS, SSHD_DROPIN_PATH, detect_current_sshd_port
from betternode.state import StateStore
from betternode.system import CONFLICTING_FIREWALL_PACKAGES, is_xanmod_running
from betternode.telemetry import read_system_metrics


def _check_tls_expiry(cert_path: Path, runner: CommandRunner) -> CheckResult:
    if not cert_path.is_file():
        return CheckResult(
            name="tls_certificate",
            category="tls",
            severity=Severity.ERROR,
            summary=f"TLS certificate missing: {cert_path}",
            hint="Issue certificate via HTTP-01 ACME on port 80 or deploy managed TLS cert.",
        )
    res = runner.run(["openssl", "x509", "-in", str(cert_path), "-noout", "-enddate"], check=False, timeout=10)
    if not res.ok or "notAfter=" not in res.stdout:
        return CheckResult(
            name="tls_certificate",
            category="tls",
            severity=Severity.ERROR,
            summary=f"Could not parse TLS certificate expiry at {cert_path}",
            hint="Run: openssl x509 -in " + str(cert_path) + " -noout -text",
        )
    raw_date = res.stdout.strip().split("notAfter=", 1)[1].strip()
    try:
        # OpenSSL format: "Dec 22 12:00:00 2026 GMT"
        exp = datetime.strptime(raw_date, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (exp - datetime.now(timezone.utc)).days
    except ValueError:
        return CheckResult(
            name="tls_certificate",
            category="tls",
            severity=Severity.WARN,
            summary=f"Unrecognized OpenSSL date format: {raw_date}",
        )
    if days_left < 7:
        sev = Severity.ERROR
    elif days_left < 21:
        sev = Severity.WARN
    else:
        sev = Severity.OK
    return CheckResult(
        name="tls_certificate",
        category="tls",
        severity=sev,
        summary=f"TLS certificate valid ({days_left} days remaining)",
        hint="Renew certificate immediately" if sev != Severity.OK else None,
        details={"days_remaining": days_left, "expires_at": exp.isoformat()},
    )


def run_doctor(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    locale_file: Path = Path("/etc/default/locale"),
    inputrc_file: Path = Path("/etc/inputrc"),
    fallback_root: Path = FALLBACK_ROOT,
    sshd_dropin: Path = SSHD_DROPIN_PATH,
    keys_path: Path = ROOT_AUTHORIZED_KEYS,
    nft_path: Path = NFT_RULES_PATH,
    uname_release: str | None = None,
) -> dict[str, Any]:
    """Run all node invariant checks and return structured report (for both humans and Core)."""
    checks: list[CheckResult] = []

    # 1. Manual pause visibility
    pause = state.pause_info()
    if pause:
        checks.append(
            CheckResult(
                name="operator_pause",
                category="state",
                severity=Severity.WARN,
                summary=f"Manual debug pause active since {pause.get('since')} ({pause.get('reason')})",
                hint="Run 'betternode resume' when finished debugging to re-enable auto-repair.",
            )
        )

    # 2. Locale & UTF-8 console hygiene
    loc_ok = locale_file.is_file() and "en_US.UTF-8" in locale_file.read_text(encoding="utf-8", errors="replace")
    inp_ok = inputrc_file.is_file() and "convert-meta off" in inputrc_file.read_text(encoding="utf-8", errors="replace")
    checks.append(
        CheckResult(
            name="utf8_console",
            category="system",
            severity=Severity.OK if (loc_ok and inp_ok) else Severity.WARN,
            summary="en_US.UTF-8 locale and UTF-8 /etc/inputrc active"
            if (loc_ok and inp_ok)
            else "UTF-8 locale or /etc/inputrc incomplete (Cyrillic input may misbehave)",
            hint=None if (loc_ok and inp_ok) else "Run 'betternode apply' to configure locale and inputrc.",
        )
    )

    # 3. Kernel / XanMod FSM
    rel = uname_release if uname_release is not None else platform.release()
    reboot_info = state.get_reboot_state()
    if cfg.kernel.profile == "xanmod":
        if is_xanmod_running(rel):
            checks.append(CheckResult("kernel", "system", Severity.OK, f"XanMod kernel active ({rel})"))
        elif reboot_info.get("state") == RebootState.REBOOT_REQUIRED.value:
            checks.append(
                CheckResult(
                    "kernel",
                    "system",
                    Severity.WARN,
                    f"XanMod installed; reboot pending (current: {rel})",
                    hint="Reboot the VPS when convenient: sudo systemctl reboot",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "kernel",
                    "system",
                    Severity.WARN,
                    f"XanMod requested but running {rel}",
                    hint="Run 'betternode apply' or set kernel.profile = 'default' in node.toml.",
                )
            )
    else:
        checks.append(CheckResult("kernel", "system", Severity.OK, f"Stock kernel active ({rel})"))

    # 4. SSH hardening & port check
    cur_ssh_port = detect_current_sshd_port(sshd_dropin=sshd_dropin)
    keys_exist = keys_path.is_file() and bool(keys_path.read_text(encoding="utf-8", errors="replace").strip())
    ssh_ok = cur_ssh_port == cfg.ssh.port and (not cfg.ssh.disable_password_auth or keys_exist)
    checks.append(
        CheckResult(
            name="ssh_hardening",
            category="security",
            severity=Severity.OK if ssh_ok else Severity.ERROR,
            summary=f"SSH listening on port {cur_ssh_port}, keys_present={keys_exist}"
            if ssh_ok
            else f"SSH drift: expected port {cfg.ssh.port} (found {cur_ssh_port}), keys_present={keys_exist}",
            hint=None if ssh_ok else "Run 'betternode apply' to reconcile SSH keys and port safely.",
        )
    )

    # 5. Firewall (nftables active + no conflicting legacy packages)
    nft_res = runner.run(["nft", "list", "table", "inet", "betternode"], check=False, timeout=10)
    has_forward_guard = "chain forward" in nft_res.stdout if nft_res.ok else False
    fw_ok = nft_res.ok and nft_path.is_file() and (not cfg.firewall.docker_forward_guard or has_forward_guard)
    checks.append(
        CheckResult(
            name="nftables_firewall",
            category="firewall",
            severity=Severity.OK if fw_ok else Severity.ERROR,
            summary="nftables table 'inet betternode' active with Docker forward guard"
            if fw_ok
            else "nftables table 'inet betternode' missing or lacks forward guard",
            hint=None if fw_ok else "Run 'betternode repair' or 'nft list table inet betternode'.",
        )
    )

    conflicts_found: list[str] = []
    for pkg in CONFLICTING_FIREWALL_PACKAGES:
        q = runner.run(["dpkg-query", "-W", "-f=${Status}", pkg], check=False, timeout=5)
        if q.ok and "install ok installed" in q.stdout:
            conflicts_found.append(pkg)
    if conflicts_found:
        checks.append(
            CheckResult(
                name="firewall_pkg_conflicts",
                category="firewall",
                severity=Severity.WARN,
                summary=f"Conflicting legacy firewall package(s) installed: {', '.join(conflicts_found)}",
                hint=f"Remove legacy packages: apt-get purge -y {' '.join(conflicts_found)}",
            )
        )

    # 5b. Active SYNPROXY verification (proves SYNPROXY is not dead weight when enabled)
    if cfg.firewall.synproxy:
        sp = verify_synproxy_status(cfg, runner)
        sp_issues = sp["issues"]
        if sp["active"]:
            hit_pkts = sum(
                int(v.get("packets", 0))
                for k, v in sp["counters"].items()
                if k.startswith("synproxy_hit_")
            )
            checks.append(
                CheckResult(
                    name="synproxy",
                    category="firewall",
                    severity=Severity.OK,
                    summary=f"SYNPROXY active (ipv6={sp['ipv6_enabled']}, hit_packets={hit_pkts})",
                    details=sp,
                )
            )
        else:
            checks.append(
                CheckResult(
                    name="synproxy",
                    category="firewall",
                    severity=Severity.WARN,
                    summary="SYNPROXY enabled in node.toml but inactive: " + "; ".join(sp_issues),
                    hint="Run 'betternode apply' to reconcile sysctl (nf_conntrack_tcp_loose=0) and nftables SYNPROXY rules.",
                    details=sp,
                )
            )

    # 6. Network addresses & IPv6 egress policy
    ip_res = runner.run(["ip", "-j", "addr", "show"], check=False, timeout=10)
    if ip_res.ok and ip_res.stdout.strip():
        try:
            local_addrs = discover_local_addresses(runner)
            mismatches = validate_configured_addresses(cfg, local_addrs)
            checks.append(
                CheckResult(
                    name="network_addresses",
                    category="network",
                    severity=Severity.OK if not mismatches else Severity.ERROR,
                    summary=f"All {len(cfg.network.addresses)} configured IP role(s) present on host"
                    if not mismatches
                    else "; ".join(mismatches),
                    hint=None if not mismatches else "Verify IP assignments in /etc/betternode/node.toml with 'ip -br a'.",
                )
            )
        except Exception as exc:
            checks.append(CheckResult("network_addresses", "network", Severity.WARN, f"Address inspection failed: {exc}"))
    else:
        checks.append(CheckResult("network_addresses", "network", Severity.INFO, "Skipped live NIC check ('ip' unavailable)"))

    if cfg.network.ipv6.egress == "enabled":
        v6_addrs = cfg.addresses_for_role("general-egress", family=6)
        v6_probe = probe_ipv6_egress(runner, source_ip=v6_addrs[0].ip if v6_addrs else None)
        checks.append(
            CheckResult(
                name="ipv6_policy",
                category="network",
                severity=Severity.OK if v6_probe["available"] else Severity.WARN,
                summary=(
                    f"IPv6 egress active ({v6_probe['observed_ip']} via {v6_probe['interface']}, {v6_probe['latency_ms']} ms)"
                    if v6_probe["available"]
                    else f"IPv6 egress enabled in config but host cannot reach IPv6 internet: {v6_probe['error']}"
                ),
                hint=None if v6_probe["available"] else "Verify provider IPv6 gateway or set network.ipv6.egress = 'disabled'.",
                details=v6_probe,
            )
        )
    else:
        checks.append(
            CheckResult(
                name="ipv6_policy",
                category="network",
                severity=Severity.OK,
                summary=f"IPv6 policy: ingress={cfg.network.ipv6.ingress}, egress={cfg.network.ipv6.egress}",
            )
        )

    # 7. Fallback scanner-hygiene audit
    violations = audit_fallback_dir(fallback_root)
    checks.append(
        CheckResult(
            name="fallback_hygiene",
            category="fallback",
            severity=Severity.OK if not violations else Severity.ERROR,
            summary="Fallback static site passed scanner-hygiene check (0 forbidden terms)"
            if not violations
            else "; ".join(violations),
            hint=None if not violations else "Run 'betternode apply' to regenerate clean static fallback files.",
        )
    )

    # 8. TLS cert expiry
    cert_path, _ = cfg.effective_tls_paths()
    checks.append(_check_tls_expiry(Path(cert_path), runner))

    # 8b. Node API mTLS certs check (if agent enabled)
    if cfg.agent.enabled:
        mtls_ok = mtls_certs_present(cfg)
        checks.append(
            CheckResult(
                name="core_api_mtls",
                category="security",
                severity=Severity.OK if mtls_ok else Severity.WARN,
                summary="Core API mTLS certificates provisioned"
                if mtls_ok
                else "Core API mTLS certs missing (nginx :9443 listener deferred until Core enrolls node)",
                hint=None if mtls_ok else f"Provision {cfg.agent.mtls_ca_cert}, node.crt, node.key via Monitoring Core.",
            )
        )

    # 9. RemnaNode container status
    rn = inspect_remnanode(runner)
    rn_ok = bool(rn.get("exists") and rn.get("running"))
    checks.append(
        CheckResult(
            name="remnanode",
            category="transport",
            severity=Severity.OK if rn_ok else Severity.ERROR,
            summary=f"remnanode running ({rn.get('image_ref')}, restarts={rn.get('restart_count', 0)})"
            if rn_ok
            else "remnanode container is not running",
            hint=None if rn_ok else "Inspect logs: docker logs --tail 50 remnanode",
            details=rn,
        )
    )

    # 10. System resource thresholds
    sys_m, _ = read_system_metrics()
    mem_avail_pct = float(sys_m.get("memory", {}).get("mem_available_pct", 100.0))
    ct_pct = float(sys_m.get("conntrack", {}).get("used_pct", 0.0))
    disk_pct = float(sys_m.get("disk_root_used_pct", 0.0))
    res_issues: list[str] = []
    res_sev = Severity.OK
    if mem_avail_pct < 10.0:
        res_issues.append(f"MemAvailable critical ({mem_avail_pct}%)")
        res_sev = Severity.ERROR
    elif mem_avail_pct < 20.0:
        res_issues.append(f"MemAvailable low ({mem_avail_pct}%)")
        res_sev = Severity.WARN
    if ct_pct > 80.0:
        res_issues.append(f"conntrack critical ({ct_pct}%)")
        res_sev = Severity.ERROR
    elif ct_pct > 60.0:
        res_issues.append(f"conntrack elevated ({ct_pct}%)")
        if res_sev == Severity.OK:
            res_sev = Severity.WARN
    if disk_pct > 90.0:
        res_issues.append(f"disk critical ({disk_pct}%)")
        res_sev = Severity.ERROR
    elif disk_pct > 75.0:
        res_issues.append(f"disk high ({disk_pct}%)")
        if res_sev == Severity.OK:
            res_sev = Severity.WARN
    checks.append(
        CheckResult(
            name="host_resources",
            category="resources",
            severity=res_sev,
            summary="Host resources within healthy thresholds" if not res_issues else "; ".join(res_issues),
            details={"mem_available_pct": mem_avail_pct, "conntrack_used_pct": ct_pct, "disk_used_pct": disk_pct},
        )
    )

    error_count = sum(1 for c in checks if c.severity == Severity.ERROR)
    warn_count = sum(1 for c in checks if c.severity == Severity.WARN)
    overall = "ERROR" if error_count else ("WARN" if warn_count else "HEALTHY")

    return {
        "version": __version__,
        "node_id": cfg.node.id,
        "fqdn": cfg.node.fqdn,
        "overall": overall,
        "paused": pause is not None,
        "revision": state.current_revision(),
        "errors": error_count,
        "warnings": warn_count,
        "checks": [c.to_dict() for c in checks],
    }


def repair_node(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Safely restore managed nftables, policy routing, nginx, and remnanode; honors pause mode & backoff."""
    if state.is_paused() and not force:
        info = state.pause_info() or {}
        return {
            "ok": True,
            "skipped": True,
            "reason": f"Manual debug pause active ({info.get('reason')}); pass --force or run 'betternode resume'",
            "actions": [],
        }

    repair_meta = state.get_repair_state()
    if repair_meta.get("degraded") and not force:
        return {
            "ok": False,
            "skipped": True,
            "reason": "Auto-repair paused after 3 consecutive failures (DEGRADED). Inspect 'betternode doctor' and run 'betternode repair --force'.",
            "actions": [],
        }

    actions: list[str] = []
    errors: list[str] = []

    try:
        iface = cfg.network.interface
        if iface == "auto":
            iface = detect_default_interface(runner, family=4) or "eth0"
        apply_network_policy(cfg, runner, dry_run=False)
        actions.append(f"reconciled policy routing on {iface}")

        apply_firewall(cfg, runner, egress_interface=iface, dry_run=False)
        actions.append("reconciled nftables firewall")

        nginx_check = runner.run(["systemctl", "is-active", "nginx"], check=False, timeout=10)
        if not nginx_check.ok:
            runner.run(["nginx", "-t"], check=True, timeout=15)
            runner.run(["systemctl", "restart", "nginx"], check=True, timeout=20)
            actions.append("restarted nginx")

        rn = inspect_remnanode(runner)
        if not rn.get("running"):
            compose = Path(cfg.remnanode.compose_dir) / "docker-compose.yml"
            if compose.is_file():
                runner.run(
                    [
                        "docker",
                        "compose",
                        "--env-file",
                        str(cfg.remnanode.secret_key_file),
                        "-f",
                        str(compose),
                        "up",
                        "-d",
                        "--no-build",
                    ],
                    check=True,
                    timeout=120,
                )
                actions.append("started remnanode container")
            else:
                errors.append(f"remnanode compose file missing: {compose}")
    except Exception as exc:
        errors.append(str(exc))

    ok = not errors
    rec = state.record_repair_attempt(ok=ok, summary="; ".join(actions) if ok else "; ".join(errors))
    return {
        "ok": ok,
        "skipped": False,
        "actions": actions,
        "errors": errors,
        "repair_state": rec,
    }


def format_doctor_human(report: dict[str, Any]) -> str:
    """Render concise, operator-friendly doctor table for SSH/Termius terminals."""
    badges = {
        "ok": "[ OK ]",
        "warn": "[WARN]",
        "error": "[FAIL]",
        "info": "[INFO]",
        "skipped": "[SKIP]",
    }
    lines = [
        f"BetterNode {report['version']} · {report['node_id']} ({report['fqdn']}) · {report['overall']}",
        f"Revision: {report.get('revision') or 'none'}  |  Paused: {'YES' if report.get('paused') else 'no'}",
        "-" * 74,
    ]
    for chk in report["checks"]:
        badge = badges.get(chk["severity"], "[????]")
        lines.append(f"{badge} {chk['name']:<22} {chk['summary']}")
        if chk.get("hint"):
            lines.append(f"       -> {chk['hint']}")
    lines.append("-" * 74)
    lines.append(f"Summary: {report['errors']} error(s), {report['warnings']} warning(s)")
    return "\n".join(lines)
