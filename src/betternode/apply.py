"""Transactional apply, plan, rollback, and probe orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from betternode.agent import render_agent_systemd_units
from betternode.config import DEFAULT_CONFIG_PATH, NodeConfig, dump_toml, load_config
from betternode.fallback import apply_fallback_and_nginx, ensure_http01_certificate
from betternode.firewall import apply_firewall
from betternode.models import ApplyResult, PlanStep, StateError
from betternode.network import (
    apply_network_policy,
    detect_default_interface,
    probe_egress_role,
    probe_transfer_matrix,
    render_network_boot_unit,
)
from betternode.remnanode import apply_remnanode, render_update_systemd_units
from betternode.shell import CommandRunner
from betternode.ssh import apply_ssh_hardening
from betternode.state import StateStore, atomic_write_text
from betternode.system import apply_sysctl, ensure_base_packages, ensure_docker, ensure_locale_and_inputrc, reconcile_kernel
from betternode.ech import ensure_ech_keypair
from betternode.progress import Progress, phase
from betternode.remnawave_sync import render_sync_profile_systemd_units
from betternode.warp import apply_warp
from betternode.youtube_routing import apply_youtube_routing_step, render_youtube_route_systemd_units


def _install_systemd_units(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    systemd_dir: Path = Path("/etc/systemd/system"),
    dry_run: bool = False,
) -> PlanStep:
    desired_units: dict[str, str] = {}
    desired_units.update(render_network_boot_unit())
    desired_units.update(render_youtube_route_systemd_units())
    enable_names: list[str] = ["betternode-network.service", "betternode-youtube-route.timer"]
    disable_names: list[str] = []

    agent_units = render_agent_systemd_units()
    if cfg.agent.enabled:
        desired_units.update(agent_units)
        enable_names.extend(["betternode-agent.service", "betternode-repair.timer"])
    else:
        disable_names.extend(["betternode-agent.service", "betternode-repair.timer", "betternode-repair.service"])

    update_units = render_update_systemd_units(cfg)
    if cfg.remnanode.auto_update:
        desired_units.update(update_units)
        enable_names.extend(["betternode-remnanode-prefetch.timer", "betternode-remnanode-update.timer"])
    else:
        disable_names.extend(
            [
                "betternode-remnanode-prefetch.timer",
                "betternode-remnanode-prefetch.service",
                "betternode-remnanode-update.timer",
                "betternode-remnanode-update.service",
            ]
        )

    if cfg.remnawave_api.enabled:
        desired_units.update(render_sync_profile_systemd_units(cfg))
        enable_names.append("betternode-sync-profile.timer")
    else:
        disable_names.extend(["betternode-sync-profile.timer", "betternode-sync-profile.service"])

    if dry_run:
        return PlanStep(
            "systemd",
            "units",
            f"Ensure {len(desired_units)} systemd unit(s)/timer(s) active and disable {len(disable_names)} inactive unit(s)",
            changed=bool(desired_units or disable_names),
        )

    changed = False
    for name, content in desired_units.items():
        target = systemd_dir / name
        if not target.is_file() or target.read_text(encoding="utf-8", errors="replace") != content:
            atomic_write_text(target, content, mode=0o644)
            changed = True

    removed_any = False
    for name in disable_names:
        target = systemd_dir / name
        if target.exists():
            runner.run(["systemctl", "disable", "--now", name], check=False, timeout=20)
            target.unlink(missing_ok=True)
            removed_any = True
            changed = True

    if desired_units or removed_any:
        runner.run(["systemctl", "daemon-reload"], check=True, timeout=20)
        for name in enable_names:
            runner.run(["systemctl", "enable", "--now", name], check=True, timeout=20)

    return PlanStep("systemd", "units", f"Reconciled {len(desired_units)} active systemd unit(s)/timer(s)", changed=changed)


def apply_config(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    plan_only: bool = False,
    skip_packages: bool = False,
    progress: Progress | None = None,
) -> ApplyResult:
    """Idempotently reconcile the node to NodeConfig with preview (--plan) and revision tracking."""
    steps: list[PlanStep] = []
    warnings: list[str] = []
    errors: list[str] = []
    reboot_required = False

    iface = cfg.network.interface
    if iface == "auto":
        with phase(None if plan_only else progress, "interface"):
            iface = detect_default_interface(runner, family=4) or "eth0"

    if plan_only:
        steps.append(ensure_locale_and_inputrc(runner, dry_run=True))
        if not skip_packages:
            steps.append(ensure_base_packages(cfg, runner, dry_run=True))
            steps.append(ensure_docker(runner, dry_run=True))
        steps.append(apply_sysctl(cfg, runner, dry_run=True))
        k_out = reconcile_kernel(cfg, runner, state, dry_run=True)
        steps.append(k_out.step)
        reboot_required = k_out.reboot_required
        if k_out.warning:
            warnings.append(k_out.warning)
        steps.extend(apply_ssh_hardening(cfg, runner, dry_run=True))
        steps.append(apply_network_policy(cfg, runner, dry_run=True))
        steps.append(apply_firewall(cfg, runner, egress_interface=iface, dry_run=True))
        if cfg.node.fqdn:
            steps.extend(apply_fallback_and_nginx(cfg, runner, dry_run=True))
            steps.append(ensure_http01_certificate(cfg, runner, dry_run=True))
            ech_step, _ = ensure_ech_keypair(cfg, runner, dry_run=True)
            steps.append(ech_step)
        steps.append(apply_warp(cfg, runner, dry_run=True))
        steps.append(apply_remnanode(cfg, runner, dry_run=True))
        steps.append(_install_systemd_units(cfg, runner, dry_run=True))
        yt_step, yt_warnings = apply_youtube_routing_step(cfg, runner, state, dry_run=True)
        steps.append(yt_step)
        warnings.extend(yt_warnings)
        return ApplyResult(
            ok=True,
            revision=state.current_revision(),
            steps=steps,
            warnings=warnings,
            reboot_required=reboot_required,
        )

    with state.lock():
        try:
            with phase(progress, "locale"):
                steps.append(ensure_locale_and_inputrc(runner, dry_run=False))
            if not skip_packages:
                with phase(progress, "packages"):
                    steps.append(ensure_base_packages(cfg, runner, dry_run=False))
                with phase(progress, "docker"):
                    steps.append(ensure_docker(runner, dry_run=False))
            with phase(progress, "sysctl"):
                steps.append(apply_sysctl(cfg, runner, dry_run=False))
            with phase(progress, "kernel") as result:
                k_out = reconcile_kernel(cfg, runner, state, dry_run=False)
                result["warning"] = bool(k_out.warning)
            steps.append(k_out.step)
            reboot_required = k_out.reboot_required
            if k_out.warning:
                warnings.append(k_out.warning)

            # Safe 2-step SSH port transition coordinated with nftables (with firewall rollback on error)
            with phase(progress, "ssh"):
                steps.extend(
                    apply_ssh_hardening(
                        cfg,
                        runner,
                        open_transition_ports=lambda ports: apply_firewall(
                            cfg, runner, ssh_ports_override=ports, egress_interface=iface, dry_run=False
                        ),
                        finalize_firewall=lambda: apply_firewall(cfg, runner, egress_interface=iface, dry_run=False),
                        rollback_firewall=lambda old_port: apply_firewall(
                            cfg, runner, ssh_ports_override=[old_port], egress_interface=iface, dry_run=False
                        ),
                        dry_run=False,
                    )
                )
            with phase(progress, "network"):
                steps.append(apply_network_policy(cfg, runner, dry_run=False))
            with phase(progress, "firewall"):
                steps.append(apply_firewall(cfg, runner, egress_interface=iface, dry_run=False))
            if cfg.node.fqdn:
                with phase(progress, "nginx"):
                    steps.extend(apply_fallback_and_nginx(cfg, runner, dry_run=False))
                with phase(progress, "certificate"):
                    steps.append(ensure_http01_certificate(cfg, runner, dry_run=False))
                with phase(progress, "ech", optional=True):
                    ech_step, _ = ensure_ech_keypair(cfg, runner, dry_run=False)
                    steps.append(ech_step)
            with phase(progress, "warp", optional=True):
                steps.append(apply_warp(cfg, runner, dry_run=False))
            with phase(progress, "remnanode"):
                steps.append(apply_remnanode(cfg, runner, dry_run=False))
            with phase(progress, "services"):
                steps.append(_install_systemd_units(cfg, runner, dry_run=False))

            with phase(progress, "revision"):
                rev = state.save_revision(
                    dump_toml(cfg),
                    metadata={"node_id": cfg.node.id, "reboot_required": reboot_required},
                )
        except Exception as exc:
            errors.append(str(exc))
            return ApplyResult(
                ok=False,
                revision=state.current_revision(),
                steps=steps,
                warnings=warnings,
                errors=errors,
                reboot_required=reboot_required,
            )

    # Run network GeoCheck outside global state.lock() using youtube-routing.lock only.
    try:
        with phase(progress, "youtube", optional=True) as result:
            yt_step, yt_warnings = apply_youtube_routing_step(cfg, runner, state, dry_run=False)
            result["warning"] = bool(yt_warnings)
        steps.append(yt_step)
        warnings.extend(yt_warnings)
    except Exception as exc:
        warnings.append(f"YouTube routing check failed: {exc}")

    return ApplyResult(
        ok=True,
        revision=rev,
        steps=steps,
        warnings=warnings,
        reboot_required=reboot_required,
    )


def rollback_revision(
    runner: CommandRunner,
    state: StateStore,
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    target_revision: str | None = None,
) -> ApplyResult:
    rev = target_revision or state.previous_revision()
    if not rev:
        raise StateError(
            "No previous revision available for rollback",
            hint="At least two applied revisions are required to roll back.",
        )
    toml_text = state.load_revision_toml(rev)
    atomic_write_text(config_path, toml_text, mode=0o600)
    cfg = load_config(config_path)
    res = apply_config(cfg, runner, state, plan_only=False, skip_packages=True)
    res.rolled_back = True
    return res


def run_probes(cfg: NodeConfig, runner: CommandRunner) -> dict[str, Any]:
    role_results = []
    for role in ("general-egress", "ai-egress", "spotify-egress"):
        addrs = cfg.addresses_for_role(role, family=4)
        addr = addrs[0] if addrs else None
        role_results.append(probe_egress_role(role, addr, cfg.node.country, runner).to_dict())
    transfer = probe_transfer_matrix(cfg.network.ipv6.transfer_probe_url)
    return {
        "node_id": cfg.node.id,
        "fqdn": cfg.node.fqdn,
        "egress_roles": role_results,
        "ipv6_transfer_probe": transfer,
    }
