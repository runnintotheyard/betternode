"""RemnaNode Docker Compose lifecycle and safe auto-update with automatic rollback."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket
import time
from typing import Any, Callable

from betternode.config import NodeConfig
from betternode.models import PlanStep, StateError
from betternode.shell import CommandRunner
from betternode.state import StateStore, atomic_write_text


def render_compose(cfg: NodeConfig, *, image_override: str | None = None) -> str:
    """Render /opt/remnanode/docker-compose.yml purely from node.toml (no hardcoded image tags)."""
    image = image_override or cfg.remnanode.image
    cert_path, _ = cfg.effective_tls_paths()
    tls_root = str(Path(cert_path).parent.parent) if "/tls/" in cert_path else "/opt/betternode/tls"
    return f"""# Managed by BetterNode 1.6.18 — edit /etc/betternode/node.toml and run 'betternode apply'
services:
  remnanode:
    image: {image}
    container_name: remnanode
    hostname: {cfg.node.id}
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    cap_add:
      - NET_ADMIN
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    environment:
      NODE_PORT: "{cfg.remnanode.node_port}"
      SECRET_KEY: "${{SECRET_KEY}}"
    volumes:
      - /run/betternode-fallback:/run/betternode-fallback
      - /var/log/remnanode:/var/log/remnanode
      - {tls_root}:/var/lib/remnawave/configs/xray/ssl:ro
"""


def render_update_systemd_units(cfg: NodeConfig, bin_path: str = "/usr/local/bin/betternode") -> dict[str, str]:
    """Render systemd service + timer units for safe scheduled remnanode prefetch and update."""
    tz = cfg.remnanode.timezone
    prefetch_unit_svc = f"""[Unit]
Description=BetterNode RemnaNode image prefetch
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={bin_path} remnanode-update --prefetch-only
"""
    prefetch_unit_tmr = f"""[Unit]
Description=Daily BetterNode RemnaNode image prefetch

[Timer]
OnCalendar=*-*-* {cfg.remnanode.prefetch_time}:00 {tz}
Persistent=false
AccuracySec=5s

[Install]
WantedBy=timers.target
"""
    update_unit_svc = f"""[Unit]
Description=BetterNode RemnaNode safe auto-update with rollback
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={bin_path} remnanode-update
"""
    update_unit_tmr = f"""[Unit]
Description=Daily BetterNode RemnaNode safe auto-update

[Timer]
OnCalendar=*-*-* {cfg.remnanode.update_time}:00 {tz}
Persistent=false
AccuracySec=5s

[Install]
WantedBy=timers.target
"""
    return {
        "betternode-remnanode-prefetch.service": prefetch_unit_svc,
        "betternode-remnanode-prefetch.timer": prefetch_unit_tmr,
        "betternode-remnanode-update.service": update_unit_svc,
        "betternode-remnanode-update.timer": update_unit_tmr,
    }


def inspect_remnanode(runner: CommandRunner) -> dict[str, Any]:
    res = runner.run(
        [
            "docker",
            "inspect",
            "--type",
            "container",
            "-f",
            "{{.State.Running}}|{{.Image}}|{{.Config.Image}}|{{.RestartCount}}|{{.HostConfig.NetworkMode}}",
            "remnanode",
        ],
        check=False,
        timeout=10,
    )
    if not res.ok:
        return {"exists": False, "running": False}
    parts = res.stdout.strip().split("|")
    if len(parts) != 5:
        return {"exists": True, "running": False, "raw": res.stdout.strip()}
    return {
        "exists": True,
        "running": parts[0].lower() == "true",
        "image_id": parts[1],
        "image_ref": parts[2],
        "restart_count": int(parts[3]) if parts[3].isdigit() else 0,
        "network_mode": parts[4],
    }


def check_local_port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_remnanode_healthy(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    port_probe: Callable[[int], bool] = check_local_port_open,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    deadline = time.monotonic() + cfg.remnanode.health_timeout_sec
    while True:
        info = inspect_remnanode(runner)
        if info.get("running") and port_probe(cfg.remnanode.node_port):
            return True
        if time.monotonic() >= deadline:
            return False
        sleep_fn(1.0)


def apply_remnanode(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    dry_run: bool = False,
) -> PlanStep:
    compose_dir = Path(cfg.remnanode.compose_dir)
    compose_file = compose_dir / "docker-compose.yml"
    rendered = render_compose(cfg)
    changed = (not compose_file.is_file()) or (compose_file.read_text(encoding="utf-8", errors="replace") != rendered)

    if dry_run:
        return PlanStep(
            "remnanode",
            "compose",
            f"Render {compose_file} (image={cfg.remnanode.image}, auto_update={cfg.remnanode.auto_update})",
            changed=changed,
        )

    compose_dir.mkdir(parents=True, exist_ok=True)
    Path("/var/log/remnanode").mkdir(parents=True, exist_ok=True)
    secret_file = Path(cfg.remnanode.secret_key_file)
    if not secret_file.is_file():
        raise StateError(
            f"Missing remnanode secret key file: {secret_file}",
            hint="Run 'betternode init' (with Remnawave API) or write 'SECRET_KEY=...' to /opt/remnanode/.env.",
        )
    if changed:
        atomic_write_text(compose_file, rendered, mode=0o600)
    runner.run(
        [
            "docker",
            "compose",
            "--env-file",
            str(secret_file),
            "-f",
            str(compose_file),
            "up",
            "-d",
            "--no-build",
        ],
        check=True,
        timeout=120,
    )
    return PlanStep("remnanode", "compose", f"Started remnanode ({cfg.remnanode.image})", changed=changed)


@dataclass(slots=True)
class UpdateOutcome:
    updated: bool
    rolled_back: bool
    previous_image_id: str | None
    current_image_id: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "updated": self.updated,
            "rolled_back": self.rolled_back,
            "previous_image_id": self.previous_image_id,
            "current_image_id": self.current_image_id,
            "message": self.message,
        }


def safe_update_remnanode(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    prefetch_only: bool = False,
    port_probe: Callable[[int], bool] = check_local_port_open,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> UpdateOutcome:
    """Pull configured remnanode image and replace container with automatic rollback on health failure."""
    if state.is_paused():
        return UpdateOutcome(
            updated=False,
            rolled_back=False,
            previous_image_id=None,
            current_image_id=None,
            message="Skipped remnanode update because node is in manual pause mode",
        )

    compose_dir = Path(cfg.remnanode.compose_dir)
    compose_file = compose_dir / "docker-compose.yml"
    before = inspect_remnanode(runner)
    prev_id = before.get("image_id")

    runner.run(["docker", "pull", cfg.remnanode.image], check=True, timeout=180)
    new_img_res = runner.run(
        ["docker", "image", "inspect", "-f", "{{.Id}}", cfg.remnanode.image],
        check=True,
        timeout=15,
    )
    target_id = new_img_res.stdout.strip()

    if prefetch_only:
        return UpdateOutcome(
            updated=False,
            rolled_back=False,
            previous_image_id=prev_id,
            current_image_id=target_id,
            message=f"Prefetched {cfg.remnanode.image} ({target_id[:19]})",
        )

    if prev_id and prev_id == target_id and before.get("running"):
        return UpdateOutcome(
            updated=False,
            rolled_back=False,
            previous_image_id=prev_id,
            current_image_id=target_id,
            message="RemnaNode is already running the latest configured image",
        )

    secret_file = str(cfg.remnanode.secret_key_file)
    atomic_write_text(compose_file, render_compose(cfg), mode=0o600)
    up_failed_reason: str | None = None
    try:
        runner.run(
            ["docker", "compose", "--env-file", secret_file, "-f", str(compose_file), "up", "-d", "--no-build"],
            check=True,
            timeout=120,
        )
    except Exception as exc:
        up_failed_reason = f"docker compose up failed: {exc}"

    if up_failed_reason is None and wait_for_remnanode_healthy(cfg, runner, port_probe=port_probe, sleep_fn=sleep_fn):
        return UpdateOutcome(
            updated=True,
            rolled_back=False,
            previous_image_id=prev_id,
            current_image_id=target_id,
            message=f"Updated remnanode to {cfg.remnanode.image} ({target_id[:19]})",
        )

    failure_detail = up_failed_reason or f"New remnanode image failed healthcheck within {cfg.remnanode.health_timeout_sec}s"

    # Automatic rollback to previous image ID with verified recovery
    if cfg.remnanode.rollback_on_failure and prev_id:
        atomic_write_text(compose_file, render_compose(cfg, image_override=prev_id), mode=0o600)
        rb_res = runner.run(
            [
                "docker",
                "compose",
                "--env-file",
                secret_file,
                "-f",
                str(compose_file),
                "up",
                "-d",
                "--pull",
                "never",
                "--no-build",
            ],
            check=False,
            timeout=120,
        )
        rb_healthy = rb_res.ok and wait_for_remnanode_healthy(cfg, runner, port_probe=port_probe, sleep_fn=sleep_fn)
        return UpdateOutcome(
            updated=False,
            rolled_back=rb_healthy,
            previous_image_id=prev_id,
            current_image_id=prev_id if rb_healthy else target_id,
            message=(
                f"{failure_detail}; rolled back to {prev_id[:19]}"
                if rb_healthy
                else f"{failure_detail}; rollback to {prev_id[:19]} FAILED (rc={rb_res.returncode})"
            ),
        )

    return UpdateOutcome(
        updated=False,
        rolled_back=False,
        previous_image_id=prev_id,
        current_image_id=target_id,
        message=f"{failure_detail} and no previous image ID was available for rollback",
    )
