"""Managed local Cloudflare WARP SOCKS5 container (127.0.0.1:40000) for BetterNode."""

from __future__ import annotations

from pathlib import Path

from betternode.config import NodeConfig
from betternode.models import PlanStep
from betternode.shell import CommandRunner
from betternode.state import atomic_write_text

WARP_COMPOSE_DIR = Path("/opt/betternode-warp")
WARP_IMAGE = "caomingjun/warp:latest"


def render_warp_compose(cfg: NodeConfig) -> str:
    """Render loopback-only Docker Compose file exposing WARP SOCKS5 on cfg.warp.socks_host:socks_port."""
    bind = f"{cfg.warp.socks_host}:{cfg.warp.socks_port}:1080"
    return (
        "services:\n"
        "  warp:\n"
        f"    image: {WARP_IMAGE}\n"
        "    container_name: betternode-warp\n"
        "    restart: unless-stopped\n"
        "    devices:\n"
        "      - /dev/net/tun:/dev/net/tun\n"
        "    ports:\n"
        f"      - \"{bind}\"\n"
        "    environment:\n"
        "      - WARP_SLEEP=2\n"
        "    cap_add:\n"
        "      - NET_ADMIN\n"
        "      - SYS_MODULE\n"
        "    sysctls:\n"
        "      - net.ipv6.conf.all.disable_ipv6=0\n"
        "      - net.ipv4.conf.all.src_valid_mark=1\n"
        "    volumes:\n"
        "      - ./data:/var/lib/cloudflare-warp\n"
    )


def apply_warp(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    compose_dir: Path = WARP_COMPOSE_DIR,
    dry_run: bool = False,
) -> PlanStep:
    """Ensure local WARP SOCKS5 container is installed and running when cfg.warp.enabled is True."""
    compose_file = compose_dir / "docker-compose.yml"
    if not cfg.warp.enabled:
        if dry_run:
            return PlanStep("warp", "disable", "WARP disabled in config", changed=compose_file.is_file())
        if compose_file.is_file():
            runner.run(["docker", "compose", "-f", str(compose_file), "down"], check=False, timeout=30)
            return PlanStep("warp", "disable", "Stopped local WARP container", changed=True)
        return PlanStep("warp", "disable", "WARP disabled", changed=False)

    rendered = render_warp_compose(cfg)
    changed = (not compose_file.is_file()) or (compose_file.read_text(encoding="utf-8", errors="replace") != rendered)
    desc = f"Ensure local WARP SOCKS5 ({cfg.warp.socks_host}:{cfg.warp.socks_port}) via {compose_file}"
    if dry_run:
        return PlanStep("warp", "compose", desc, changed=changed)

    compose_dir.mkdir(parents=True, exist_ok=True)
    (compose_dir / "data").mkdir(parents=True, exist_ok=True)
    if changed:
        atomic_write_text(compose_file, rendered, mode=0o600)
    res = runner.run(["docker", "compose", "-f", str(compose_file), "up", "-d"], check=False, timeout=90)
    if not res.ok:
        return PlanStep(
            "warp",
            "compose",
            f"WARP container start warning (non-fatal): {(res.stderr or res.stdout).strip()[:160]}",
            changed=changed,
            details={"ok": False},
        )
    return PlanStep("warp", "compose", desc, changed=changed, details={"ok": True})
