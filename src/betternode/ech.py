"""Encrypted Client Hello (ECH) keypair generation and persistence using Xray inside RemnaNode image."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from betternode.config import NodeConfig
from betternode.models import BetterNodeError, PlanStep
from betternode.shell import CommandRunner
from betternode.state import atomic_write_text

ECH_ROOT = Path("/etc/betternode/ech")


@dataclass(slots=True)
class EchKeypair:
    fqdn: str
    config_list: str
    server_keys: str

    def https_dns_value(self) -> str:
        """Render standard HTTPS/SVCB DNS record value for Cloudflare or manual DNS."""
        return f'1 . ech="{self.config_list}"'


def parse_xray_ech_output(stdout: str) -> tuple[str, str]:
    """Parse stdout of `xray tls ech --serverName <fqdn>` into (config_list, server_keys)."""
    lines = [line.strip() for line in stdout.splitlines()]
    config_list = ""
    server_keys = ""
    for idx, line in enumerate(lines):
        low = line.lower()
        if "ech config list" in low and idx + 1 < len(lines):
            config_list = lines[idx + 1].strip()
        elif "ech server keys" in low and idx + 1 < len(lines):
            server_keys = lines[idx + 1].strip()
    if not config_list or not server_keys:
        raise BetterNodeError("Could not parse ECH config list / server keys from xray tls ech output")
    return config_list, server_keys


def load_ech_keypair(fqdn: str, *, ech_root: Path = ECH_ROOT) -> EchKeypair | None:
    """Load persisted ECH keypair for fqdn if present."""
    clean = fqdn.strip().lower()
    if not clean:
        return None
    d = ech_root / clean
    cfg_p = d / "ech_config_list"
    key_p = d / "ech_server_keys"
    if not (cfg_p.is_file() and key_p.is_file()):
        return None
    cfg_val = cfg_p.read_text(encoding="utf-8", errors="ignore").strip()
    key_val = key_p.read_text(encoding="utf-8", errors="ignore").strip()
    if not cfg_val or not key_val:
        return None
    return EchKeypair(fqdn=clean, config_list=cfg_val, server_keys=key_val)


def ensure_ech_keypair(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    ech_root: Path = ECH_ROOT,
    dry_run: bool = False,
) -> tuple[PlanStep, EchKeypair | None]:
    """Idempotently generate and persist ECH keypair using the RemnaNode Docker image's xray binary."""
    fqdn = cfg.node.fqdn.strip().lower()
    if not fqdn:
        return PlanStep("ech", "generate", "No FQDN configured; skipping ECH keypair", changed=False), None

    existing = load_ech_keypair(fqdn, ech_root=ech_root)
    if existing is not None:
        return (
            PlanStep(
                "ech",
                "reuse",
                f"Existing ECH keypair reused for {fqdn}",
                changed=False,
                details={"https_dns": existing.https_dns_value()},
            ),
            existing,
        )

    if dry_run:
        return (
            PlanStep(
                "ech",
                "generate",
                f"Generate ECH keypair for {fqdn} via {cfg.remnanode.image}",
                changed=True,
            ),
            None,
        )

    res = runner.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/xray",
            cfg.remnanode.image,
            "tls",
            "ech",
            "--serverName",
            fqdn,
        ],
        check=True,
        timeout=180,
    )
    config_list, server_keys = parse_xray_ech_output(res.stdout)
    target_dir = ech_root / fqdn
    target_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(target_dir / "ech_config_list", config_list + "\n", mode=0o600)
    atomic_write_text(target_dir / "ech_server_keys", server_keys + "\n", mode=0o600)
    pair = EchKeypair(fqdn=fqdn, config_list=config_list, server_keys=server_keys)
    return (
        PlanStep(
            "ech",
            "generate",
            f"Generated and persisted ECH keypair for {fqdn}",
            changed=True,
            details={"https_dns": pair.https_dns_value()},
        ),
        pair,
    )
