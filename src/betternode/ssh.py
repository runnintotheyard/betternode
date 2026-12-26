"""SSH hardening, safe 2-step port migration, and Termius/OpenSSH config export."""

from __future__ import annotations

from pathlib import Path
import socket
from typing import Callable

from betternode.config import NodeConfig
from betternode.models import PlanStep, SecurityError
from betternode.shell import CommandRunner
from betternode.state import atomic_write_text


SSHD_DROPIN_PATH = Path("/etc/ssh/sshd_config.d/90-betternode.conf")
ROOT_AUTHORIZED_KEYS = Path("/root/.ssh/authorized_keys")


def render_sshd_dropin(cfg: NodeConfig) -> str:
    """Render sshd_config.d drop-in. Never locks local root password (VNC console remains usable)."""
    password_auth = "no" if cfg.ssh.disable_password_auth else "yes"
    permit_root = "prohibit-password" if cfg.ssh.disable_password_auth else "yes"
    lines = [
        "# Managed by BetterNode 1.6.18 — edit /etc/betternode/node.toml and run 'betternode apply'",
        "# Note: local root password is kept intact for provider VNC/serial console recovery.",
        f"Port {cfg.ssh.port}",
        "PubkeyAuthentication yes",
        f"PasswordAuthentication {password_auth}",
        f"KbdInteractiveAuthentication {password_auth}",
        f"PermitRootLogin {permit_root}",
        "MaxAuthTries 4",
        "LoginGraceTime 30",
        "X11Forwarding no",
        "ClientAliveInterval 60",
        "ClientAliveCountMax 3",
    ]
    return "\n".join(lines) + "\n"


def detect_current_sshd_port(
    sshd_dropin: Path = SSHD_DROPIN_PATH,
    sshd_main: Path = Path("/etc/ssh/sshd_config"),
) -> int:
    for path in (sshd_dropin, sshd_main):
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() == "port" and parts[1].isdigit():
                port = int(parts[1])
                if 1 <= port <= 65535:
                    return port
    return 22


def probe_ssh_banner(host: str, port: int, timeout: float = 3.0) -> bool:
    """Verify sshd is actively serving an SSH-2.0 banner on the target port."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(64)
            return banner.startswith(b"SSH-")
    except OSError:
        return False


def sync_authorized_keys(
    cfg: NodeConfig,
    *,
    keys_path: Path = ROOT_AUTHORIZED_KEYS,
    dry_run: bool = False,
) -> PlanStep:
    if not cfg.ssh.authorized_keys:
        if cfg.ssh.disable_password_auth:
            raise SecurityError(
                "Refusing to disable SSH password authentication with empty authorized_keys",
                hint="Add at least one SSH public key to ssh.authorized_keys in node.toml.",
            )
        return PlanStep("ssh", "authorized_keys", "No managed SSH keys configured", changed=False)

    existing_lines: list[str] = []
    if keys_path.is_file():
        existing_lines = [
            line.strip()
            for line in keys_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
    # Preserve any pre-existing operator keys and append missing managed keys
    merged = list(existing_lines)
    added = 0
    for key in cfg.ssh.authorized_keys:
        if key not in merged:
            merged.append(key)
            added += 1
    changed = added > 0 or not keys_path.is_file()
    if dry_run:
        return PlanStep(
            "ssh",
            "authorized_keys",
            f"Ensure {len(cfg.ssh.authorized_keys)} SSH key(s) present in {keys_path} ({added} to add)",
            changed=changed,
        )
    keys_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        keys_path.parent.chmod(0o700)
    except OSError:
        pass
    atomic_write_text(keys_path, "\n".join(merged) + "\n", mode=0o600)
    return PlanStep(
        "ssh",
        "authorized_keys",
        f"Synced SSH keys in {keys_path} ({added} added, total {len(merged)})",
        changed=changed,
    )


def apply_ssh_hardening(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    open_transition_ports: Callable[[list[int]], None] | None = None,
    finalize_firewall: Callable[[], None] | None = None,
    rollback_firewall: Callable[[int], None] | None = None,
    banner_probe: Callable[[str, int], bool] = probe_ssh_banner,
    sshd_dropin: Path = SSHD_DROPIN_PATH,
    keys_path: Path = ROOT_AUTHORIZED_KEYS,
    dry_run: bool = False,
) -> list[PlanStep]:
    """Apply SSH keys, disable password auth, and migrate SSH port safely in 2 steps."""
    steps: list[PlanStep] = []
    steps.append(sync_authorized_keys(cfg, keys_path=keys_path, dry_run=dry_run))

    current_port = detect_current_sshd_port(sshd_dropin=sshd_dropin)
    target_port = cfg.ssh.port
    rendered = render_sshd_dropin(cfg)
    prev_content = sshd_dropin.read_text(encoding="utf-8", errors="replace") if sshd_dropin.is_file() else None
    changed = prev_content != rendered

    if dry_run:
        desc = (
            f"Migrate SSH port {current_port} -> {target_port} (2-step safe transition) & harden sshd"
            if current_port != target_port
            else f"Harden sshd on port {target_port} (keys only, VNC console root password intact)"
        )
        steps.append(PlanStep("ssh", "sshd_config", desc, changed=changed))
        return steps

    if not changed:
        steps.append(PlanStep("ssh", "sshd_config", f"sshd already hardened on port {target_port}", changed=False))
        return steps

    migrating = current_port != target_port
    if migrating and open_transition_ports is not None:
        # Step 1: open BOTH old and new ports before restarting sshd
        open_transition_ports(sorted({current_port, target_port}))

    atomic_write_text(sshd_dropin, rendered, mode=0o644)
    try:
        runner.run(["sshd", "-t"], check=True, timeout=15)
        reload_res = runner.run(["systemctl", "reload", "ssh"], check=False, timeout=20)
        if not reload_res.ok:
            runner.run(["systemctl", "reload", "sshd"], check=True, timeout=20)
        if not banner_probe("127.0.0.1", target_port):
            raise SecurityError(
                f"SSH banner verification failed on new port {target_port}; rolling back sshd config",
                hint=f"Check 'journalctl -u ssh' and verify port {target_port} is free.",
            )
    except Exception:
        # Roll back sshd drop-in and temporary firewall port opening immediately so operator never loses access
        if prev_content is None:
            sshd_dropin.unlink(missing_ok=True)
        else:
            atomic_write_text(sshd_dropin, prev_content, mode=0o644)
        runner.run(["systemctl", "reload", "ssh"], check=False, timeout=15)
        runner.run(["systemctl", "reload", "sshd"], check=False, timeout=15)
        if migrating and rollback_firewall is not None:
            rollback_firewall(current_port)
        raise

    if migrating and finalize_firewall is not None:
        # Step 2: close legacy SSH port only after verified live SSH banner on new port
        finalize_firewall()

    steps.append(
        PlanStep(
            "ssh",
            "sshd_config",
            f"Hardened sshd on port {target_port} (migrated from {current_port})"
            if migrating
            else f"Hardened sshd on port {target_port}",
            changed=True,
        )
    )
    return steps


def render_ssh_config_snippet(
    nodes: list[tuple[str, str, int]],
    *,
    user: str = "root",
    identity_file: str = "~/.ssh/id_ed25519",
) -> str:
    """Render an OpenSSH config block compatible with CLI, VS Code, and Termius Import Hosts."""
    blocks = [
        "# BetterNode Fleet SSH Config — compatible with OpenSSH and Termius (Import from ~/.ssh/config)",
    ]
    for node_id, host_ip, port in nodes:
        blocks.append(
            "\n".join(
                [
                    f"Host {node_id}",
                    f"    HostName {host_ip}",
                    f"    User {user}",
                    f"    Port {port}",
                    f"    IdentityFile {identity_file}",
                    "    IdentitiesOnly yes",
                    "    ServerAliveInterval 30",
                    "    ServerAliveCountMax 3",
                ]
            )
        )
    return "\n\n".join(blocks) + "\n"
