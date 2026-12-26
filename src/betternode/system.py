"""System hygiene: UTF-8 locales, clean apt packages, sysctl, and XanMod reboot FSM."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import platform
import re

from betternode.config import NodeConfig
from betternode.models import PlanStep, RebootState, ValidationError
from betternode.shell import CommandRunner
from betternode.state import StateStore, atomic_write_text


# Conflict-free base package list (deliberately excludes iptables-persistent / netfilter-persistent / warp)
BASE_PACKAGES: tuple[str, ...] = (
    "ca-certificates",
    "curl",
    "gnupg",
    "jq",
    "locales",
    "nftables",
    "iproute2",
    "ethtool",
    "tcpdump",
    "htop",
    "dnsutils",
    "logrotate",
    "python3",
    "openssl",
    "nginx",
    "certbot",
)

OPTIONAL_VNSTAT_PACKAGES: tuple[str, ...] = ("vnstat",)

CONFLICTING_FIREWALL_PACKAGES: tuple[str, ...] = (
    "iptables-persistent",
    "netfilter-persistent",
)

# Full x86-64 microarchitecture feature flag sets (prevents kernel panic on stripped vCPUs)
X86_64_V2_FLAGS: frozenset[str] = frozenset(
    {"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"}
)
X86_64_V3_FLAGS: frozenset[str] = X86_64_V2_FLAGS | frozenset(
    {"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave"}
)
# Linux /proc/cpuinfo reports LZCNT as 'abm' on AMD and/or 'lzcnt'
X86_64_V3_LZCNT_FLAGS: frozenset[str] = frozenset({"abm", "lzcnt"})

INPUTRC_CONTENT = """# Managed by BetterNode 1.6.18 — UTF-8 console input hygiene
# Prevents Cyrillic/UTF-8 keypresses from corrupting or aborting SSH sessions.
set meta-flag on
set input-meta on
set output-meta on
set convert-meta off
"""

DEFAULT_LOCALE_CONTENT = """# Managed by BetterNode 1.6.18
LANG=en_US.UTF-8
LC_ALL=en_US.UTF-8
"""


def parse_cpu_flags(cpuinfo_text: str) -> set[str]:
    for line in cpuinfo_text.splitlines():
        if line.lower().startswith("flags"):
            parts = line.split(":", 1)
            if len(parts) == 2:
                return set(parts[1].strip().split())
    return set()


def detect_xanmod_flavor(cpuinfo_text: str, arch: str = "x86_64") -> str | None:
    """Return 'linux-xanmod-x64v3', 'linux-xanmod-x64v2', or None if unsupported."""
    if arch.lower() not in {"x86_64", "amd64"}:
        return None
    flags = parse_cpu_flags(cpuinfo_text)
    if X86_64_V3_FLAGS.issubset(flags) and bool(flags & X86_64_V3_LZCNT_FLAGS):
        return "linux-xanmod-x64v3"
    if X86_64_V2_FLAGS.issubset(flags):
        return "linux-xanmod-x64v2"
    return None


def compute_conntrack_max(mem_total_kb: int) -> int:
    """Size conntrack conservatively for small VPS RAM budgets to avoid OOM."""
    if mem_total_kb < 1_500_000:
        return 65536
    if mem_total_kb < 2_500_000:
        return 131072
    if mem_total_kb < 4_500_000:
        return 262144
    return 524288


def render_sysctl(cfg: NodeConfig, mem_total_kb: int) -> str:
    conntrack_max = compute_conntrack_max(mem_total_kb)
    tcp_loose = 0 if cfg.firewall.synproxy else 1
    lines = [
        "# Managed by BetterNode 1.6.18 — edit /etc/betternode/node.toml and run 'betternode apply'",
        "fs.file-max = 1048576",
        "net.core.default_qdisc = fq",
        "net.core.somaxconn = 65535",
        "net.core.netdev_max_backlog = 16384",
        "net.ipv4.tcp_congestion_control = bbr",
        "net.ipv4.tcp_syncookies = 1",
        "net.ipv4.tcp_timestamps = 1",
        "net.ipv4.tcp_max_syn_backlog = 16384",
        "net.ipv4.tcp_synack_retries = 3",
        "net.ipv4.tcp_fin_timeout = 30",
        "net.ipv4.tcp_keepalive_time = 600",
        "net.ipv4.tcp_keepalive_intvl = 30",
        "net.ipv4.tcp_keepalive_probes = 5",
        "net.ipv4.ip_local_port_range = 10240 65535",
        f"net.netfilter.nf_conntrack_max = {conntrack_max}",
        f"net.netfilter.nf_conntrack_tcp_loose = {tcp_loose}",
    ]
    if cfg.network.ipv6.egress == "disabled" and cfg.network.ipv6.ingress == "disabled":
        # Preserve loopback ::1 while keeping external interfaces IPv4-only
        lines.extend(
            [
                "net.ipv6.conf.lo.disable_ipv6 = 0",
                "net.ipv6.conf.default.disable_ipv6 = 1",
            ]
        )
    else:
        # Ensure IPv6 is enabled on interfaces when ingress or egress IPv6 is active
        lines.extend(
            [
                "net.ipv6.conf.lo.disable_ipv6 = 0",
                "net.ipv6.conf.all.disable_ipv6 = 0",
                "net.ipv6.conf.default.disable_ipv6 = 0",
            ]
        )
    return "\n".join(lines) + "\n"


def read_mem_total_kb(meminfo_path: Path = Path("/proc/meminfo")) -> int:
    if not meminfo_path.is_file():
        return 2_097_152
    for line in meminfo_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("MemTotal:"):
            match = re.search(r"(\d+)", line)
            if match:
                return int(match.group(1))
    return 2_097_152


def is_xanmod_running(uname_release: str | None = None) -> bool:
    rel = uname_release if uname_release is not None else platform.release()
    return "xanmod" in rel.lower()


@dataclass(slots=True)
class KernelOutcome:
    step: PlanStep
    reboot_required: bool = False
    warning: str | None = None


def ensure_locale_and_inputrc(
    runner: CommandRunner,
    *,
    locale_file: Path = Path("/etc/default/locale"),
    inputrc_file: Path = Path("/etc/inputrc"),
    dry_run: bool = False,
) -> PlanStep:
    """Ensure en_US.UTF-8 locale and UTF-8 readline inputrc are configured."""
    changed = False
    if not locale_file.is_file() or locale_file.read_text(encoding="utf-8", errors="replace") != DEFAULT_LOCALE_CONTENT:
        changed = True
    if not inputrc_file.is_file() or inputrc_file.read_text(encoding="utf-8", errors="replace") != INPUTRC_CONTENT:
        changed = True
    if dry_run:
        return PlanStep("system", "locale", "Configure en_US.UTF-8 locale and /etc/inputrc", changed=changed)

    if changed:
        locale_gen = Path("/etc/locale.gen")
        if locale_gen.is_file():
            text = locale_gen.read_text(encoding="utf-8", errors="replace")
            updated = re.sub(r"^#\s*en_US\.UTF-8\s+UTF-8", "en_US.UTF-8 UTF-8", text, flags=re.MULTILINE)
            if updated != text:
                atomic_write_text(locale_gen, updated, mode=0o644)
        runner.run(["locale-gen", "en_US.UTF-8"], check=True, timeout=60)
        atomic_write_text(locale_file, DEFAULT_LOCALE_CONTENT, mode=0o644)
        atomic_write_text(inputrc_file, INPUTRC_CONTENT, mode=0o644)
    return PlanStep("system", "locale", "Configured en_US.UTF-8 locale and /etc/inputrc", changed=changed)


def ensure_base_packages(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    dry_run: bool = False,
) -> PlanStep:
    packages = list(BASE_PACKAGES)
    if cfg.telemetry.vnstat_enabled:
        packages.extend(OPTIONAL_VNSTAT_PACKAGES)
    if dry_run:
        return PlanStep(
            "system",
            "packages",
            f"Ensure {len(packages)} base packages installed (no conflicting iptables-persistent)",
            changed=True,
            details={"packages": packages},
        )
    env = {"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    runner.run(["apt-get", "update", "-qq"], env=env, timeout=120)
    runner.run(["apt-get", "install", "-y", "-qq", *packages], env=env, timeout=300)
    if cfg.telemetry.vnstat_enabled:
        runner.run(["systemctl", "enable", "--now", "vnstat"], check=False, timeout=30)
    return PlanStep(
        "system",
        "packages",
        f"Verified {len(packages)} base packages",
        changed=True,
        details={"packages": packages},
    )


def ensure_docker(runner: CommandRunner, *, dry_run: bool = False) -> PlanStep:
    """Ensure Docker Engine and Compose v2 plugin are installed and active."""
    check_res = runner.run(["docker", "compose", "version"], check=False, timeout=10)
    if check_res.ok:
        return PlanStep("system", "docker", "Docker Engine & Compose plugin already available", changed=False)
    if dry_run:
        return PlanStep("system", "docker", "Install Docker Engine & Compose plugin", changed=True)

    distro = _read_os_id()
    env = {"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    keyring = Path("/etc/apt/keyrings/docker.gpg")
    keyring.parent.mkdir(parents=True, exist_ok=True)
    key_res = runner.run(
        ["curl", "-fsSL", "--connect-timeout", "10", "--max-time", "30", f"https://download.docker.com/linux/{distro}/gpg"],
        timeout=35,
    )
    runner.run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(keyring)], input_text=key_res.stdout, timeout=20)
    arch = runner.run(["dpkg", "--print-architecture"], check=True, timeout=10).stdout.strip()
    codename = _read_os_codename(runner)
    repo = f"deb [arch={arch} signed-by={keyring}] https://download.docker.com/linux/{distro} {codename} stable\n"
    atomic_write_text(Path("/etc/apt/sources.list.d/docker.list"), repo, mode=0o644)
    runner.run(["apt-get", "update", "-qq"], env=env, timeout=120)
    runner.run(
        ["apt-get", "install", "-y", "-qq", "docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin"],
        env=env,
        timeout=300,
    )
    runner.run(["systemctl", "enable", "--now", "docker"], check=True, timeout=30)
    return PlanStep("system", "docker", "Installed Docker Engine & Compose plugin", changed=True)


def apply_sysctl(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    sysctl_path: Path = Path("/etc/sysctl.d/90-betternode.conf"),
    mem_total_kb: int | None = None,
    dry_run: bool = False,
) -> PlanStep:
    kb = mem_total_kb if mem_total_kb is not None else read_mem_total_kb()
    rendered = render_sysctl(cfg, kb)
    changed = (not sysctl_path.is_file()) or (sysctl_path.read_text(encoding="utf-8", errors="replace") != rendered)
    if dry_run:
        return PlanStep("system", "sysctl", f"Write {sysctl_path}", changed=changed)
    if changed:
        atomic_write_text(sysctl_path, rendered, mode=0o644)
        runner.run(["modprobe", "tcp_bbr"], check=False, timeout=15)
        runner.run(["sysctl", "--system"], check=True, timeout=30)
    return PlanStep("system", "sysctl", f"Applied {sysctl_path}", changed=changed)


def reconcile_kernel(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    cpuinfo_text: str | None = None,
    uname_release: str | None = None,
    arch: str | None = None,
    dry_run: bool = False,
) -> KernelOutcome:
    """Manage XanMod installation and post-reboot verification via explicit state machine."""
    current_rel = uname_release if uname_release is not None else platform.release()
    host_arch = arch if arch is not None else platform.machine()

    if cfg.kernel.profile == "default":
        if not dry_run:
            state.set_reboot_state(RebootState.FALLBACK_DEFAULT, kernel=current_rel)
        return KernelOutcome(
            PlanStep("system", "kernel", f"Using stock kernel ({current_rel})", changed=False),
            reboot_required=False,
        )

    if is_xanmod_running(current_rel):
        if not dry_run:
            state.set_reboot_state(RebootState.READY, kernel=current_rel)
        return KernelOutcome(
            PlanStep("system", "kernel", f"XanMod active ({current_rel})", changed=False),
            reboot_required=False,
        )

    # Check if we already installed XanMod and rebooted, yet provider booted stock kernel
    prev = state.get_reboot_state()
    if prev.get("state") == RebootState.REBOOT_REQUIRED.value and prev.get("details", {}).get("boot_id"):
        boot_id_now = _read_boot_id()
        if boot_id_now and boot_id_now != prev["details"]["boot_id"]:
            warning = (
                f"Host rebooted into non-XanMod kernel '{current_rel}'. "
                "Provider boot policy may override GRUB. Set kernel.profile = 'default' in node.toml if intentional."
            )
            if not dry_run:
                state.set_reboot_state(RebootState.FALLBACK_DEFAULT, kernel=current_rel, reason="provider_grub_override")
            return KernelOutcome(
                PlanStep("system", "kernel", f"XanMod not active after reboot ({current_rel})", changed=False),
                reboot_required=False,
                warning=warning,
            )

    raw_cpu = cpuinfo_text
    if raw_cpu is None:
        cpu_path = Path("/proc/cpuinfo")
        raw_cpu = cpu_path.read_text(encoding="utf-8", errors="replace") if cpu_path.is_file() else ""

    if cfg.kernel.xanmod_flavor == "x64v3":
        pkg = "linux-xanmod-x64v3"
    elif cfg.kernel.xanmod_flavor == "x64v2":
        pkg = "linux-xanmod-x64v2"
    else:
        pkg = detect_xanmod_flavor(raw_cpu, arch=host_arch)

    if not pkg:
        warning = (
            f"CPU/arch ({host_arch}) does not satisfy x86-64-v2/v3 requirements for XanMod; "
            "staying on stock kernel without failing apply."
        )
        if not dry_run:
            state.set_reboot_state(RebootState.FALLBACK_DEFAULT, kernel=current_rel, reason="unsupported_cpu")
        return KernelOutcome(
            PlanStep("system", "kernel", f"XanMod unsupported on {host_arch}; keeping {current_rel}", changed=False),
            reboot_required=False,
            warning=warning,
        )

    if dry_run:
        return KernelOutcome(
            PlanStep("system", "kernel", f"Install {pkg} and schedule reboot verification", changed=True),
            reboot_required=True,
        )

    state.set_reboot_state(RebootState.PRE_REBOOT, target_package=pkg, previous_kernel=current_rel)
    env = {"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}

    # Check if package is already installed
    dpkg = runner.run(["dpkg-query", "-W", "-f=${Status}", pkg], check=False, timeout=15)
    if not (dpkg.ok and "install ok installed" in dpkg.stdout):
        keyring = Path("/etc/apt/keyrings/xanmod-archive-keyring.gpg")
        keyring.parent.mkdir(parents=True, exist_ok=True)
        key_res = runner.run(
            ["curl", "-4fLSs", "--connect-timeout", "10", "--max-time", "30", "https://dl.xanmod.org/archive.key"],
            timeout=35,
        )
        runner.run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(keyring)], input_text=key_res.stdout, timeout=20)
        codename = _read_os_codename(runner)
        repo_line = f"deb [signed-by={keyring}] http://deb.xanmod.org {codename} main\n"
        atomic_write_text(Path("/etc/apt/sources.list.d/xanmod-release.list"), repo_line, mode=0o644)
        runner.run(["apt-get", "update", "-qq"], env=env, timeout=120)
        runner.run(["apt-get", "install", "-y", "-qq", pkg], env=env, timeout=300)

    state.set_reboot_state(
        RebootState.REBOOT_REQUIRED,
        target_package=pkg,
        previous_kernel=current_rel,
        boot_id=_read_boot_id(),
    )
    if cfg.kernel.auto_reboot:
        runner.run(["systemctl", "reboot"], check=True, timeout=30)

    return KernelOutcome(
        PlanStep("system", "kernel", f"Installed {pkg}; reboot required to activate XanMod", changed=True),
        reboot_required=True,
    )


def _read_boot_id(path: Path = Path("/proc/sys/kernel/random/boot_id")) -> str:
    if path.is_file():
        return path.read_text(encoding="utf-8", errors="replace").strip()
    return ""


def _read_os_id(os_release_path: Path = Path("/etc/os-release")) -> str:
    if os_release_path.is_file():
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("ID="):
                val = line.split("=", 1)[1].strip().strip('"').lower()
                if val in {"ubuntu", "debian"}:
                    return val
    return "ubuntu"


def _read_os_codename(runner: CommandRunner) -> str:
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VERSION_CODENAME="):
                val = line.split("=", 1)[1].strip().strip('"')
                if val:
                    return val
    res = runner.run(["lsb_release", "-sc"], check=False, timeout=10)
    codename = res.stdout.strip()
    if not codename:
        raise ValidationError("Unable to determine OS VERSION_CODENAME for XanMod APT repo")
    return codename
