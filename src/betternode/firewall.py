"""Clean nftables-only firewall (IPv4+IPv6 parity, Docker forward guard, counters, opt-in SYNPROXY)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from betternode.config import NodeConfig
from betternode.models import PlanStep
from betternode.network import render_egress_nft_table
from betternode.shell import CommandRunner
from betternode.state import atomic_write_text


NFT_RULES_PATH = Path("/etc/nftables.d/betternode.nft")
NFT_MAIN_CONF = Path("/etc/nftables.conf")


def _fmt_set_elements(items: tuple[str, ...]) -> str:
    if not items:
        return ""
    return " elements = { " + ", ".join(items) + " };"


def render_nftables_config(
    cfg: NodeConfig,
    *,
    ssh_ports_override: list[int] | None = None,
    egress_interface: str | None = None,
) -> str:
    """Render deterministic table inet betternode with strict IPv4/IPv6 parity and Docker forward guard."""
    fw = cfg.firewall
    ssh_ports = sorted(set(ssh_ports_override if ssh_ports_override else [cfg.ssh.port]))
    ssh_ports_expr = str(ssh_ports[0]) if len(ssh_ports) == 1 else "{ " + ", ".join(str(p) for p in ssh_ports) + " }"

    lines: list[str] = [
        "# Managed by BetterNode 1.6.18 — edit /etc/betternode/node.toml and run 'betternode apply'",
        "table inet betternode {",
        f"  set panel_v4 {{ type ipv4_addr; flags interval;{_fmt_set_elements(fw.panel_allow_v4)} }}",
        f"  set panel_v6 {{ type ipv6_addr; flags interval;{_fmt_set_elements(fw.panel_allow_v6)} }}",
        f"  set core_v4 {{ type ipv4_addr; flags interval;{_fmt_set_elements(fw.core_allow_v4)} }}",
        f"  set core_v6 {{ type ipv6_addr; flags interval;{_fmt_set_elements(fw.core_allow_v6)} }}",
        f"  set ssh_allow_v4 {{ type ipv4_addr; flags interval;{_fmt_set_elements(cfg.ssh.allow_v4)} }}",
        f"  set ssh_allow_v6 {{ type ipv6_addr; flags interval;{_fmt_set_elements(cfg.ssh.allow_v6)} }}",
        f"  set scanners_v4 {{ type ipv4_addr; flags interval;{_fmt_set_elements(fw.scanners_block_v4)} }}",
        f"  set scanners_v6 {{ type ipv6_addr; flags interval;{_fmt_set_elements(fw.scanners_block_v6)} }}",
        "",
        "  counter scanner_drop_v4 {}",
        "  counter scanner_drop_v6 {}",
        "  counter invalid_drop {}",
        "  counter input_policy_drop {}",
        "  counter forward_docker_drop {}",
    ]

    if fw.synproxy:
        lines.extend(
            [
                "  counter synproxy_raw_v4 {}",
                "  counter synproxy_hit_v4 {}",
            ]
        )
        if cfg.network.ipv6.ingress == "enabled":
            lines.extend(
                [
                    "  counter synproxy_raw_v6 {}",
                    "  counter synproxy_hit_v6 {}",
                ]
            )
        lines.extend(
            [
                "",
                "  chain preraw {",
                "    type filter hook prerouting priority raw; policy accept;",
                "    fib daddr type local meta nfproto ipv4 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn notrack counter name synproxy_raw_v4",
            ]
        )
        if cfg.network.ipv6.ingress == "enabled":
            lines.append(
                "    fib daddr type local meta nfproto ipv6 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn notrack counter name synproxy_raw_v6"
            )
        lines.append("  }")

    lines.extend(
        [
            "",
            "  chain input {",
            "    type filter hook input priority filter; policy drop;",
            '    iifname "lo" accept',
            "    ip saddr @scanners_v4 counter name scanner_drop_v4 drop",
            "    ip6 saddr @scanners_v6 counter name scanner_drop_v6 drop",
            "    ct state established,related accept",
        ]
    )

    if fw.synproxy:
        lines.extend(
            [
                "    meta nfproto ipv4 tcp dport 80 ct state invalid,untracked counter name synproxy_hit_v4 synproxy mss 1460 wscale 7 timestamp sack-perm",
                "    meta nfproto ipv4 tcp dport 443 ct state invalid,untracked counter name synproxy_hit_v4 synproxy mss 1460 wscale 7 timestamp sack-perm",
            ]
        )
        if cfg.network.ipv6.ingress == "enabled":
            lines.extend(
                [
                    "    meta nfproto ipv6 tcp dport 80 ct state invalid,untracked counter name synproxy_hit_v6 synproxy mss 1440 wscale 7 timestamp sack-perm",
                    "    meta nfproto ipv6 tcp dport 443 ct state invalid,untracked counter name synproxy_hit_v6 synproxy mss 1440 wscale 7 timestamp sack-perm",
                ]
            )

    lines.extend(
        [
            "    ct state invalid counter name invalid_drop drop",
            "    # Essential ICMP and ICMPv6 (PMTU + Neighbor Discovery)",
            "    ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 10/second accept",
            "    ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
            "    ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate 10/second accept",
        ]
    )

    # SSH rules (IPv4 + IPv6 parity)
    if cfg.ssh.allow_v4 or cfg.ssh.allow_v6:
        if cfg.ssh.allow_v4:
            lines.append(f"    tcp dport {ssh_ports_expr} ip saddr @ssh_allow_v4 accept")
        if cfg.ssh.allow_v6:
            lines.append(f"    tcp dport {ssh_ports_expr} ip6 saddr @ssh_allow_v6 accept")
    else:
        lines.append(f"    tcp dport {ssh_ports_expr} accept")

    # Public web / transport ports (respect IPv6 ingress policy!)
    if cfg.network.ipv6.ingress == "enabled":
        lines.append("    tcp dport { 80, 443 } accept")
    else:
        lines.append("    meta nfproto ipv4 tcp dport { 80, 443 } accept")

    # Remnawave panel -> node port (:2222) strictly ACL-gated on both IPv4 and IPv6
    lines.extend(
        [
            f"    tcp dport {fw.panel_port} ip saddr @panel_v4 accept",
            f"    tcp dport {fw.panel_port} ip6 saddr @panel_v6 accept",
            f"    tcp dport {fw.panel_port} drop",
        ]
    )

    # BetterNode Monitoring Core -> Node mTLS API port (:9443) strictly ACL-gated
    if cfg.agent.enabled:
        lines.extend(
            [
                f"    tcp dport {fw.core_api_port} ip saddr @core_v4 accept",
                f"    tcp dport {fw.core_api_port} ip6 saddr @core_v6 accept",
                f"    tcp dport {fw.core_api_port} drop",
            ]
        )

    lines.extend(
        [
            "    counter name input_policy_drop drop",
            "  }",
        ]
    )

    if fw.docker_forward_guard:
        # Close unsolicited public -> Docker container forwarding leak on both IPv4 and IPv6.
        # Avoid wildcard patterns inside anonymous sets (rejected by nftables parser on Debian/Ubuntu).
        lines.extend(
            [
                "",
                "  chain forward {",
                "    type filter hook forward priority filter - 5; policy accept;",
                "    ct state established,related accept",
                '    iifname "docker0" accept',
                '    iifname "br-*" accept',
                '    oifname "docker0" counter name forward_docker_drop drop',
                '    oifname "br-*" counter name forward_docker_drop drop',
                "  }",
            ]
        )

    lines.append("}")
    rendered = "\n".join(lines) + "\n"

    if egress_interface and not cfg.network.nat_mode:
        rendered += "\n" + render_egress_nft_table(cfg, egress_interface)
    return rendered


def build_atomic_transaction(rules_text: str, *, has_existing_betternode: bool, has_existing_egress: bool) -> str:
    prefix: list[str] = []
    if has_existing_betternode:
        prefix.append("delete table inet betternode")
    if has_existing_egress and "table inet betternode_egress" in rules_text:
        prefix.append("delete table inet betternode_egress")
    return ("\n".join(prefix) + "\n" if prefix else "") + rules_text


def apply_firewall(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    rules_path: Path = NFT_RULES_PATH,
    ssh_ports_override: list[int] | None = None,
    egress_interface: str | None = None,
    dry_run: bool = False,
) -> PlanStep:
    rendered = render_nftables_config(
        cfg,
        ssh_ports_override=ssh_ports_override,
        egress_interface=egress_interface,
    )
    changed = (not rules_path.is_file()) or (rules_path.read_text(encoding="utf-8", errors="replace") != rendered)
    if dry_run:
        return PlanStep(
            "firewall",
            "nftables",
            f"Validate and apply {rules_path} (synproxy={cfg.firewall.synproxy}, docker_guard={cfg.firewall.docker_forward_guard})",
            changed=changed,
        )

    has_betternode = runner.run(["nft", "list", "table", "inet", "betternode"], check=False, timeout=10).ok
    has_egress = runner.run(["nft", "list", "table", "inet", "betternode_egress"], check=False, timeout=10).ok
    txn = build_atomic_transaction(rendered, has_existing_betternode=has_betternode, has_existing_egress=has_egress)

    # Validate syntax BEFORE touching live firewall
    runner.run(["nft", "-c", "-f", "-"], input_text=txn, check=True, timeout=15)
    atomic_write_text(rules_path, rendered, mode=0o600)
    _ensure_nftables_include(rules_path)
    runner.run(["nft", "-f", "-"], input_text=txn, check=True, timeout=15)
    runner.run(["systemctl", "enable", "nftables"], check=True, timeout=15)
    return PlanStep("firewall", "nftables", f"Validated and applied {rules_path}", changed=changed)


def _ensure_nftables_include(rules_path: Path, main_conf: Path = NFT_MAIN_CONF) -> None:
    include_line = f'include "{rules_path}"\n'
    if not main_conf.is_file():
        atomic_write_text(main_conf, "#!/usr/sbin/nft -f\n" + include_line, mode=0o644)
        return
    current = main_conf.read_text(encoding="utf-8", errors="replace")
    if str(rules_path) not in current:
        atomic_write_text(main_conf, current.rstrip() + "\n" + include_line, mode=0o644)


def parse_nft_counters_json(raw_json: str) -> dict[str, dict[str, int]]:
    """Parse named counters from `nft -j list table inet betternode`."""
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    counters: dict[str, dict[str, int]] = {}
    for item in payload.get("nftables", []):
        counter = item.get("counter")
        if isinstance(counter, dict) and "name" in counter:
            counters[str(counter["name"])] = {
                "packets": int(counter.get("packets", 0)),
                "bytes": int(counter.get("bytes", 0)),
            }
    return counters


def read_firewall_counters(runner: CommandRunner) -> dict[str, dict[str, int]]:
    res = runner.run(["nft", "-j", "list", "table", "inet", "betternode"], check=False, timeout=10)
    if not res.ok:
        return {}
    return parse_nft_counters_json(res.stdout)


def _read_sysctl_int(proc_root: Path, rel_path: str) -> int | None:
    p = proc_root / "sys" / rel_path
    if not p.is_file():
        return None
    try:
        return int(p.read_text(encoding="utf-8", errors="replace").strip())
    except ValueError:
        return None


def verify_synproxy_status(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    """Verify SYNPROXY is genuinely active (kernel sysctls, live nftables rules, and packet counters)."""
    if not cfg.firewall.synproxy:
        return {
            "enabled": False,
            "active": False,
            "processing_traffic": False,
            "ipv6_enabled": False,
            "sysctls": {},
            "counters": {},
            "issues": [],
        }

    issues: list[str] = []
    tcp_loose = _read_sysctl_int(proc_root, "net/netfilter/nf_conntrack_tcp_loose")
    syncookies = _read_sysctl_int(proc_root, "net/ipv4/tcp_syncookies")
    timestamps = _read_sysctl_int(proc_root, "net/ipv4/tcp_timestamps")
    sysctls = {
        "nf_conntrack_tcp_loose": tcp_loose,
        "tcp_syncookies": syncookies,
        "tcp_timestamps": timestamps,
    }
    if tcp_loose is not None and tcp_loose != 0:
        issues.append(f"nf_conntrack_tcp_loose={tcp_loose} (must be 0 for SYNPROXY)")
    if syncookies is not None and syncookies != 1:
        issues.append(f"tcp_syncookies={syncookies} (must be 1 for SYNPROXY)")
    if timestamps is not None and timestamps != 1:
        issues.append(f"tcp_timestamps={timestamps} (must be 1 for SYNPROXY)")

    nft_txt = runner.run(["nft", "list", "table", "inet", "betternode"], check=False, timeout=10)
    has_notrack = nft_txt.ok and "notrack" in nft_txt.stdout
    has_synproxy = nft_txt.ok and "synproxy" in nft_txt.stdout
    if not nft_txt.ok:
        issues.append("nft table inet betternode is not loaded")
    else:
        if not has_notrack:
            issues.append("preraw notrack rule missing from live nftables")
        if not has_synproxy:
            issues.append("input synproxy rule missing from live nftables")

    counters = read_firewall_counters(runner)
    sp_counters = {k: v for k, v in counters.items() if k.startswith("synproxy_")}
    hit_pkts = sum(
        int(v.get("packets", 0))
        for k, v in sp_counters.items()
        if k.startswith("synproxy_hit_")
    )
    active = (not issues) and has_notrack and has_synproxy
    return {
        "enabled": True,
        "active": active,
        "processing_traffic": hit_pkts > 0,
        "ipv6_enabled": cfg.network.ipv6.ingress == "enabled",
        "sysctls": sysctls,
        "counters": sp_counters,
        "issues": issues,
    }
