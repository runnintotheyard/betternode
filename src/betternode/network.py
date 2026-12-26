"""Declarative IP roles, fwmark policy routing, IPv6 egress policy, geocheck, and 16KB transfer probes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from betternode.config import AddressRole, NodeConfig
from betternode.models import HealthState, PlanStep, ValidationError
from betternode.shell import CommandRunner


ROLE_TABLE_IDS: dict[str, int] = {
    "general-egress": 101,
    "ai-egress": 102,
    "spotify-egress": 103,
}

# Dedicated IPv6 policy-routing tables (mirrors IPv4 101..103 without table collisions)
ROLE_TABLE_IDS_V6: dict[str, int] = {
    "general-egress": 201,
    "ai-egress": 202,
    "spotify-egress": 203,
}

ROLE_TO_MARK_KEY: dict[str, str] = {
    "general-egress": "general",
    "ai-egress": "ai",
    "spotify-egress": "spotify",
}

TRANSFER_MATRIX_BYTES: tuple[int, ...] = (
    1024,      # 1 KiB
    8192,      # 8 KiB
    16384,     # 16 KiB (observed OVH/RU stall boundary)
    32768,     # 32 KiB
    65536,     # 64 KiB
    262144,    # 256 KiB
    1048576,   # 1 MiB
)


@dataclass(slots=True)
class LocalAddress:
    ip: str
    family: int
    interface: str
    scope: str


@dataclass(slots=True)
class RoleProbeResult:
    role: str
    expected_ip: str | None
    observed_ip: str | None
    country: str | None
    asn: str | None
    state: HealthState
    latency_ms: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "expected_ip": self.expected_ip,
            "observed_ip": self.observed_ip,
            "country": self.country,
            "asn": self.asn,
            "state": self.state.value,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "error": self.error,
        }


def parse_ip_addr_json(raw_json: str) -> list[LocalAddress]:
    """Parse output of `ip -j addr show` into LocalAddress entries."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON from 'ip -j addr show': {exc}") from exc
    out: list[LocalAddress] = []
    for iface in data:
        ifname = str(iface.get("ifname", ""))
        for info in iface.get("addr_info", []):
            fam_raw = info.get("family")
            if fam_raw not in {"inet", "inet6"}:
                continue
            local_ip = str(info.get("local", "")).strip()
            scope = str(info.get("scope", ""))
            if not local_ip:
                continue
            out.append(
                LocalAddress(
                    ip=local_ip,
                    family=4 if fam_raw == "inet" else 6,
                    interface=ifname,
                    scope=scope,
                )
            )
    return out


def reconcile_ipv4_topology(
    existing_addresses: tuple[AddressRole, ...],
    live_ipv4s: list[str],
) -> tuple[AddressRole, ...]:
    """Adapt single-IPv4 <-> dual-IPv4 address roles deterministically.

    Invariants:
    - Single IPv4 (1.2.3.4): shares both 'ingress' and 'general-egress'.
    - Upgrade 1-IPv4 -> 2-IPv4 (1.2.3.4 existed, 1.2.3.5 appeared):
      ALWAYS assign the NEW IP (1.2.3.5) as 'ingress' and keep the OLD IP (1.2.3.4) as
      'general-egress' so the fresh ingress IP is never exposed to general internet traffic.
    - Downgrade 2-IPv4 -> 1-IPv4 (one address disappeared):
      Collapse cleanly to single-IPv4 ('ingress', 'general-egress') on the surviving IPv4.
    - Existing IPv6 addresses are preserved untouched.
    """
    norm_live: list[str] = []
    for raw in live_ipv4s:
        try:
            addr = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        if addr.version != 4 or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            continue
        s = str(addr)
        if s not in norm_live:
            norm_live.append(s)

    v6_preserved = [a for a in existing_addresses if a.family == 6]
    existing_v4 = [a for a in existing_addresses if a.family == 4]

    if not norm_live:
        return existing_addresses

    if len(norm_live) == 1:
        only_ip = norm_live[0]
        existing_match = next((a for a in existing_v4 if a.ip == only_ip), None)
        addr_id = existing_match.id if existing_match else "public-a"
        return (AddressRole(id=addr_id, ip=only_ip, family=4, roles=("ingress", "general-egress")), *v6_preserved)

    # Dual (or multi) IPv4
    existing_by_ip = {a.ip: a for a in existing_v4}
    existing_egress = next((a for a in existing_v4 if "general-egress" in a.roles and a.ip in norm_live), None)
    existing_ingress_only = next(
        (a for a in existing_v4 if "ingress" in a.roles and "general-egress" not in a.roles and a.ip in norm_live),
        None,
    )

    if existing_ingress_only and existing_egress and existing_ingress_only.ip != existing_egress.ip:
        # Already in valid dual-IPv4 and both IPs are still present -> preserve roles
        ingress_ip = existing_ingress_only.ip
        egress_ip = existing_egress.ip
    elif existing_egress:
        # Upgraded from 1-IPv4 (existing_egress held ingress+egress): OLD stays egress, NEW becomes ingress!
        egress_ip = existing_egress.ip
        ingress_ip = next(ip for ip in norm_live if ip != egress_ip)
    else:
        # Fresh dual-IPv4 setup: first is egress, second (fresh) is ingress
        egress_ip = norm_live[0]
        ingress_ip = norm_live[1]

    egress_id = existing_by_ip[egress_ip].id if egress_ip in existing_by_ip else "egress-v4"
    ingress_id = existing_by_ip[ingress_ip].id if ingress_ip in existing_by_ip else "ingress-v4"

    reconciled_v4: list[AddressRole] = [
        AddressRole(id=ingress_id, ip=ingress_ip, family=4, roles=("ingress",)),
        AddressRole(id=egress_id, ip=egress_ip, family=4, roles=("general-egress",)),
    ]
    # Preserve any additional live IPv4s (3rd+) with their existing roles if any
    for extra_ip in norm_live:
        if extra_ip in (ingress_ip, egress_ip):
            continue
        prev = existing_by_ip.get(extra_ip)
        reconciled_v4.append(
            AddressRole(
                id=prev.id if prev else f"extra-{len(reconciled_v4)}",
                ip=extra_ip,
                family=4,
                roles=prev.roles if prev else ("general-egress",),
            )
        )
    return tuple([*reconciled_v4, *v6_preserved])


def discover_local_addresses(runner: CommandRunner) -> list[LocalAddress]:
    res = runner.run(["ip", "-j", "addr", "show"], check=True, timeout=15)
    return parse_ip_addr_json(res.stdout)


def detect_default_interface(runner: CommandRunner, family: int = 4) -> str | None:
    res = runner.run(["ip", f"-{family}", "-j", "route", "show", "default"], check=False, timeout=10)
    if not res.ok or not res.stdout.strip():
        return None
    try:
        routes = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    for route in routes:
        dev = route.get("dev")
        if dev:
            return str(dev)
    return None


def validate_configured_addresses(
    cfg: NodeConfig,
    local_addresses: list[LocalAddress],
) -> list[str]:
    """Return list of human-readable mismatches between node.toml and live NIC addresses."""
    live_ips = {a.ip for a in local_addresses if a.scope == "global"}
    errors: list[str] = []
    for addr in cfg.network.addresses:
        if addr.ip not in live_ips:
            errors.append(
                f"Configured {addr.id} ({addr.ip}, roles={','.join(addr.roles)}) is not assigned as a global address on host"
            )
    return errors


def build_policy_routing_commands(
    cfg: NodeConfig,
    iface: str,
    gateway_v4: str | None,
    gateway_v6: str | None = None,
) -> list[list[str]]:
    """Build deterministic ip rule / ip route commands; always cleans stale rules/tables for removed roles."""
    commands: list[list[str]] = []
    for role, table_id in ROLE_TABLE_IDS.items():
        priority = 10000 + table_id
        # Always purge any prior managed rule at our dedicated priority and flush its route table
        commands.append(["ip", "-4", "rule", "del", "priority", str(priority)])
        commands.append(["ip", "-4", "route", "flush", "table", str(table_id)])

        addrs = cfg.addresses_for_role(role, family=4)
        if not addrs:
            continue
        mark_key = ROLE_TO_MARK_KEY[role]
        mark = cfg.network.fwmarks.get(mark_key)
        if not mark:
            continue
        src_ip = addrs[0].ip
        commands.append(
            ["ip", "-4", "rule", "add", "fwmark", str(mark), "table", str(table_id), "priority", str(priority)]
        )
        route_cmd = ["ip", "-4", "route", "replace", "default"]
        if gateway_v4:
            route_cmd.extend(["via", gateway_v4])
        route_cmd.extend(["dev", iface, "src", src_ip, "table", str(table_id)])
        if gateway_v4:
            route_cmd.append("onlink")
        commands.append(route_cmd)

    # Native IPv6 policy routing: only populate when ipv6.egress == "enabled" and a v6 role IP exists,
    # while ALWAYS purging stale managed v6 rules/tables when disabled or role removed.
    for role, table_id in ROLE_TABLE_IDS_V6.items():
        priority = 10000 + table_id
        commands.append(["ip", "-6", "rule", "del", "priority", str(priority)])
        commands.append(["ip", "-6", "route", "flush", "table", str(table_id)])

        if cfg.network.ipv6.egress != "enabled":
            continue
        addrs_v6 = cfg.addresses_for_role(role, family=6)
        if not addrs_v6:
            continue
        mark_key = ROLE_TO_MARK_KEY[role]
        mark = cfg.network.fwmarks.get(mark_key)
        if not mark:
            continue
        src_ip6 = addrs_v6[0].ip
        commands.append(
            ["ip", "-6", "rule", "add", "fwmark", str(mark), "table", str(table_id), "priority", str(priority)]
        )
        route_cmd6 = ["ip", "-6", "route", "replace", "default"]
        if gateway_v6:
            route_cmd6.extend(["via", gateway_v6])
        route_cmd6.extend(["dev", iface, "src", src_ip6, "table", str(table_id)])
        if gateway_v6:
            route_cmd6.append("onlink")
        commands.append(route_cmd6)

    return commands


def render_network_boot_unit(
    bin_path: str = "/usr/local/bin/betternode",
    config_path: str = "/etc/betternode/node.toml",
) -> dict[str, str]:
    """Persistent systemd boot unit that restores ip rules/routes on every reboot."""
    unit = f"""[Unit]
Description=BetterNode 1.6.18 Policy Routing Restore
After=network-online.target nftables.service
Wants=network-online.target
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={bin_path} --config {config_path} apply-network

[Install]
WantedBy=multi-user.target
"""
    return {"betternode-network.service": unit}


def render_egress_nft_table(cfg: NodeConfig, iface: str) -> str:
    """Render inet betternode_egress table for marked IPv4/IPv6 SNAT and IPv4-only egress guard."""
    lines = [
        "# Managed by BetterNode 1.6.18 — Egress role SNAT & IPv6 egress guard",
        "table inet betternode_egress {",
        "  chain postrouting {",
        "    type nat hook postrouting priority srcnat; policy accept;",
    ]
    for role, mark_key in ROLE_TO_MARK_KEY.items():
        addrs = cfg.addresses_for_role(role, family=4)
        mark = cfg.network.fwmarks.get(mark_key)
        if addrs and mark:
            lines.append(
                f'    oifname "{iface}" meta nfproto ipv4 meta mark {mark} snat ip to {addrs[0].ip}'
            )
        if cfg.network.ipv6.egress == "enabled" and mark:
            addrs_v6 = cfg.addresses_for_role(role, family=6)
            if addrs_v6:
                lines.append(
                    f'    oifname "{iface}" meta nfproto ipv6 meta mark {mark} snat ip6 to {addrs_v6[0].ip}'
                )
    lines.append("  }")
    lines.append("  chain output_guard {")
    lines.append("    type filter hook output priority filter; policy accept;")
    if cfg.network.ipv6.egress == "disabled":
        # Keep loopback and link-local/ICMPv6 ND intact; block unwanted global IPv6 egress
        lines.append('    oifname "lo" accept')
        lines.append("    meta nfproto ipv6 ip6 daddr fe80::/10 accept")
        lines.append("    meta nfproto ipv6 ip6 nexthdr icmpv6 accept")
        lines.append(f'    oifname "{iface}" meta nfproto ipv6 counter name ipv6_egress_blocked drop')
    lines.append("  }")
    if cfg.network.ipv6.egress == "disabled":
        lines.append("  counter ipv6_egress_blocked {}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def apply_network_policy(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    dry_run: bool = False,
) -> PlanStep:
    iface = cfg.network.interface
    if iface == "auto":
        iface = detect_default_interface(runner, family=4) or detect_default_interface(runner, family=6) or "eth0"
    gw_v4 = _detect_default_gateway_v4(runner)
    gw_v6 = _detect_default_gateway_v6(runner) if cfg.network.ipv6.egress == "enabled" else None
    cmds = build_policy_routing_commands(cfg, iface, gw_v4, gateway_v6=gw_v6)
    if dry_run:
        return PlanStep(
            "network",
            "policy_routing",
            f"Configure policy routing on {iface} ({len(cmds)} ip rule/route ops; ipv6.egress={cfg.network.ipv6.egress})",
            changed=bool(cmds) or cfg.network.ipv6.egress == "disabled",
            details={"interface": iface, "gateway_v4": gw_v4, "gateway_v6": gw_v6, "commands_count": len(cmds)},
        )
    for cmd in cmds:
        is_cleanup = len(cmd) > 3 and cmd[3] in {"del", "flush"}
        runner.run(cmd, check=not is_cleanup, timeout=15)
    return PlanStep(
        "network",
        "policy_routing",
        f"Applied policy routing on {iface} (ipv6.egress={cfg.network.ipv6.egress})",
        changed=True,
        details={"interface": iface, "gateway_v4": gw_v4, "gateway_v6": gw_v6},
    )


def _detect_default_gateway_v4(runner: CommandRunner) -> str | None:
    res = runner.run(["ip", "-4", "-j", "route", "show", "default"], check=False, timeout=10)
    if not res.ok or not res.stdout.strip():
        return None
    try:
        routes = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    for route in routes:
        gw = route.get("gateway")
        if gw:
            return str(gw)
    return None


def _detect_default_gateway_v6(runner: CommandRunner) -> str | None:
    """Detect default IPv6 gateway (supports global and fe80:: link-local next-hops)."""
    res = runner.run(["ip", "-6", "-j", "route", "show", "default"], check=False, timeout=10)
    if not res.ok or not res.stdout.strip():
        return None
    try:
        routes = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    for route in routes:
        gw = route.get("gateway")
        if gw:
            return str(gw)
    return None


def probe_ipv6_egress(
    runner: CommandRunner,
    *,
    source_ip: str | None = None,
    probe_url: str = "https://api6.ipify.org?format=json",
) -> dict[str, Any]:
    """Verify whether the host actually has working IPv6 internet egress (adapts to broken provider /64 routing)."""
    iface_v6 = detect_default_interface(runner, family=6)
    gw_v6 = _detect_default_gateway_v6(runner)
    if not iface_v6 and not gw_v6:
        return {
            "available": False,
            "interface": None,
            "gateway_v6": None,
            "source_ip": source_ip,
            "observed_ip": None,
            "latency_ms": None,
            "error": "No IPv6 default route present on host",
        }

    cmd = ["curl", "-6", "-fsS", "--connect-timeout", "4", "--max-time", "8"]
    if source_ip:
        cmd.extend(["--interface", source_ip])
    cmd.append(probe_url)
    started = time.monotonic()
    res = runner.run(cmd, check=False, timeout=12)
    latency_ms = round((time.monotonic() - started) * 1000.0, 2)
    if not res.ok:
        return {
            "available": False,
            "interface": iface_v6,
            "gateway_v6": gw_v6,
            "source_ip": source_ip,
            "observed_ip": None,
            "latency_ms": latency_ms,
            "error": (res.stderr or res.stdout or "IPv6 egress probe failed").strip()[:200],
        }
    observed = _extract_ip(res.stdout)
    return {
        "available": bool(observed),
        "interface": iface_v6,
        "gateway_v6": gw_v6,
        "source_ip": source_ip,
        "observed_ip": observed,
        "latency_ms": latency_ms,
        "error": None if observed else "Could not parse observed IPv6 address",
    }


def probe_egress_role(
    role: str,
    addr: AddressRole | None,
    expected_country: str | None,
    runner: CommandRunner,
    *,
    ip_probe_url: str = "https://api.ipify.org?format=json",
    geo_probe_url: str = "https://ipinfo.io/json",
) -> RoleProbeResult:
    """Verify actual external IP and country for a specific egress role without false alarms on UNKNOWN."""
    if addr is None:
        return RoleProbeResult(
            role=role,
            expected_ip=None,
            observed_ip=None,
            country=None,
            asn=None,
            state=HealthState.DISABLED,
        )

    started = time.monotonic()
    family_flag = "-6" if addr.family == 6 else "-4"
    res = runner.run(
        [
            "curl",
            family_flag,
            "-fsS",
            "--interface",
            addr.ip,
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            ip_probe_url,
        ],
        check=False,
        timeout=15,
    )
    latency_ms = (time.monotonic() - started) * 1000.0
    if not res.ok:
        return RoleProbeResult(
            role=role,
            expected_ip=addr.ip,
            observed_ip=None,
            country=None,
            asn=None,
            state=HealthState.UNREACHABLE,
            latency_ms=latency_ms,
            error=(res.stderr or res.stdout).strip()[:200],
        )

    observed_ip = _extract_ip(res.stdout)
    if not observed_ip:
        return RoleProbeResult(
            role=role,
            expected_ip=addr.ip,
            observed_ip=None,
            country=None,
            asn=None,
            state=HealthState.UNKNOWN,
            latency_ms=latency_ms,
            error="Could not parse external IP from probe response",
        )

    if observed_ip != addr.ip:
        return RoleProbeResult(
            role=role,
            expected_ip=addr.ip,
            observed_ip=observed_ip,
            country=None,
            asn=None,
            state=HealthState.ROUTE_MISMATCH,
            latency_ms=latency_ms,
            error=f"Expected {addr.ip}, observed {observed_ip}",
        )

    # Geo verification (gracefully falls back to UNKNOWN if geo API fails)
    geo_res = runner.run(
        [
            "curl",
            family_flag,
            "-fsS",
            "--interface",
            addr.ip,
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            geo_probe_url,
        ],
        check=False,
        timeout=15,
    )
    country: str | None = None
    asn: str | None = None
    if geo_res.ok:
        try:
            payload = json.loads(geo_res.stdout)
            country = str(payload.get("country", "")).upper() or None
            asn = str(payload.get("org", "")).strip() or None
        except json.JSONDecodeError:
            pass

    if expected_country and expected_country != "EU" and country and country != expected_country.upper():
        return RoleProbeResult(
            role=role,
            expected_ip=addr.ip,
            observed_ip=observed_ip,
            country=country,
            asn=asn,
            state=HealthState.GEO_MISMATCH,
            latency_ms=latency_ms,
            error=f"Expected country {expected_country}, observed {country}",
        )

    return RoleProbeResult(
        role=role,
        expected_ip=addr.ip,
        observed_ip=observed_ip,
        country=country,
        asn=asn,
        state=HealthState.HEALTHY if country is not None else HealthState.UNKNOWN,
        latency_ms=latency_ms,
    )


def _extract_ip(text: str) -> str | None:
    stripped = text.strip()
    try:
        obj = json.loads(stripped)
        if isinstance(obj, dict) and "ip" in obj:
            stripped = str(obj["ip"]).strip()
    except json.JSONDecodeError:
        pass
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return None


def probe_transfer_matrix(
    url_template: str,
    *,
    sizes: tuple[int, ...] = TRANSFER_MATRIX_BYTES,
    fetcher: Callable[[str, int], bytes] | None = None,
) -> dict[str, Any]:
    """Run staged payload transfer checks (1 KiB..1 MiB) to detect 16KB/PMTU stalls."""
    if not url_template:
        return {"status": HealthState.DISABLED.value, "results": []}

    def _default_fetch(url: str, timeout: int) -> bytes:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    fetch = fetcher or _default_fetch
    results: list[dict[str, Any]] = []
    stalled_at: int | None = None
    for size in sizes:
        target_url = url_template.format(bytes=size)
        started = time.monotonic()
        try:
            body = fetch(target_url, 12)
            elapsed_ms = (time.monotonic() - started) * 1000.0
            received = len(body)
            ok = received >= size
            results.append(
                {
                    "expected_bytes": size,
                    "received_bytes": received,
                    "ok": ok,
                    "sha256": hashlib.sha256(body).hexdigest()[:16],
                    "elapsed_ms": round(elapsed_ms, 2),
                }
            )
            if not ok and stalled_at is None:
                stalled_at = received
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            results.append(
                {
                    "expected_bytes": size,
                    "received_bytes": 0,
                    "ok": False,
                    "error": str(exc)[:200],
                }
            )
            if stalled_at is None:
                stalled_at = size

    all_ok = all(r["ok"] for r in results)
    return {
        "status": HealthState.HEALTHY.value if all_ok else HealthState.DEGRADED.value,
        "stalled_at_bytes": stalled_at,
        "results": results,
    }


# Popular services catalog for GeoCheck packet-loss & directness score telemetry.
# Detects per-node regional issues (e.g. TikTok packet loss on Sweden, Twitter/Reddit degradation).
POPULAR_SERVICES: tuple[tuple[str, str], ...] = (
    ("tiktok", "https://www.tiktok.com/"),
    ("twitter", "https://x.com/"),
    ("instagram", "https://www.instagram.com/"),
    ("youtube", "https://www.youtube.com/"),
    ("reddit", "https://www.reddit.com/r/all/.json?limit=1"),
    ("telegram", "https://core.telegram.org/"),
    ("gemini", "https://gemini.google.com/"),
    ("openai", "https://chatgpt.com/"),
    ("spotify", "https://open.spotify.com/"),
)

_SERVICE_PROBE_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def probe_popular_services(
    runner: CommandRunner,
    *,
    source_ip: str | None = None,
    family: int = 4,
    probe_count: int = 3,
    services: tuple[tuple[str, str], ...] = POPULAR_SERVICES,
    max_workers: int = 6,
) -> dict[str, Any]:
    """Measure per-service reachability, packet loss %, latency, and aggregate directness_score (0..100).

    Probes different services concurrently (bounded by max_workers) so /v1/geocheck?services=1 stays
    well within HTTP timeouts even when multiple services time out, while keeping per-service
    attempts sequential so packet loss reflects real consecutive samples.
    """
    attempts_per_service = max(1, min(10, int(probe_count)))
    family_flag = "-6" if family == 6 else "-4"

    def _probe_one(entry: tuple[str, str]) -> tuple[dict[str, Any], float, float]:
        name, url = entry
        succeeded = 0
        latencies: list[float] = []
        last_code: int | None = None
        last_error: str | None = None
        blocked = False

        for _ in range(attempts_per_service):
            cmd = [
                "curl",
                family_flag,
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code} %{time_total}",
                "--connect-timeout",
                "3",
                "--max-time",
                "6",
                "-H",
                f"User-Agent: {_SERVICE_PROBE_UA}",
            ]
            if name != "reddit":
                cmd.append("-I")
            if source_ip:
                cmd.extend(["--interface", source_ip])
            cmd.append(url)

            res = runner.run(cmd, check=False, timeout=9)
            parts = res.stdout.strip().split()
            code: int | None = None
            lat_ms: float | None = None
            if len(parts) >= 2:
                try:
                    code = int(parts[0])
                    lat_ms = float(parts[1]) * 1000.0
                except ValueError:
                    code = None
            if res.ok and code is not None and code > 0:
                succeeded += 1
                last_code = code
                if lat_ms is not None:
                    latencies.append(lat_ms)
                if code in (403, 429, 451):
                    blocked = True
            else:
                last_error = (res.stderr or res.stdout or f"exit={res.returncode}").strip()[:160]

        failed = attempts_per_service - succeeded
        loss_pct = round((failed / attempts_per_service) * 100.0, 2)
        avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else None

        if succeeded == 0:
            state = "unreachable"
            svc_score = 0.0
        elif blocked:
            state = "blocked"
            svc_score = 25.0
        elif failed > 0:
            state = "degraded"
            svc_score = max(0.0, 100.0 - loss_pct)
        else:
            state = "healthy"
            svc_score = 100.0

        row = {
            "service": name,
            "url": url,
            "state": state,
            "reachable": succeeded > 0,
            "blocked": blocked,
            "http_status": last_code,
            "attempts": attempts_per_service,
            "succeeded": succeeded,
            "packet_loss_pct": loss_pct,
            "avg_latency_ms": avg_lat,
            "error": last_error if failed > 0 else None,
        }
        return row, svc_score, loss_pct

    workers = max(1, min(int(max_workers), len(services) or 1))
    if workers == 1:
        outcomes = [_probe_one(entry) for entry in services]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(_probe_one, services))

    results = [row for row, _score, _loss in outcomes]
    scores = [score for _row, score, _loss in outcomes]
    losses = [loss for _row, _score, loss in outcomes]
    degraded = [row["service"] for row in results if row["state"] != "healthy"]

    directness_score = int(round(sum(scores) / len(scores))) if scores else 0
    avg_loss = round(sum(losses) / len(losses), 2) if losses else 0.0
    return {
        "source_ip": source_ip,
        "family": family,
        "directness_score": directness_score,
        "avg_packet_loss_pct": avg_loss,
        "degraded_services": degraded,
        "services": results,
    }
