"""Low-overhead host metrics (/proc) and real client session telemetry via Xray Stats API (reset=false)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable

from betternode.config import NodeConfig
from betternode.fallback import read_fallback_metrics
from betternode.firewall import read_firewall_counters
from betternode.shell import CommandRunner


USER_STAT_RE = re.compile(r"^user>>>(.+?)>>>traffic>>>(uplink|downlink)$")
INBOUND_STAT_RE = re.compile(r"^inbound>>>(.+?)>>>traffic>>>(uplink|downlink)$")
OUTBOUND_STAT_RE = re.compile(r"^outbound>>>(.+?)>>>traffic>>>(uplink|downlink)$")


# --- Host /proc telemetry (zero extra daemon overhead) ---


def parse_proc_stat_cpu(text: str) -> dict[str, int]:
    """Parse aggregate CPU counters including 'steal' from /proc/stat."""
    for line in text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            vals = [int(x) for x in parts[:10]]
            while len(vals) < 8:
                vals.append(0)
            total = sum(vals)
            idle = vals[3] + vals[4]  # idle + iowait
            steal = vals[7]
            return {"total": total, "idle": idle, "steal": steal}
    return {"total": 0, "idle": 0, "steal": 0}


def compute_cpu_percentages(prev: dict[str, int], cur: dict[str, int]) -> dict[str, float]:
    dt = cur["total"] - prev["total"]
    if dt <= 0:
        return {"usage_pct": 0.0, "steal_pct": 0.0}
    di = max(0, cur["idle"] - prev["idle"])
    ds = max(0, cur["steal"] - prev["steal"])
    usage = max(0.0, min(100.0, (1.0 - (di / dt)) * 100.0))
    steal = max(0.0, min(100.0, (ds / dt) * 100.0))
    return {"usage_pct": round(usage, 2), "steal_pct": round(steal, 2)}


def parse_proc_meminfo(text: str) -> dict[str, Any]:
    kv: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        m = re.search(r"(\d+)", rest)
        if m:
            kv[k.strip()] = int(m.group(1))
    total = kv.get("MemTotal", 0)
    avail = kv.get("MemAvailable", kv.get("MemFree", 0))
    swap_total = kv.get("SwapTotal", 0)
    swap_free = kv.get("SwapFree", 0)
    used_pct = round(((total - avail) / total) * 100.0, 2) if total > 0 else 0.0
    avail_pct = round((avail / total) * 100.0, 2) if total > 0 else 0.0
    return {
        "mem_total_kb": total,
        "mem_available_kb": avail,
        "mem_used_pct": used_pct,
        "mem_available_pct": avail_pct,
        "swap_total_kb": swap_total,
        "swap_used_kb": max(0, swap_total - swap_free),
    }


def parse_proc_psi(text: str) -> dict[str, float]:
    """Parse Linux PSI /proc/pressure/{cpu,memory} 'some' avg10/avg60."""
    for line in text.splitlines():
        if line.startswith("some "):
            out: dict[str, float] = {}
            for token in line.split()[1:]:
                if "=" in token:
                    k, v = token.split("=", 1)
                    try:
                        out[k] = float(v)
                    except ValueError:
                        pass
            return out
    return {}


def parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        iface = iface.strip()
        if iface == "lo":
            continue
        cols = rest.split()
        if len(cols) >= 16:
            out[iface] = {
                "rx_bytes": int(cols[0]),
                "rx_packets": int(cols[1]),
                "rx_drop": int(cols[3]),
                "tx_bytes": int(cols[8]),
                "tx_packets": int(cols[9]),
                "tx_drop": int(cols[11]),
            }
    return out


def parse_proc_net_snmp_tcp(text: str) -> dict[str, int]:
    """Parse Tcp: OutSegs and RetransSegs counters from /proc/net/snmp."""
    headers: list[str] | None = None
    for line in text.splitlines():
        if not line.startswith("Tcp:"):
            continue
        parts = line.split()[1:]
        if headers is None:
            headers = parts
        else:
            mapping = dict(zip(headers, parts))
            try:
                out_segs = int(mapping.get("OutSegs", "0"))
                retrans_segs = int(mapping.get("RetransSegs", "0"))
                in_errs = int(mapping.get("InErrs", "0"))
                return {
                    "out_segs": out_segs,
                    "retrans_segs": retrans_segs,
                    "in_errs": in_errs,
                }
            except ValueError:
                return {"out_segs": 0, "retrans_segs": 0, "in_errs": 0}
    return {"out_segs": 0, "retrans_segs": 0, "in_errs": 0}


def parse_proc_conntrack_drops(text: str) -> int:
    """Sum hex 'drop' column across per-CPU rows in /proc/net/stat/nf_conntrack."""
    lines = text.splitlines()
    if len(lines) < 2:
        return 0
    headers = lines[0].split()
    try:
        drop_idx = headers.index("drop")
    except ValueError:
        return 0
    total = 0
    for row in lines[1:]:
        cols = row.split()
        if len(cols) > drop_idx:
            try:
                total += int(cols[drop_idx], 16)
            except ValueError:
                continue
    return total


def read_system_metrics(
    *,
    proc_root: Path = Path("/proc"),
    prev_cpu: dict[str, int] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    stat_file = proc_root / "stat"
    cur_cpu = parse_proc_stat_cpu(stat_file.read_text(encoding="utf-8", errors="replace")) if stat_file.is_file() else {"total": 0, "idle": 0, "steal": 0}
    cpu_pct = compute_cpu_percentages(prev_cpu, cur_cpu) if prev_cpu else {"usage_pct": 0.0, "steal_pct": 0.0}

    mem_file = proc_root / "meminfo"
    mem = parse_proc_meminfo(mem_file.read_text(encoding="utf-8", errors="replace")) if mem_file.is_file() else {}

    net_file = proc_root / "net/dev"
    net = parse_proc_net_dev(net_file.read_text(encoding="utf-8", errors="replace")) if net_file.is_file() else {}

    ct_count_p = proc_root / "sys/net/netfilter/nf_conntrack_count"
    ct_max_p = proc_root / "sys/net/netfilter/nf_conntrack_max"
    ct_stat_p = proc_root / "net/stat/nf_conntrack"
    ct_count = int(ct_count_p.read_text().strip()) if ct_count_p.is_file() else 0
    ct_max = int(ct_max_p.read_text().strip()) if ct_max_p.is_file() else 0
    ct_pct = round((ct_count / ct_max) * 100.0, 2) if ct_max > 0 else 0.0
    ct_drops = parse_proc_conntrack_drops(ct_stat_p.read_text(encoding="utf-8", errors="replace")) if ct_stat_p.is_file() else 0

    snmp_p = proc_root / "net/snmp"
    tcp_snmp = parse_proc_net_snmp_tcp(snmp_p.read_text(encoding="utf-8", errors="replace")) if snmp_p.is_file() else {"out_segs": 0, "retrans_segs": 0, "in_errs": 0}
    retrans_pct = round((tcp_snmp["retrans_segs"] / tcp_snmp["out_segs"]) * 100.0, 4) if tcp_snmp["out_segs"] > 0 else 0.0

    psi_cpu_p = proc_root / "pressure/cpu"
    psi_mem_p = proc_root / "pressure/memory"
    psi = {
        "cpu_some": parse_proc_psi(psi_cpu_p.read_text(encoding="utf-8", errors="replace")) if psi_cpu_p.is_file() else {},
        "memory_some": parse_proc_psi(psi_mem_p.read_text(encoding="utf-8", errors="replace")) if psi_mem_p.is_file() else {},
    }

    disk_pct = 0.0
    if hasattr(os, "statvfs"):
        try:
            st = os.statvfs("/")
            total = st.f_blocks * st.f_frsize
            avail = st.f_bavail * st.f_frsize
            disk_pct = round(((total - avail) / total) * 100.0, 2) if total > 0 else 0.0
        except OSError:
            pass

    return (
        {
            "cpu": cpu_pct,
            "memory": mem,
            "conntrack": {"count": ct_count, "max": ct_max, "used_pct": ct_pct, "drops": ct_drops},
            "tcp": {**tcp_snmp, "retrans_pct": retrans_pct},
            "psi": psi,
            "disk_root_used_pct": disk_pct,
            "interfaces": net,
        },
        cur_cpu,
    )


# --- Xray StatsService (reset=false) + real session vs generate_204 filter ---


def parse_xray_stats_json(raw_json: str) -> dict[str, int]:
    """Parse JSON output of `xray api statsquery --reset=false` into {stat_name: value}."""
    if not raw_json.strip():
        return {}
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    stats: dict[str, int] = {}
    for entry in payload.get("stat", []) or []:
        name = entry.get("name")
        if not name:
            continue
        raw_val = entry.get("value", 0)
        try:
            stats[str(name)] = int(raw_val)
        except (TypeError, ValueError):
            continue
    return stats


def query_xray_stats_readonly(
    runner: CommandRunner,
    api_addr: str = "127.0.0.1:61000",
    *,
    container_name: str = "remnanode",
) -> dict[str, int]:
    """Query Xray StatsService strictly with reset=false so Remnawave accounting is never disturbed."""
    res = runner.run(
        [
            "docker",
            "exec",
            container_name,
            "xray",
            "api",
            "statsquery",
            f"--server={api_addr}",
            "--pattern=",
            "--reset=false",
        ],
        check=False,
        timeout=10,
    )
    if not res.ok:
        return {}
    return parse_xray_stats_json(res.stdout)


def parse_established_443_peers(ss_stdout: str) -> set[str]:
    """Parse `ss -H -tn state established '( sport = :443 )'` into peer endpoint strings."""
    peers: set[str] = set()
    for line in ss_stdout.splitlines():
        cols = line.split()
        # Standard `ss -H -tn` columns: Recv-Q Send-Q Local-Address:Port Peer-Address:Port
        if len(cols) >= 4:
            peers.add(cols[3])
    return peers


@dataclass(slots=True)
class XraySessionTracker:
    """
    Separates real user VPN sessions from short probe traffic (e.g. cp.cloudflare.com/generate_204).
    - Reads Xray counters strictly with reset=false (never resets Remnawave's counters).
    - Computes safe non-negative deltas across restarts (cur < prev -> delta = cur).
    - Classifies a user as 'real_active' when delta >= real_user_bytes_threshold (default 64 KiB)
      OR when the user carries sustained non-zero traffic across >= 2 consecutive windows.
    - Classifies a user as 'probe_only' when 0 < delta <= probe_bytes_ceiling (default 16 KiB)
      in a single isolated window.
    - Returns ONLY privacy-preserving aggregate counts and throughput (no PII / no domain logs).
    """

    real_user_bytes_threshold: int = 65536
    probe_bytes_ceiling: int = 16384
    long_session_min_sec: int = 10
    _prev_stats: dict[str, int] = field(default_factory=dict)
    _prev_ts: float | None = None
    _user_active_streak: dict[str, int] = field(default_factory=dict)
    _peer_first_seen: dict[str, float] = field(default_factory=dict)

    def update(
        self,
        current_stats: dict[str, int],
        *,
        established_peers: set[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.monotonic()
        elapsed = max(1.0, ts - self._prev_ts) if self._prev_ts is not None else None

        user_deltas: dict[str, int] = {}
        inbounds: dict[str, dict[str, int]] = {}
        outbounds: dict[str, dict[str, int]] = {}

        if self._prev_stats:
            for name, cur_val in current_stats.items():
                prev_val = self._prev_stats.get(name, 0)
                delta = cur_val - prev_val if cur_val >= prev_val else cur_val
                if delta < 0:
                    delta = 0

                if m := USER_STAT_RE.match(name):
                    uid = m.group(1)
                    user_deltas[uid] = user_deltas.get(uid, 0) + delta
                elif m := INBOUND_STAT_RE.match(name):
                    tag, direction = m.group(1), m.group(2)
                    inbounds.setdefault(tag, {"uplink_bytes": 0, "downlink_bytes": 0})[f"{direction}_bytes"] += delta
                elif m := OUTBOUND_STAT_RE.match(name):
                    tag, direction = m.group(1), m.group(2)
                    outbounds.setdefault(tag, {"uplink_bytes": 0, "downlink_bytes": 0})[f"{direction}_bytes"] += delta

        real_active = 0
        probe_only = 0
        moderate = 0
        next_streak: dict[str, int] = {}

        for uid, delta_bytes in user_deltas.items():
            if delta_bytes <= 0:
                continue
            streak = self._user_active_streak.get(uid, 0) + 1
            next_streak[uid] = streak
            if delta_bytes >= self.real_user_bytes_threshold or streak >= 2:
                real_active += 1
            elif delta_bytes <= self.probe_bytes_ceiling:
                probe_only += 1
            else:
                moderate += 1

        self._user_active_streak = next_streak
        self._prev_stats = dict(current_stats)
        self._prev_ts = ts

        # Cross-check long-lived TCP :443 sockets (age >= long_session_min_sec)
        long_sessions = 0
        total_tcp_443 = 0
        if established_peers is not None:
            total_tcp_443 = len(established_peers)
            updated_peers: dict[str, float] = {}
            for peer in established_peers:
                first_seen = self._peer_first_seen.get(peer, ts)
                updated_peers[peer] = first_seen
                if (ts - first_seen) >= self.long_session_min_sec:
                    long_sessions += 1
            self._peer_first_seen = updated_peers

        def _with_bps(buckets: dict[str, dict[str, int]]) -> dict[str, dict[str, Any]]:
            out: dict[str, dict[str, Any]] = {}
            for tag, vals in sorted(buckets.items()):
                up = vals["uplink_bytes"]
                dn = vals["downlink_bytes"]
                out[tag] = {
                    "uplink_bytes": up,
                    "downlink_bytes": dn,
                    "uplink_bps": int((up * 8) / elapsed) if elapsed else 0,
                    "downlink_bps": int((dn * 8) / elapsed) if elapsed else 0,
                }
            return out

        return {
            "window_sec": round(elapsed, 2) if elapsed is not None else 0.0,
            "online_with_traffic": real_active + moderate + probe_only,
            "real_active_users": real_active,
            "moderate_users": moderate,
            "probe_only_users": probe_only,
            "tcp_443_established": total_tcp_443,
            "long_tcp_sessions": long_sessions,
            "inbounds": _with_bps(inbounds),
            "outbounds": _with_bps(outbounds),
        }


def collect_full_metrics(
    cfg: NodeConfig,
    runner: CommandRunner,
    tracker: XraySessionTracker,
    *,
    prev_cpu: dict[str, int] | None = None,
    xray_fetcher: Callable[[], dict[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Collect unified node metrics snapshot for CLI status and Monitoring Core API."""
    sys_metrics, cur_cpu = read_system_metrics(prev_cpu=prev_cpu)
    raw_xray = xray_fetcher() if xray_fetcher else query_xray_stats_readonly(runner, cfg.telemetry.xray_api_addr)
    ss_res = runner.run(["ss", "-H", "-tn", "state", "established", "( sport = :443 )"], check=False, timeout=5)
    peers = parse_established_443_peers(ss_res.stdout) if ss_res.ok else set()
    sessions = tracker.update(raw_xray, established_peers=peers)
    fw_counters = read_firewall_counters(runner)
    fb_metrics = read_fallback_metrics()

    snapshot = {
        "node_id": cfg.node.id,
        "fqdn": cfg.node.fqdn,
        "system": sys_metrics,
        "sessions": sessions,
        "firewall": fw_counters,
        "fallback": fb_metrics,
    }
    return snapshot, cur_cpu
