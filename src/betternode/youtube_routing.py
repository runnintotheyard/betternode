"""Automatic YouTube egress routing via Google GeoCheck with stickiness, stale safety, and Core events."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Iterator, Sequence

from betternode.config import AddressRole, NodeConfig
from betternode.models import PlanStep, StateError, ValidationError
from betternode.network import _extract_ip, discover_local_addresses
from betternode.routing_compiler import ServiceRouteOverride
from betternode.shell import CommandRunner
from betternode.state import DEFAULT_STATE_DIR, StateStore, atomic_write_json, atomic_write_text, utc_now_iso

try:
    import fcntl
except ImportError:  # Windows test hosts
    fcntl = None  # type: ignore[assignment]


ROUTE_MODE_LOCAL = "local_ip"
ROUTE_MODE_DETOUR = "detour"
YOUTUBE_GEO_TARGET = "RU"

DEFAULT_CHECK_INTERVAL_SEC = 24 * 3600
DEFAULT_STALE_AFTER_SEC = 48 * 3600
DEFAULT_RETRY_ATTEMPTS = 3
DEFAULT_BACKOFF_BASE_SEC = 1.0
MAX_STORED_EVENTS = 50

DEFAULT_IP_PROBE_URL_V4 = "https://api.ipify.org?format=json"
DEFAULT_IP_PROBE_URL_V6 = "https://api6.ipify.org?format=json"
DEFAULT_IP_PROBE_URL = DEFAULT_IP_PROBE_URL_V4
DEFAULT_GOOGLE_GEO_URL = "https://www.youtube.com/"

DEFAULT_XRAY_ROUTING_OVERLAY_PATH = Path("/etc/betternode/youtube-xray-routing.json")
DEFAULT_RELOAD_HOOK_PATH = Path("/etc/betternode/youtube-route-reload")
DEFAULT_RUNTIME_LOCK_PATH = Path("/run/betternode/youtube-routing.lock")
_VALID_TAG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

_IN_PROCESS_LOCKS_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[Path, threading.Lock] = {}


class YoutubeRoutingBusyError(StateError):
    """Raised when a non-blocking YouTube GeoCheck lock is already held."""

    code = "YOUTUBE_ROUTING_BUSY"

YOUTUBE_ROUTING_DOMAINS: tuple[str, ...] = (
    "geosite:youtube",
    "domain:youtube.com",
    "domain:googlevideo.com",
    "domain:ytimg.com",
    "domain:youtu.be",
    "domain:youtube-nocookie.com",
)

# When routing YouTube via Russian detour outbound (ad-free API/UI), intentionally EXCLUDE
# domain:googlevideo.com (and geosite:youtube which includes it): proxying media chunks
# from RU GGC servers (rr*---sn-8ph2xajvh-*.googlevideo.com) through detour relay causes a
# repeatable ~8s stall + connection reset by peer (2026-12-25 RCA). Keeping API/UI on
# detour relay disables ads while allowing EU nodes to fetch googlevideo media directly.
YOUTUBE_DETOUR_DOMAINS: tuple[str, ...] = (
    "domain:youtube.com",
    "domain:youtu.be",
    "domain:ytimg.com",
    "domain:ggpht.com",
    "domain:youtubei.googleapis.com",
    "domain:youtube-nocookie.com",
    "domain:youtube-ui.l.google.com",
    "domain:yt3.ggpht.com",
    "domain:yt4.ggpht.com",
    "domain:yt.be",
)

_EGRESS_ROLES = frozenset({"general-egress", "ai-egress", "spotify-egress"})
_YT_GL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Za-z]{2})"'),
    re.compile(r'"countryCode"\s*:\s*"([A-Za-z]{2})"'),
    re.compile(r'"GL"\s*:\s*"([A-Za-z]{2})"'),
    re.compile(r'[?&]gl=([A-Za-z]{2})\b'),
)


@dataclass(slots=True)
class CandidateAddress:
    """Usable outgoing IP candidate eligible for Google GeoCheck."""

    id: str
    ip: str
    family: int
    roles: tuple[str, ...] = ()
    interface: str | None = None

    def to_address_role(self) -> AddressRole:
        return AddressRole(id=self.id, ip=self.ip, family=self.family, roles=self.roles or ("general-egress",))


@dataclass(slots=True)
class GeoCheckOutcome:
    """Result of probing a single outgoing IP for reachability and Google Geo."""

    ip: str
    address_id: str | None
    family: int
    ok: bool
    reachable: bool
    google_geo: str | None
    observed_ip: str | None = None
    attempts: int = 1
    latency_ms: float | None = None
    error: str | None = None
    checked_at: str = ""

    @property
    def is_ru_eligible(self) -> bool:
        return self.ok and self.reachable and (self.google_geo or "").upper() == YOUTUBE_GEO_TARGET

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "address_id": self.address_id,
            "family": self.family,
            "ok": self.ok,
            "reachable": self.reachable,
            "google_geo": self.google_geo,
            "observed_ip": self.observed_ip,
            "is_ru_eligible": self.is_ru_eligible,
            "attempts": self.attempts,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "error": self.error,
            "checked_at": self.checked_at,
        }


@dataclass(slots=True)
class YoutubeRouteState:
    """Persisted state of the active YouTube egress routing decision."""

    route_mode: str = ROUTE_MODE_DETOUR
    selected_ip: str | None = None
    selected_address_id: str | None = None
    selected_geo: str | None = None
    selected_family: int | None = None
    ip_geos: dict[str, str | None] = field(default_factory=dict)
    last_checked_at: str | None = None
    last_confirmed_at: str | None = None
    stale: bool = False
    warnings: list[str] = field(default_factory=list)
    last_probes: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_mode": self.route_mode,
            "selected_ip": self.selected_ip,
            "selected_address_id": self.selected_address_id,
            "selected_geo": self.selected_geo,
            "selected_family": self.selected_family,
            "ip_geos": dict(self.ip_geos),
            "last_checked_at": self.last_checked_at,
            "last_confirmed_at": self.last_confirmed_at,
            "stale": self.stale,
            "warnings": list(self.warnings),
            "last_probes": list(self.last_probes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "YoutubeRouteState":
        sel_ip = data.get("selected_ip")
        sel_fam = data.get("selected_family")
        if sel_fam is None and isinstance(sel_ip, str) and sel_ip.strip():
            try:
                sel_fam = ipaddress.ip_address(sel_ip.strip()).version
            except ValueError:
                sel_fam = None
        return cls(
            route_mode=str(data.get("route_mode", ROUTE_MODE_DETOUR)),
            selected_ip=sel_ip,
            selected_address_id=data.get("selected_address_id"),
            selected_geo=data.get("selected_geo"),
            selected_family=int(sel_fam) if sel_fam is not None else None,
            ip_geos=dict(data.get("ip_geos") or {}),
            last_checked_at=data.get("last_checked_at"),
            last_confirmed_at=data.get("last_confirmed_at"),
            stale=bool(data.get("stale", False)),
            warnings=[str(w) for w in (data.get("warnings") or [])],
            last_probes=list(data.get("last_probes") or []),
        )


@dataclass(slots=True)
class YoutubeRouteEvent:
    """Structured Core event emitted when YouTube geolocation or route actually changes."""

    event_id: str
    timestamp: str
    event_type: str
    node_id: str
    old_route: str | None
    new_route: str
    old_ip: str | None
    new_ip: str | None
    old_geo: str | None
    new_geo: str | None
    geo_changes: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "node_id": self.node_id,
            "old_route": self.old_route,
            "new_route": self.new_route,
            "old_ip": self.old_ip,
            "new_ip": self.new_ip,
            "old_geo": self.old_geo,
            "new_geo": self.new_geo,
            "geo_changes": list(self.geo_changes),
            "reason": self.reason,
        }


@dataclass(slots=True)
class YoutubeReconcileResult:
    """Outcome of a single YouTube routing reconciliation pass."""

    ok: bool
    route_mode: str
    selected_ip: str | None
    selected_address_id: str | None
    selected_geo: str | None
    selected_family: int | None
    route_changed: bool
    geo_changed: bool
    config_rebuilt: bool
    stale: bool
    warnings: list[str]
    probes: list[GeoCheckOutcome]
    events: list[YoutubeRouteEvent]
    routing_config_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "route_mode": self.route_mode,
            "selected_ip": self.selected_ip,
            "selected_address_id": self.selected_address_id,
            "selected_geo": self.selected_geo,
            "selected_family": self.selected_family,
            "route_changed": self.route_changed,
            "geo_changed": self.geo_changed,
            "config_rebuilt": self.config_rebuilt,
            "stale": self.stale,
            "warnings": list(self.warnings),
            "probes": [p.to_dict() for p in self.probes],
            "events": [e.to_dict() for e in self.events],
            "routing_config_path": self.routing_config_path,
        }


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_ip(raw: str) -> str:
    """Normalize IPv4/IPv6 string to canonical RFC 5952 form."""
    return str(ipaddress.ip_address(raw.strip()))


def youtube_state_file(state: StateStore) -> Path:
    return state.root / "youtube_routing.json"


def youtube_xray_routing_file(state: StateStore) -> Path:
    if state.root.resolve() == DEFAULT_STATE_DIR.resolve():
        return DEFAULT_XRAY_ROUTING_OVERLAY_PATH
    return state.root / "youtube-xray-routing.json"


def youtube_lock_file(state: StateStore, *, lock_path: Path | None = None) -> Path:
    if lock_path is not None:
        return lock_path
    if state.root.resolve() == DEFAULT_STATE_DIR.resolve() and DEFAULT_RUNTIME_LOCK_PATH.parent.is_dir():
        return DEFAULT_RUNTIME_LOCK_PATH
    return state.root / "youtube-routing.lock"


@contextmanager
def youtube_routing_lock(
    state: StateStore,
    *,
    lock_path: Path | None = None,
    blocking: bool = True,
) -> Iterator[None]:
    """Dedicated lock for YouTube GeoCheck so global state.lock() is never held across curl/sleep."""
    target = youtube_lock_file(state, lock_path=lock_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)

    with _IN_PROCESS_LOCKS_GUARD:
        tlock = _IN_PROCESS_LOCKS.setdefault(target, threading.Lock())

    if not tlock.acquire(blocking=blocking):
        raise YoutubeRoutingBusyError(
            "Another YouTube GeoCheck reconciliation is already in progress.",
            hint="Wait for the active check to finish and retry.",
        )

    try:
        with open(target, "a+", encoding="utf-8") as handle:
            if fcntl is not None:
                flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    fcntl.flock(handle.fileno(), flags)
                except BlockingIOError as exc:
                    raise YoutubeRoutingBusyError(
                        "Another YouTube GeoCheck reconciliation is already in progress.",
                        hint="Wait for the active check to finish and retry.",
                    ) from exc
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        tlock.release()


def parse_google_geo_response(text: str) -> str | None:
    """Extract 2-letter ISO country code from Google/YouTube HTML, redirect URL, or JSON probe."""
    stripped = text.strip()
    if not stripped:
        return None

    try:
        payload = json.loads(stripped)
        if isinstance(payload, dict):
            for key in ("google_geo", "country", "countryCode", "gl"):
                val = payload.get(key)
                if isinstance(val, str):
                    code = val.strip().upper()
                    if len(code) == 2 and code.isalpha() and code.isascii():
                        return code
    except json.JSONDecodeError:
        pass

    for pattern in _YT_GL_PATTERNS:
        match = pattern.search(stripped)
        if match:
            code = match.group(1).upper()
            if len(code) == 2 and code.isalpha() and code.isascii():
                return code
    return None


def discover_candidate_addresses(cfg: NodeConfig, runner: CommandRunner) -> list[CandidateAddress]:
    """Return all usable outgoing IP addresses on the node in deterministic order."""
    allowed_families = {4, 6} if cfg.network.ipv6.egress == "enabled" else {4}

    live_global_by_ip: dict[str, str] = {}
    ip_res = runner.run(["ip", "-j", "addr", "show"], check=False, timeout=10)
    if ip_res.ok and ip_res.stdout.strip():
        try:
            for item in discover_local_addresses(runner):
                if item.scope != "global" or item.family not in allowed_families:
                    continue
                try:
                    parsed = ipaddress.ip_address(item.ip.strip())
                except ValueError:
                    continue
                if parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_unspecified:
                    continue
                live_global_by_ip.setdefault(str(parsed), item.interface)
        except Exception:
            live_global_by_ip = {}

    candidates: list[CandidateAddress] = []
    seen_ips: set[str] = set()

    configured = [a for a in cfg.network.addresses if a.family in allowed_families]
    # Priority order for trusted services (YouTube/Google):
    # 1) Egress addresses FIRST (if both egress and ingress are Google RU, ALWAYS prefer egress)
    # 2) Ingress-only addresses SECOND (trusted fallback only; general internet never uses ingress)
    egress_configured = [a for a in configured if any(r in _EGRESS_ROLES for r in a.roles)]
    ingress_only_configured = [
        a for a in configured if "ingress" in a.roles and not any(r in _EGRESS_ROLES for r in a.roles)
    ]
    source_configured = [*egress_configured, *ingress_only_configured] if (egress_configured or ingress_only_configured) else configured

    for addr in source_configured:
        try:
            norm_ip = normalize_ip(addr.ip)
        except ValueError:
            continue
        # When live interface inspection returned global addresses, skip absent IPs.
        if live_global_by_ip and norm_ip not in live_global_by_ip:
            continue
        if norm_ip in seen_ips:
            continue
        seen_ips.add(norm_ip)
        candidates.append(
            CandidateAddress(
                id=addr.id,
                ip=norm_ip,
                family=addr.family,
                roles=addr.roles,
                interface=live_global_by_ip.get(norm_ip),
            )
        )

    if not candidates and live_global_by_ip:
        for idx, (ip_str, iface) in enumerate(live_global_by_ip.items()):
            fam = ipaddress.ip_address(ip_str).version
            candidates.append(
                CandidateAddress(
                    id=f"auto-{iface}-{idx}",
                    ip=ip_str,
                    family=fam,
                    roles=("general-egress",),
                    interface=iface,
                )
            )

    return candidates


def probe_google_geo_for_address(
    addr: CandidateAddress,
    runner: CommandRunner,
    *,
    ip_probe_url: str | None = None,
    ip_probe_url_v6: str = DEFAULT_IP_PROBE_URL_V6,
    google_geo_url: str = DEFAULT_GOOGLE_GEO_URL,
    now_iso: str | None = None,
) -> GeoCheckOutcome:
    """Verify actual outgoing IP reachability and Google Geo for a single source IP."""
    ts = now_iso or utc_now_iso()
    expected_ip = normalize_ip(addr.ip)
    family_flag = "-6" if addr.family == 6 else "-4"
    effective_ip_probe_url = ip_probe_url or (ip_probe_url_v6 if addr.family == 6 else DEFAULT_IP_PROBE_URL_V4)
    started = time.monotonic()

    ip_res = runner.run(
        [
            "curl",
            family_flag,
            "-fsS",
            "--interface",
            expected_ip,
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            effective_ip_probe_url,
        ],
        check=False,
        timeout=15,
    )
    if not ip_res.ok:
        return GeoCheckOutcome(
            ip=expected_ip,
            address_id=addr.id,
            family=addr.family,
            ok=False,
            reachable=False,
            google_geo=None,
            latency_ms=(time.monotonic() - started) * 1000.0,
            error=(ip_res.stderr or ip_res.stdout or "IP egress probe failed").strip()[:200],
            checked_at=ts,
        )

    observed_ip = _extract_ip(ip_res.stdout)
    if not observed_ip:
        return GeoCheckOutcome(
            ip=expected_ip,
            address_id=addr.id,
            family=addr.family,
            ok=False,
            reachable=False,
            google_geo=None,
            latency_ms=(time.monotonic() - started) * 1000.0,
            error="Could not parse external IP from probe response",
            checked_at=ts,
        )

    if observed_ip != expected_ip:
        # Definite routing mismatch (traffic exited via a different IP), not a transient probe error.
        return GeoCheckOutcome(
            ip=expected_ip,
            address_id=addr.id,
            family=addr.family,
            ok=True,
            reachable=False,
            google_geo=None,
            observed_ip=observed_ip,
            latency_ms=(time.monotonic() - started) * 1000.0,
            error=f"Route mismatch: expected {expected_ip}, observed {observed_ip}",
            checked_at=ts,
        )

    geo_res = runner.run(
        [
            "curl",
            family_flag,
            "-fsSL",
            "--interface",
            expected_ip,
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "-A",
            "Mozilla/5.0",
            google_geo_url,
        ],
        check=False,
        timeout=15,
    )
    latency_ms = (time.monotonic() - started) * 1000.0
    if not geo_res.ok:
        return GeoCheckOutcome(
            ip=expected_ip,
            address_id=addr.id,
            family=addr.family,
            ok=False,
            reachable=False,
            google_geo=None,
            observed_ip=observed_ip,
            latency_ms=latency_ms,
            error=(geo_res.stderr or geo_res.stdout or "Google GeoCheck request failed").strip()[:200],
            checked_at=ts,
        )

    google_geo = parse_google_geo_response(geo_res.stdout)
    if not google_geo:
        return GeoCheckOutcome(
            ip=expected_ip,
            address_id=addr.id,
            family=addr.family,
            ok=False,
            reachable=True,
            google_geo=None,
            observed_ip=observed_ip,
            latency_ms=latency_ms,
            error="Could not parse Google Geo country from response",
            checked_at=ts,
        )

    return GeoCheckOutcome(
        ip=expected_ip,
        address_id=addr.id,
        family=addr.family,
        ok=True,
        reachable=True,
        google_geo=google_geo,
        observed_ip=observed_ip,
        latency_ms=latency_ms,
        error=None,
        checked_at=ts,
    )


def run_google_geocheck_with_retry(
    addr: CandidateAddress,
    runner: CommandRunner,
    *,
    probe_fn: Callable[[CandidateAddress], GeoCheckOutcome] | None = None,
    max_attempts: int = DEFAULT_RETRY_ATTEMPTS,
    backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    ip_probe_url: str | None = None,
    ip_probe_url_v6: str = DEFAULT_IP_PROBE_URL_V6,
    google_geo_url: str = DEFAULT_GOOGLE_GEO_URL,
    now_iso: str | None = None,
) -> GeoCheckOutcome:
    """Execute Google GeoCheck with exponential backoff retries on transient probe errors."""
    attempts_limit = max(1, max_attempts)
    last_outcome: GeoCheckOutcome | None = None

    for attempt in range(attempts_limit):
        if probe_fn is not None:
            outcome = probe_fn(addr)
        else:
            outcome = probe_google_geo_for_address(
                addr,
                runner,
                ip_probe_url=ip_probe_url,
                ip_probe_url_v6=ip_probe_url_v6,
                google_geo_url=google_geo_url,
                now_iso=now_iso,
            )
        outcome.attempts = attempt + 1
        last_outcome = outcome
        if outcome.ok:
            return outcome
        if attempt + 1 < attempts_limit and backoff_base_sec > 0:
            sleep_fn(backoff_base_sec * (2**attempt))

    assert last_outcome is not None
    return last_outcome


def render_youtube_xray_routing(
    route_mode: str,
    selected_ip: str | None = None,
    selected_address_id: str | None = None,
    *,
    selected_family: int | None = None,
    detour_tag: str = ROUTE_MODE_DETOUR,
) -> str:
    """Render deterministic Xray routing fragment (no timestamps so no-op comparisons stay pure)."""
    if route_mode == ROUTE_MODE_LOCAL and selected_ip:
        norm_ip = normalize_ip(selected_ip)
        family = selected_family or ipaddress.ip_address(norm_ip).version
        domain_strategy = "UseIPv6" if family == 6 else "UseIPv4"
        outbound: dict[str, Any] | None = {
            "tag": "youtube-local",
            "protocol": "freedom",
            "sendThrough": norm_ip,
            "settings": {"domainStrategy": domain_strategy},
        }
        outbound_tag = "youtube-local"
    else:
        norm_ip = None
        family = None
        outbound = None
        outbound_tag = detour_tag

    domains = YOUTUBE_ROUTING_DOMAINS if route_mode == ROUTE_MODE_LOCAL else YOUTUBE_DETOUR_DOMAINS

    payload: dict[str, Any] = {
        "route_mode": route_mode,
        "selected_ip": norm_ip,
        "selected_address_id": selected_address_id if route_mode == ROUTE_MODE_LOCAL else None,
        "selected_family": family,
        "outbound": outbound,
        "routing_rule": {
            "type": "field",
            "domain": list(domains),
            "outboundTag": outbound_tag,
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def validate_youtube_xray_routing(
    rendered_xray: str,
    *,
    detour_tag: str = ROUTE_MODE_DETOUR,
    xray_config_path: Path | None = None,
) -> dict[str, Any]:
    """Validate rendered Xray routing overlay and confirm detour_tag exists when Xray config is provided."""
    try:
        payload = json.loads(rendered_xray)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid YouTube Xray routing JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValidationError("YouTube Xray routing payload must be a JSON object")

    rule = payload.get("routing_rule")
    if not isinstance(rule, dict) or not isinstance(rule.get("domain"), list) or not rule["domain"]:
        raise ValidationError("YouTube Xray routing_rule must contain a non-empty domain list")

    mode = payload.get("route_mode")
    outbound_tag = str(rule.get("outboundTag") or "").strip()
    if mode == ROUTE_MODE_LOCAL:
        outbound = payload.get("outbound")
        if not isinstance(outbound, dict) or outbound.get("tag") != "youtube-local":
            raise ValidationError("local_ip route requires 'youtube-local' outbound")
        if outbound.get("protocol") != "freedom":
            raise ValidationError("youtube-local outbound must use 'freedom' protocol")
        send_through = str(outbound.get("sendThrough") or "").strip()
        try:
            ipaddress.ip_address(send_through)
        except ValueError as exc:
            raise ValidationError(f"Invalid sendThrough IP in youtube-local outbound: {send_through!r}") from exc
        strategy = (outbound.get("settings") or {}).get("domainStrategy")
        if strategy not in {"UseIPv4", "UseIPv6"}:
            raise ValidationError(f"Unsupported domainStrategy {strategy!r} in youtube-local outbound")
        if outbound_tag != "youtube-local":
            raise ValidationError(f"local_ip routing_rule outboundTag must be 'youtube-local', got {outbound_tag!r}")
    elif mode == ROUTE_MODE_DETOUR:
        if payload.get("outbound") is not None:
            raise ValidationError("detour route must not define a local freedom outbound")
        if not outbound_tag or not _VALID_TAG_RE.fullmatch(outbound_tag) or outbound_tag != detour_tag:
            raise ValidationError(f"Invalid detour outboundTag {outbound_tag!r}; expected {detour_tag!r}")
        if xray_config_path is not None:
            if not xray_config_path.is_file():
                raise ValidationError(f"Xray config not found for detour_tag verification: {xray_config_path}")
            try:
                xray_cfg = json.loads(xray_config_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValidationError(f"Failed to parse Xray config {xray_config_path}: {exc}") from exc
            outbounds = xray_cfg.get("outbounds")
            if not isinstance(outbounds, list):
                raise ValidationError(f"Xray config {xray_config_path} lacks an 'outbounds' list")
            tags = {str(o.get("tag", "")).strip() for o in outbounds if isinstance(o, dict)}
            if detour_tag not in tags:
                raise ValidationError(
                    f"Target detour outbound tag {detour_tag!r} not found in {xray_config_path} (tags={sorted(tags)})"
                )
    else:
        raise ValidationError(f"Unsupported YouTube route_mode: {mode!r}")

    return payload


def make_default_apply_routing_fn(
    runner: CommandRunner,
    state: StateStore,
    *,
    overlay_path: Path | None = None,
    detour_tag: str = ROUTE_MODE_DETOUR,
    xray_config_path: Path | None = None,
    reload_cmd: Sequence[str] | None = None,
) -> Callable[[YoutubeRouteState, str], None]:
    """Build real default Xray overlay applier (validates, writes atomically, runs optional reload hook)."""
    target_overlay = overlay_path or youtube_xray_routing_file(state)

    def _apply(_new_state: YoutubeRouteState, rendered_xray: str) -> None:
        validate_youtube_xray_routing(
            rendered_xray,
            detour_tag=detour_tag,
            xray_config_path=xray_config_path,
        )
        existing = target_overlay.read_text(encoding="utf-8", errors="replace") if target_overlay.is_file() else None
        if existing != rendered_xray:
            atomic_write_text(target_overlay, rendered_xray, mode=0o644)

        if reload_cmd:
            runner.run(list(reload_cmd), check=True, timeout=30)
        elif DEFAULT_RELOAD_HOOK_PATH.is_file() and os.access(DEFAULT_RELOAD_HOOK_PATH, os.X_OK):
            runner.run([str(DEFAULT_RELOAD_HOOK_PATH), str(target_overlay)], check=True, timeout=30)

    return _apply


def render_youtube_route_systemd_units(
    bin_path: str = "/usr/local/bin/betternode",
    config_path: str = "/etc/betternode/node.toml",
) -> dict[str, str]:
    """Render 24h systemd service + timer for periodic Google GeoCheck & YouTube routing."""
    service = f"""[Unit]
Description=BetterNode 1.6.18 YouTube Google GeoCheck & Route Reconciliation
After=network-online.target betternode-network.service
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=5min
ExecStart={bin_path} --config {config_path} youtube-route --check
"""
    timer = """[Unit]
Description=Run BetterNode YouTube Google GeoCheck every 24 hours

[Timer]
OnBootSec=2min
OnUnitActiveSec=24h
RandomizedDelaySec=15m
AccuracySec=5min
Persistent=true

[Install]
WantedBy=timers.target
"""
    return {
        "betternode-youtube-route.service": service,
        "betternode-youtube-route.timer": timer,
    }


def _load_stored_payload(state: StateStore) -> tuple[YoutubeRouteState | None, list[dict[str, Any]]]:
    path = youtube_state_file(state)
    if not path.is_file():
        return None, []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None, []
    state_raw = raw.get("state")
    events_raw = raw.get("events") or []
    prev_state = YoutubeRouteState.from_dict(state_raw) if isinstance(state_raw, dict) else None
    return prev_state, [e for e in events_raw if isinstance(e, dict)]


def inspect_youtube_routing(
    state: StateStore,
    *,
    now: datetime | None = None,
    stale_after_sec: int = DEFAULT_STALE_AFTER_SEC,
) -> dict[str, Any]:
    """Return current persisted YouTube routing state and recent events, dynamically flagging age staleness."""
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    stored, events = _load_stored_payload(state)
    if stored is None:
        current = YoutubeRouteState(
            route_mode=ROUTE_MODE_DETOUR,
            selected_ip=None,
            selected_address_id=None,
            selected_geo=None,
            stale=False,
            warnings=[],
        )
    else:
        current = stored
        confirmed_dt = _parse_iso_utc(current.last_confirmed_at)
        if confirmed_dt is not None and (now_dt - confirmed_dt).total_seconds() > stale_after_sec:
            current.stale = True
            age_hours = int((now_dt - confirmed_dt).total_seconds() // 3600)
            age_warn = f"YouTube GeoCheck confirmation is {age_hours}h old (stale)"
            if age_warn not in current.warnings:
                current.warnings.append(age_warn)

    return {
        "state": current.to_dict(),
        "events": events,
        "routing_config_path": str(youtube_xray_routing_file(state)),
    }


def _build_change_reason(
    prev_state: YoutubeRouteState,
    new_state: YoutubeRouteState,
    geo_changes: list[dict[str, Any]],
) -> str:
    parts: list[str] = []
    if geo_changes:
        desc = ", ".join(f"{c['ip']} {c['old_geo']}->{c['new_geo']}" for c in geo_changes)
        parts.append(f"Google Geo changed ({desc})")
    if prev_state.route_mode != new_state.route_mode or prev_state.selected_ip != new_state.selected_ip:
        old_target = prev_state.selected_ip or prev_state.route_mode
        new_target = new_state.selected_ip or new_state.route_mode
        parts.append(f"YouTube route {old_target} -> {new_target}")
    return "; ".join(parts) or "YouTube routing state updated"


def reconcile_youtube_routing(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    probe_fn: Callable[[CandidateAddress], GeoCheckOutcome] | None = None,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    apply_routing_fn: Callable[[YoutubeRouteState, str], None] | None = None,
    routing_config_path: Path | None = None,
    detour_tag: str = ROUTE_MODE_DETOUR,
    xray_config_path: Path | None = None,
    reload_cmd: Sequence[str] | None = None,
    max_attempts: int = DEFAULT_RETRY_ATTEMPTS,
    backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    stale_after_sec: int = DEFAULT_STALE_AFTER_SEC,
    now: datetime | None = None,
    acquire_lock: bool = True,
    non_blocking: bool = False,
    lock_path: Path | None = None,
    dry_run: bool = False,
) -> YoutubeReconcileResult:
    """Run Google GeoCheck across eligible outgoing IPs and idempotently reconcile YouTube routing."""
    cfg_path = routing_config_path or youtube_xray_routing_file(state)
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = _format_iso_utc(now_dt)

    if dry_run:
        cur = inspect_youtube_routing(state, now=now_dt, stale_after_sec=stale_after_sec)["state"]
        return YoutubeReconcileResult(
            ok=True,
            route_mode=cur["route_mode"],
            selected_ip=cur["selected_ip"],
            selected_address_id=cur["selected_address_id"],
            selected_geo=cur["selected_geo"],
            selected_family=cur.get("selected_family"),
            route_changed=False,
            geo_changed=False,
            config_rebuilt=False,
            stale=bool(cur["stale"]),
            warnings=list(cur["warnings"]),
            probes=[],
            events=[],
            routing_config_path=str(cfg_path),
        )

    effective_apply_fn = apply_routing_fn or make_default_apply_routing_fn(
        runner,
        state,
        overlay_path=cfg_path,
        detour_tag=detour_tag,
        xray_config_path=xray_config_path,
        reload_cmd=reload_cmd,
    )

    def _run_locked() -> YoutubeReconcileResult:
        state.ensure_dirs()
        prev_state, stored_events = _load_stored_payload(state)
        candidates = discover_candidate_addresses(cfg, runner)
        probes: list[GeoCheckOutcome] = [
            run_google_geocheck_with_retry(
                cand,
                runner,
                probe_fn=probe_fn,
                max_attempts=max_attempts,
                backoff_base_sec=backoff_base_sec,
                sleep_fn=sleep_fn,
                now_iso=now_iso,
            )
            for cand in candidates
        ]
        probe_by_ip = {p.ip: p for p in probes}
        failed_probes = [p for p in probes if not p.ok]
        eligible_probes = [p for p in probes if p.is_ru_eligible]

        warnings: list[str] = []
        stale = False
        prev_ip_geos = dict(prev_state.ip_geos) if prev_state is not None else {}
        new_ip_geos = dict(prev_ip_geos)
        geo_changes: list[dict[str, Any]] = []

        for p in probes:
            if p.ok and p.google_geo:
                old_geo = prev_ip_geos.get(p.ip)
                if prev_state is not None and old_geo is not None and old_geo != p.google_geo:
                    geo_changes.append({"ip": p.ip, "old_geo": old_geo, "new_geo": p.google_geo})
                new_ip_geos[p.ip] = p.google_geo
            elif not p.ok:
                # Never overwrite last confirmed geo on probe error.
                warnings.append(f"GeoCheck error for {p.ip} after {p.attempts} attempt(s): {p.error or 'unknown error'}")

        selected_mode = ROUTE_MODE_DETOUR
        selected_ip: str | None = None
        selected_addr_id: str | None = None
        selected_geo: str | None = None
        selected_family: int | None = None
        last_confirmed_at: str | None = prev_state.last_confirmed_at if prev_state else None

        prev_selected_ip: str | None = None
        if prev_state is not None and prev_state.selected_ip:
            try:
                prev_selected_ip = normalize_ip(prev_state.selected_ip)
            except ValueError:
                prev_selected_ip = prev_state.selected_ip

        if not candidates:
            selected_mode = ROUTE_MODE_DETOUR
            warnings.append("No eligible outgoing IP addresses discovered; using detour")
            last_confirmed_at = now_iso
        elif prev_state is not None and prev_state.route_mode == ROUTE_MODE_LOCAL and prev_selected_ip:
            active_probe = probe_by_ip.get(prev_selected_ip)
            if active_probe is not None and active_probe.is_ru_eligible:
                # Stickiness: keep currently active RU IP as long as it remains valid.
                selected_mode = ROUTE_MODE_LOCAL
                selected_ip = active_probe.ip
                selected_addr_id = active_probe.address_id
                selected_geo = YOUTUBE_GEO_TARGET
                selected_family = active_probe.family
                last_confirmed_at = now_iso
            elif active_probe is not None and not active_probe.ok:
                # GeoCheck error is NOT a confirmed country change: preserve last confirmed route with stale marker.
                selected_mode = prev_state.route_mode
                selected_ip = prev_selected_ip
                selected_addr_id = prev_state.selected_address_id
                selected_geo = prev_state.selected_geo
                selected_family = prev_state.selected_family
                stale = True
                warnings.append(
                    f"Preserving last confirmed YouTube local IP {prev_selected_ip} due to GeoCheck error (stale)"
                )
            else:
                # Active IP is confirmed non-RU, unreachable/mismatched, or removed -> recalculate.
                if eligible_probes:
                    chosen = eligible_probes[0]
                    selected_mode = ROUTE_MODE_LOCAL
                    selected_ip = chosen.ip
                    selected_addr_id = chosen.address_id
                    selected_geo = YOUTUBE_GEO_TARGET
                    selected_family = chosen.family
                    last_confirmed_at = now_iso
                else:
                    selected_mode = ROUTE_MODE_DETOUR
                    if failed_probes:
                        stale = True
                        warnings.append("Other candidate GeoCheck(s) failed; falling back safely to detour (stale)")
                    else:
                        last_confirmed_at = now_iso
        else:
            if eligible_probes:
                chosen = eligible_probes[0]
                selected_mode = ROUTE_MODE_LOCAL
                selected_ip = chosen.ip
                selected_addr_id = chosen.address_id
                selected_geo = YOUTUBE_GEO_TARGET
                selected_family = chosen.family
                last_confirmed_at = now_iso
            else:
                selected_mode = ROUTE_MODE_DETOUR
                if failed_probes:
                    stale = True
                    warnings.append("GeoCheck error(s) prevented full confirmation; keeping detour (stale)")
                else:
                    last_confirmed_at = now_iso

        confirmed_dt = _parse_iso_utc(last_confirmed_at)
        if confirmed_dt is not None and (now_dt - confirmed_dt).total_seconds() > stale_after_sec:
            stale = True
            age_hours = int((now_dt - confirmed_dt).total_seconds() // 3600)
            warnings.append(f"Last confirmed YouTube GeoCheck is {age_hours}h old (stale)")

        new_state = YoutubeRouteState(
            route_mode=selected_mode,
            selected_ip=selected_ip,
            selected_address_id=selected_addr_id,
            selected_geo=selected_geo,
            selected_family=selected_family,
            ip_geos=new_ip_geos,
            last_checked_at=now_iso,
            last_confirmed_at=last_confirmed_at,
            stale=stale,
            warnings=warnings,
            last_probes=[p.to_dict() for p in probes],
        )

        route_changed = prev_state is not None and (
            prev_state.route_mode != new_state.route_mode or prev_selected_ip != new_state.selected_ip
        )
        geo_changed = prev_state is not None and len(geo_changes) > 0

        emitted_events: list[YoutubeRouteEvent] = []
        if prev_state is not None and (route_changed or geo_changed):
            event_type = "route_changed" if route_changed else "geo_changed"
            digest = hashlib.sha256(
                f"{now_iso}|{cfg.node.id}|{prev_state.route_mode}|{prev_selected_ip}|{new_state.route_mode}|{new_state.selected_ip}|{len(stored_events)}".encode(
                    "utf-8"
                )
            ).hexdigest()[:10]
            evt = YoutubeRouteEvent(
                event_id=f"yt-{now_dt.strftime('%Y%m%dT%H%M%SZ')}-{digest}",
                timestamp=now_iso,
                event_type=event_type,
                node_id=cfg.node.id,
                old_route=prev_state.route_mode,
                new_route=new_state.route_mode,
                old_ip=prev_selected_ip,
                new_ip=new_state.selected_ip,
                old_geo=prev_state.selected_geo,
                new_geo=new_state.selected_geo,
                geo_changes=geo_changes,
                reason=_build_change_reason(prev_state, new_state, geo_changes),
            )
            emitted_events.append(evt)
            stored_events.append(evt.to_dict())
            if len(stored_events) > MAX_STORED_EVENTS:
                stored_events = stored_events[-MAX_STORED_EVENTS:]

        # Idempotent Xray/routing update: never rebuild when route config already matches.
        rendered_xray = render_youtube_xray_routing(
            new_state.route_mode,
            new_state.selected_ip,
            new_state.selected_address_id,
            selected_family=new_state.selected_family,
            detour_tag=detour_tag,
        )
        existing_xray = cfg_path.read_text(encoding="utf-8", errors="replace") if cfg_path.is_file() else None
        config_rebuilt = (existing_xray != rendered_xray) or route_changed
        if config_rebuilt:
            validate_youtube_xray_routing(
                rendered_xray,
                detour_tag=detour_tag,
                xray_config_path=xray_config_path,
            )
            atomic_write_text(cfg_path, rendered_xray, mode=0o644)
            effective_apply_fn(new_state, rendered_xray)

        atomic_write_json(
            youtube_state_file(state),
            {"state": new_state.to_dict(), "events": stored_events},
            mode=0o600,
        )

        if event_callback is not None and emitted_events:
            callback_failed = False
            for evt in emitted_events:
                try:
                    event_callback(evt.to_dict())
                except Exception as exc:
                    callback_failed = True
                    new_state.warnings.append(f"YouTube route event callback failed: {exc}")
            if callback_failed:
                atomic_write_json(
                    youtube_state_file(state),
                    {"state": new_state.to_dict(), "events": stored_events},
                    mode=0o600,
                )

        return YoutubeReconcileResult(
            ok=True,
            route_mode=new_state.route_mode,
            selected_ip=new_state.selected_ip,
            selected_address_id=new_state.selected_address_id,
            selected_geo=new_state.selected_geo,
            selected_family=new_state.selected_family,
            route_changed=route_changed,
            geo_changed=geo_changed,
            config_rebuilt=config_rebuilt,
            stale=new_state.stale,
            warnings=list(new_state.warnings),
            probes=probes,
            events=emitted_events,
            routing_config_path=str(cfg_path),
        )

    if acquire_lock:
        with youtube_routing_lock(state, lock_path=lock_path, blocking=not non_blocking):
            return _run_locked()
    return _run_locked()


def apply_youtube_routing_step(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    dry_run: bool = False,
) -> tuple[PlanStep, list[str]]:
    """Build PlanStep and warnings for `betternode apply` integration."""
    if dry_run:
        candidates = discover_candidate_addresses(cfg, runner)
        return (
            PlanStep(
                "youtube_routing",
                "reconcile",
                f"Run Google GeoCheck on {len(candidates)} outgoing IP(s) and reconcile YouTube route",
                changed=True,
                details={"candidates": [c.ip for c in candidates]},
            ),
            [],
        )

    res = reconcile_youtube_routing(
        cfg,
        runner,
        state,
        apply_routing_fn=make_default_apply_routing_fn(runner, state),
        acquire_lock=True,
    )
    target = res.selected_ip or res.route_mode
    desc = f"YouTube route={res.route_mode} (target={target}, rebuilt={res.config_rebuilt}, stale={res.stale})"
    return (
        PlanStep(
            "youtube_routing",
            "reconcile",
            desc,
            changed=res.config_rebuilt or res.route_changed,
            details={
                "route_mode": res.route_mode,
                "selected_ip": res.selected_ip,
                "selected_family": res.selected_family,
                "route_changed": res.route_changed,
                "config_rebuilt": res.config_rebuilt,
                "stale": res.stale,
            },
        ),
        res.warnings,
    )


def build_youtube_service_override(
    *,
    route_mode: str,
    selected_ip: str | None = None,
    selected_family: int = 4,
    detour_outbound_tag: str = "OUT-YOUTUBE",
    local_outbound_tag: str = "YT-LOCAL-EGRESS",
    inbound_tags: tuple[str, ...] | None = None,
) -> ServiceRouteOverride:
    """Build a declarative Tier-2 'youtube' slot override for betternode.routing_compiler.

    - When route_mode == 'local_ip' and selected_ip is set: emits a freedom outbound bound to
      selected_ip via sendThrough and routes YouTube domains directly through it.
    - When detour_outbound_tag is non-empty: routes YouTube metadata (excluding googlevideo.com)
      through detour_outbound_tag.
    - When no RU IP and no detour_outbound_tag is configured: removes the slot so YouTube falls
      back cleanly to normal DIRECT egress.
    """
    if route_mode == ROUTE_MODE_LOCAL and selected_ip:
        outbound_def: dict[str, Any] = {
            "tag": local_outbound_tag,
            "protocol": "freedom",
            "sendThrough": selected_ip,
            "settings": {
                "domainStrategy": "UseIPv6" if selected_family == 6 else "UseIPv4",
            },
        }
        return ServiceRouteOverride(
            slot="youtube",
            outbound_tag=local_outbound_tag,
            domains=YOUTUBE_ROUTING_DOMAINS,
            inbound_tags=inbound_tags,
            outbound_definition=outbound_def,
        )
    if not detour_outbound_tag.strip():
        return ServiceRouteOverride(
            slot="youtube",
            outbound_tag="DIRECT",
            domains=YOUTUBE_ROUTING_DOMAINS,
            inbound_tags=inbound_tags,
            remove=True,
        )
    return ServiceRouteOverride(
        slot="youtube",
        outbound_tag=detour_outbound_tag,
        domains=YOUTUBE_DETOUR_DOMAINS,
        inbound_tags=inbound_tags,
    )
