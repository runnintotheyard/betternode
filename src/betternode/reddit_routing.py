"""Reddit egress routing (detour primary + WARP fallback) and no-login access verification.

Why Austria -> Netherlands detour can still trigger Reddit's "Please log in / Whoa there, pardner"
block when direct Netherlands works:
  1. Missing auxiliary domains (redd.it, redditstatic.com, redditmedia.com, redditinc.com,
     redditspace.com, reddituploads.com, redgifs.com, sendbird.com, gql-fed/oauth/gateway/alb
     subdomains, plus anti-bot challenge domains if mismatched).
  2. DNS / Fastly POP / IPv6 leak: if the origin node resolves Reddit locally (or leaks its own
     IPv6) before sending traffic over the detour, Fastly sees an origin-region POP / IP mismatch.
     Routing ALL Reddit domains with domainStrategy="AsIs" (so the exit node resolves DNS itself)
     keeps DNS, POP selection, and egress IP consistent.

Policy:
  - Primary egress when direct access is blocked: detour to another clean node (e.g. NL).
  - Fallback egress: WARP (only if detour is unavailable/unconfigured or explicitly forced;
    WARP IPs frequently carry noisy reputation and are strictly a last-resort backup).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import time
from typing import Any, Callable

from betternode.config import NodeConfig
from betternode.routing_compiler import ServiceRouteOverride
from betternode.shell import CommandRunner
from betternode.state import StateStore, atomic_write_json, utc_now_iso


REDDIT_ROUTE_DIRECT = "direct"
REDDIT_ROUTE_DETOUR = "detour"
REDDIT_ROUTE_WARP = "warp"

DEFAULT_REDDIT_OVERLAY_PATH = Path("/etc/betternode/reddit-xray-routing.json")
DEFAULT_REDDIT_PROBE_URL = "https://www.reddit.com/r/all/.json?limit=1"
DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Complete Reddit domain set so no API, media, CDN, or telemetry call leaks the origin node's IP.
REDDIT_ROUTING_DOMAINS: tuple[str, ...] = (
    "geosite:reddit",
    "domain:reddit.com",
    "domain:redd.it",
    "domain:redditstatic.com",
    "domain:redditmedia.com",
    "domain:redditinc.com",
    "domain:redditspace.com",
    "domain:reddituploads.com",
    "domain:redditblog.com",
    "domain:redditstatus.com",
    "domain:redgifs.com",
    "domain:sendbird.com",
)

# Signatures used by Reddit/Fastly WAF when rejecting anonymous/no-login access from flagged IPs.
REDDIT_BLOCK_MARKERS: tuple[str, ...] = (
    "whoa there, pardner",
    "blocked due to a network policy",
    "blocked by network security",
    "try logging in or creating an account",
    "prove your humanity",
    "please log in to view",
)


@dataclass(slots=True)
class RedditProbeResult:
    """Outcome of testing anonymous (no-login) Reddit reachability via a given transport."""

    via: str  # "direct" | "detour" | "warp"
    status: str  # "accessible" | "blocked_login_required" | "error"
    http_code: int | None = None
    latency_ms: float | None = None
    reason: str | None = None
    checked_at: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "accessible"

    def to_dict(self) -> dict[str, Any]:
        return {
            "via": self.via,
            "status": self.status,
            "ok": self.ok,
            "http_code": self.http_code,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "reason": self.reason,
            "checked_at": self.checked_at,
        }


def classify_reddit_response(http_code: int | None, body: str) -> tuple[str, str | None]:
    """Classify a Reddit public JSON response without triggering false positives on network errors."""
    if http_code is None or http_code == 0:
        return "error", "No HTTP response from Reddit"
    lowered = (body or "").lower()
    for marker in REDDIT_BLOCK_MARKERS:
        if marker in lowered:
            return "blocked_login_required", f"Reddit WAF block marker detected ({marker})"
    if http_code in (403, 429):
        return "blocked_login_required", f"HTTP {http_code} from Reddit edge WAF"
    if http_code == 200:
        try:
            payload = json.loads(body)
            if isinstance(payload, dict) and payload.get("kind") == "Listing":
                return "accessible", None
        except json.JSONDecodeError:
            pass
        return "blocked_login_required", "HTTP 200 returned non-Listing response (likely HTML login/challenge wall)"
    return "error", f"Unexpected HTTP {http_code} from Reddit"


def probe_reddit_no_login(
    runner: CommandRunner,
    *,
    via: str = REDDIT_ROUTE_DIRECT,
    source_ip: str | None = None,
    proxy_url: str | None = None,
    probe_url: str = DEFAULT_REDDIT_PROBE_URL,
) -> RedditProbeResult:
    """Test whether Reddit allows anonymous (no-login) access through direct IP, detour, or WARP proxy.

    Uses a realistic browser User-Agent + Accept: application/json against /r/all/.json?limit=1
    (matching IPQuality / RegionRestrictionCheck methodology). Uses socks5h:// when proxy_url
    is a SOCKS5 endpoint so DNS resolution also happens on the exit side.
    """
    cmd = [
        "curl",
        "-4",
        "-sS",
        "-L",
        "--connect-timeout",
        "5",
        "--max-time",
        "10",
        "-H",
        f"User-Agent: {DEFAULT_BROWSER_UA}",
        "-H",
        "Accept: application/json",
        "-w",
        "\n__HTTP_CODE__:%{http_code}",
    ]
    if source_ip:
        cmd.extend(["--interface", source_ip])
    if proxy_url:
        normalized_proxy = proxy_url
        if "://" not in normalized_proxy:
            normalized_proxy = f"socks5h://{normalized_proxy}"
        elif normalized_proxy.startswith("socks5://"):
            # Enforce remote DNS resolution to avoid origin-node DNS/POP leaks
            normalized_proxy = "socks5h://" + normalized_proxy[len("socks5://") :]
        cmd.extend(["--proxy", normalized_proxy])
    cmd.append(probe_url)

    started = time.monotonic()
    res = runner.run(cmd, check=False, timeout=14)
    latency_ms = (time.monotonic() - started) * 1000.0
    checked_at = utc_now_iso()

    if not res.ok and "__HTTP_CODE__:" not in res.stdout:
        return RedditProbeResult(
            via=via,
            status="error",
            http_code=None,
            latency_ms=latency_ms,
            reason=(res.stderr or res.stdout or "curl failed").strip()[:200],
            checked_at=checked_at,
        )

    body, sep, code_part = res.stdout.rpartition("\n__HTTP_CODE__:")
    http_code: int | None = None
    if sep:
        try:
            http_code = int(code_part.strip())
        except ValueError:
            http_code = None
    else:
        body = res.stdout

    status, reason = classify_reddit_response(http_code, body)
    return RedditProbeResult(
        via=via,
        status=status,
        http_code=http_code,
        latency_ms=latency_ms,
        reason=reason,
        checked_at=checked_at,
    )


def build_reddit_service_override(
    *,
    route_mode: str,
    outbound_tag: str,
    inbound_tags: tuple[str, ...] | None = None,
) -> ServiceRouteOverride:
    """Build a declarative Tier-2 'reddit' slot override for betternode.routing_compiler."""
    return ServiceRouteOverride(
        slot="reddit",
        outbound_tag=outbound_tag,
        domains=REDDIT_ROUTING_DOMAINS,
        inbound_tags=inbound_tags,
        remove=(route_mode == REDDIT_ROUTE_DIRECT and outbound_tag == "DIRECT"),
    )


def render_reddit_xray_overlay(
    *,
    route_mode: str,
    outbound_tag: str,
) -> dict[str, Any]:
    """Render deterministic Xray routing overlay for Reddit egress.

    Uses domain-based rules (AsIs) so DNS resolution occurs on the exit node rather than locally,
    eliminating Fastly POP / IPv6 mismatches when detouring from e.g. Austria -> Netherlands.
    """
    return {
        "managed_by": "betternode-1.6.18",
        "feature": "reddit_routing",
        "route_mode": route_mode,
        "outbound_tag": outbound_tag,
        "recommended_domain_strategy": "AsIs",
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "domain": list(REDDIT_ROUTING_DOMAINS),
                    "outboundTag": outbound_tag,
                }
            ],
        },
    }


def _reddit_state_path(state: StateStore) -> Path:
    return state.root / "reddit_routing.json"


def _load_reddit_state(state: StateStore) -> dict[str, Any]:
    path = _reddit_state_path(state)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def reconcile_reddit_routing(
    cfg: NodeConfig,
    runner: CommandRunner,
    state: StateStore,
    *,
    overlay_path: Path = DEFAULT_REDDIT_OVERLAY_PATH,
    probe_fn: Callable[..., RedditProbeResult] | None = None,
) -> dict[str, Any]:
    """Select Reddit egress route: direct (if clean) -> detour node (primary) -> WARP (last-resort fallback)."""
    reddit_cfg = cfg.reddit
    prober = probe_fn or probe_reddit_no_login
    probes: list[RedditProbeResult] = []
    warnings: list[str] = []

    if reddit_cfg.mode == "disabled":
        existed = overlay_path.is_file()
        if existed:
            overlay_path.unlink(missing_ok=True)
        disabled_result = {
            "ok": True,
            "mode": "disabled",
            "route_mode": REDDIT_ROUTE_DIRECT,
            "outbound_tag": "DIRECT",
            "config_rebuilt": existed,
            "probes": [],
            "warnings": [],
            "checked_at": utc_now_iso(),
            "overlay_path": str(overlay_path),
        }
        atomic_write_json(_reddit_state_path(state), disabled_result, mode=0o644)
        return disabled_result

    # Determine desired route_mode + outbound_tag
    selected_mode = REDDIT_ROUTE_DIRECT
    selected_tag = "DIRECT"

    if reddit_cfg.mode == "detour":
        if reddit_cfg.detour_outbound_tag:
            selected_mode = REDDIT_ROUTE_DETOUR
            selected_tag = reddit_cfg.detour_outbound_tag
        elif reddit_cfg.warp_outbound_tag:
            selected_mode = REDDIT_ROUTE_WARP
            selected_tag = reddit_cfg.warp_outbound_tag
            warnings.append("reddit.mode=detour requested without detour_outbound_tag; falling back to WARP")
    elif reddit_cfg.mode == "warp":
        if reddit_cfg.warp_outbound_tag:
            selected_mode = REDDIT_ROUTE_WARP
            selected_tag = reddit_cfg.warp_outbound_tag
        else:
            warnings.append("reddit.mode=warp requested without warp_outbound_tag; staying on DIRECT")
    else:
        # Auto mode: check direct first -> prefer detour (primary) -> WARP only as fallback.
        general_v4 = cfg.addresses_for_role("general-egress", family=4)
        src_ip = general_v4[0].ip if general_v4 else None
        direct_res = prober(runner, via=REDDIT_ROUTE_DIRECT, source_ip=src_ip)
        probes.append(direct_res)

        if direct_res.ok:
            selected_mode = REDDIT_ROUTE_DIRECT
            selected_tag = "DIRECT"
        elif direct_res.status == "error":
            # Never flip routes on transient network/timeout errors; preserve prior state if any.
            prior = _load_reddit_state(state)
            selected_mode = str(prior.get("route_mode", REDDIT_ROUTE_DIRECT))
            selected_tag = str(prior.get("outbound_tag", "DIRECT"))
            warnings.append(f"Direct Reddit probe errored ({direct_res.reason}); preserving prior route '{selected_mode}'")
        else:
            # Direct is blocked_login_required: prefer detour node first, WARP only as fallback.
            if reddit_cfg.detour_outbound_tag:
                selected_mode = REDDIT_ROUTE_DETOUR
                selected_tag = reddit_cfg.detour_outbound_tag
            elif reddit_cfg.warp_outbound_tag:
                # If a local WARP SOCKS5 probe proxy is configured, verify WARP actually unblocks Reddit.
                if reddit_cfg.warp_socks_proxy:
                    warp_res = prober(runner, via=REDDIT_ROUTE_WARP, proxy_url=reddit_cfg.warp_socks_proxy)
                    probes.append(warp_res)
                    if not warp_res.ok:
                        warnings.append(
                            f"WARP fallback also failed Reddit no-login check ({warp_res.status}: {warp_res.reason})"
                        )
                selected_mode = REDDIT_ROUTE_WARP
                selected_tag = reddit_cfg.warp_outbound_tag
            else:
                warnings.append("Direct Reddit access requires login, but neither detour_outbound_tag nor warp_outbound_tag is configured")

    overlay = render_reddit_xray_overlay(route_mode=selected_mode, outbound_tag=selected_tag)
    serialized = json.dumps(overlay, indent=2, sort_keys=True) + "\n"
    existing = overlay_path.read_text(encoding="utf-8", errors="replace") if overlay_path.is_file() else None
    config_rebuilt = existing != serialized
    if config_rebuilt:
        atomic_write_json(overlay_path, overlay, mode=0o644)

    result = {
        "ok": True,
        "mode": reddit_cfg.mode,
        "route_mode": selected_mode,
        "outbound_tag": selected_tag,
        "config_rebuilt": config_rebuilt,
        "probes": [p.to_dict() for p in probes],
        "warnings": warnings,
        "checked_at": utc_now_iso(),
        "overlay_path": str(overlay_path),
    }
    atomic_write_json(_reddit_state_path(state), result, mode=0o644)
    return result


def inspect_reddit_routing(state: StateStore, *, overlay_path: Path = DEFAULT_REDDIT_OVERLAY_PATH) -> dict[str, Any]:
    saved = _load_reddit_state(state)
    return {
        "state": saved or {
            "mode": "disabled",
            "route_mode": REDDIT_ROUTE_DIRECT,
            "outbound_tag": "DIRECT",
            "warnings": [],
            "probes": [],
        },
        "overlay_path": str(overlay_path),
    }
