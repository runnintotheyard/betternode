"""Vanilla Remnawave REST API provisioning, Adopt-existing, auto-sync, and Cloudflare DNS.

Minimum required Remnawave API token scopes (zero access to users/hosts/squads/delete):
  - Sync only:      nodes:list, config-profiles:get, config-profiles:update
  - Full autopilot: nodes:list, nodes:get, nodes:create, nodes:update,
                    config-profiles:list, config-profiles:get, config-profiles:create,
                    config-profiles:update, keygen:get
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
import urllib.error
import urllib.request

from betternode.config import NodeConfig
from betternode.ech import EchKeypair, load_ech_keypair
from betternode.models import BetterNodeError
from betternode.reddit_routing import build_reddit_service_override, inspect_reddit_routing
from betternode.routing_compiler import (
    SERVICE_DOMAIN_MARKERS,
    ServiceRouteOverride,
    compile_xray_config,
    validate_xray_routing,
)
from betternode.state import StateStore, atomic_write_text
from betternode.youtube_routing import build_youtube_service_override, inspect_youtube_routing


REQUIRED_SYNC_SCOPES: tuple[str, ...] = (
    "nodes:list",
    "config-profiles:get",
    "config-profiles:update",
)

REQUIRED_AUTOPILOT_SCOPES: tuple[str, ...] = (
    "nodes:list",
    "nodes:get",
    "nodes:create",
    "nodes:update",
    "config-profiles:list",
    "config-profiles:get",
    "config-profiles:create",
    "config-profiles:update",
    "keygen:get",
)

# Alias kept for CLI/README backwards compatibility
REQUIRED_REMNAWAVE_SCOPES: tuple[str, ...] = REQUIRED_AUTOPILOT_SCOPES


class RemnawaveApiHttpError(BetterNodeError):
    """HTTP-level error from Remnawave API with status code preserved."""

    def __init__(self, status_code: int, message: str, *, hint: str | None = None) -> None:
        super().__init__(message, code=f"REMNAWAVE_HTTP_{status_code}", hint=hint)
        self.status_code = status_code


class RemnawavePanelClient:
    """Minimal stdlib HTTPS client for vanilla Remnawave REST API."""

    def __init__(self, panel_url: str, api_token: str, *, timeout: float = 15.0) -> None:
        self.panel_url = panel_url.rstrip("/")
        self.api_token = api_token.strip()
        self.timeout = timeout

    def list_nodes(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/api/nodes")
        return resp if isinstance(resp, list) else resp.get("nodes", [])

    def create_node(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/nodes", payload)

    def update_node(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("PATCH", "/api/nodes", payload)

    def list_config_profiles(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/api/config-profiles")
        return resp.get("configProfiles", resp) if isinstance(resp, dict) else resp

    def get_config_profile(self, profile_uuid: str) -> dict[str, Any]:
        return self._request("GET", f"/api/config-profiles/{profile_uuid}")

    def create_config_profile(self, name: str, config: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/config-profiles", {"name": name, "config": config})

    def update_config_profile(self, profile_uuid: str, config: dict[str, Any], *, name: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"uuid": profile_uuid, "config": config}
        if name:
            payload["name"] = name
        return self._request("PATCH", "/api/config-profiles", payload)

    def get_secret_key(self) -> str:
        resp = self._request("GET", "/api/keygen")
        key = str((resp or {}).get("secretKey") or "").strip()
        if not key:
            raise BetterNodeError("Remnawave /api/keygen did not return secretKey")
        return key

    def check_token_permissions(self, *, require_keygen: bool = True) -> dict[str, Any]:
        """Verify live API token against real working endpoints and pinpoint any missing scope."""
        missing: list[str] = []
        checks = [
            ("nodes:list", self.list_nodes),
            ("config-profiles:list", self.list_config_profiles),
        ]
        if require_keygen:
            checks.append(("keygen:get", self.get_secret_key))

        for scope_name, fn in checks:
            try:
                fn()
            except RemnawaveApiHttpError as exc:
                if exc.status_code in (401, 403):
                    missing.append(scope_name)
                else:
                    raise
        return {"ok": len(missing) == 0, "missing_scopes": missing}

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        if not self.panel_url or not self.api_token:
            raise BetterNodeError("remnawave_api.panel_url and api token are required")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Accept": "application/json",
            "User-Agent": "betternode/1.6.18",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.panel_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
                return parsed.get("response", parsed)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            hint = None
            if exc.code == 403:
                hint = f"Check API token scopes in Remnawave. Required: {', '.join(REQUIRED_AUTOPILOT_SCOPES)}"
            raise RemnawaveApiHttpError(exc.code, f"Remnawave {method} {path} HTTP {exc.code}: {detail}", hint=hint) from exc
        except (OSError, ValueError) as exc:
            raise BetterNodeError(f"Remnawave {method} {path} failed: {exc}") from exc


def resolve_unique_name(base_name: str, existing_names: set[str], *, max_len: int = 30) -> str:
    """Return a Remnawave-safe unique name (<=30 chars, [A-Za-z0-9 _-]) appending 2, 3, ... if taken."""
    clean = re.sub(r"[^A-Za-z0-9 _-]", "", base_name).strip() or "BetterNode"
    candidate = clean[:max_len].rstrip()
    if candidate not in existing_names:
        return candidate
    idx = 2
    while True:
        suffix = f" {idx}"
        cand = f"{clean[: max_len - len(suffix)].rstrip()}{suffix}"
        if cand not in existing_names:
            return cand
        idx += 1


def _node_match_addresses(cfg: NodeConfig) -> set[str]:
    addrs = {a.ip for a in cfg.network.addresses if a.ip}
    if cfg.node.fqdn:
        addrs.add(cfg.node.fqdn)
    if cfg.node.public_ip:
        addrs.add(cfg.node.public_ip)
    return addrs


def find_existing_node(cfg: NodeConfig, nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find an existing Remnawave node matching this server by FQDN or any configured IP."""
    targets = {x.lower() for x in _node_match_addresses(cfg)}
    for node in nodes:
        addr = str(node.get("address") or "").strip().lower()
        if addr and addr in targets:
            return node
    return None


def build_active_overrides(
    cfg: NodeConfig,
    state: StateStore,
    *,
    existing_outbounds: set[str] | None = None,
) -> tuple[tuple[ServiceRouteOverride, ...], list[str]]:
    """Build declarative Tier-2 service overrides from node config and live probe state."""
    overrides: list[ServiceRouteOverride] = []
    skipped: list[str] = []

    def _outbound_available(ov: ServiceRouteOverride) -> bool:
        if ov.remove or ov.outbound_definition is not None or existing_outbounds is None:
            return True
        return ov.outbound_tag in existing_outbounds

    # 1) YouTube (local RU IP if discovered, else optional detour, else clean removal -> DIRECT)
    yt_raw = inspect_youtube_routing(state)
    yt = yt_raw.get("state") if isinstance(yt_raw.get("state"), dict) else yt_raw
    if yt.get("stale"):
        skipped.append("youtube:stale")
    else:
        yt_ov = build_youtube_service_override(
            route_mode=str(yt.get("route_mode") or "direct"),
            selected_ip=None if cfg.network.nat_mode else yt.get("selected_ip"),
            selected_family=int(yt.get("selected_family") or 4),
            detour_outbound_tag=cfg.services.youtube_detour_outbound,
        )
        if _outbound_available(yt_ov):
            overrides.append(yt_ov)
        else:
            skipped.append(f"youtube:missing_outbound:{yt_ov.outbound_tag}")

    # 2) Reddit (enabled by default in 'auto' mode with WARP fallback)
    if cfg.reddit.mode != "disabled":
        rd_raw = inspect_reddit_routing(state)
        rd = rd_raw.get("state") if isinstance(rd_raw.get("state"), dict) else rd_raw
        probes = rd.get("probes") or []
        all_errored = bool(probes) and all(p.get("status") == "error" for p in probes if isinstance(p, dict))
        if all_errored:
            skipped.append("reddit:probe_error")
        elif rd.get("route_mode") and rd.get("outbound_tag"):
            rd_ov = build_reddit_service_override(
                route_mode=str(rd["route_mode"]),
                outbound_tag=str(rd["outbound_tag"]),
            )
            if _outbound_available(rd_ov):
                overrides.append(rd_ov)
            else:
                skipped.append(f"reddit:missing_outbound:{rd_ov.outbound_tag}")

    # 3) Optional Spotify / AI detour slots (active only when user sets an outbound tag)
    if cfg.services.spotify_outbound:
        sp_ov = ServiceRouteOverride(
            slot="spotify",
            outbound_tag=cfg.services.spotify_outbound,
            domains=tuple(f"domain:{d}" for d in SERVICE_DOMAIN_MARKERS["spotify"]),
        )
        if _outbound_available(sp_ov):
            overrides.append(sp_ov)
        else:
            skipped.append(f"spotify:missing_outbound:{sp_ov.outbound_tag}")

    if cfg.services.ai_outbound:
        ai_ov = ServiceRouteOverride(
            slot="ai",
            outbound_tag=cfg.services.ai_outbound,
            domains=tuple(f"domain:{d}" for d in SERVICE_DOMAIN_MARKERS["ai"]),
        )
        if _outbound_available(ai_ov):
            overrides.append(ai_ov)
        else:
            skipped.append(f"ai:missing_outbound:{ai_ov.outbound_tag}")

    return tuple(overrides), skipped


# Canonical v1.6.17 Tier-1 security BLOCK lists (exact match to production)
CANONICAL_PRIVATE_BOGON_CIDRS: tuple[str, ...] = (
    "geoip:private",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
CANONICAL_DANGEROUS_TCP_PORTS: str = (
    "22,23,25,135,137-139,445,1433,2323,3306,3389,5432,5900-5905,6379,9200,11211,27017"
)
CANONICAL_DANGEROUS_UDP_PORTS: str = (
    "17,19,123,135,137-139,161,389,1900,3389,3702,11211"
)
CANONICAL_FINALMASK: dict[str, Any] = {
    "tcp": [
        {
            "type": "fragment",
            "settings": {
                "delay": "0",
                "length": "17-21",
                "packets": "tlshello",
                "maxSplit": "10",
            },
        }
    ]
}


def export_standalone_profile(
    cfg: NodeConfig,
    state: StateStore,
    *,
    ech_keypair: EchKeypair | None = None,
) -> dict[str, Any]:
    """Generate a canonical v1.6.17-grade Xray Config Profile JSON ready for vanilla Remnawave.

    Includes:
    - VLESS raw + TLS 1.3 + ALPN ["h2", "http/1.1"] + finalmask (tlshello fragment 17-21)
    - Single Unix-socket fallback (/run/betternode-fallback/nginx.sock, xver: 2)
    - ECH (echConfigList + echServerKeys) when available for cfg.node.fqdn
    - Full Tier-1 security BLOCK (8 bogon CIDRs, 18 TCP ports, 12 UDP ports, bittorrent)
    - WARP SOCKS5 outbound by default, fwmark policy routing on CLIENT-DIRECT (skipped in 1:1 NAT)
    """
    egress_v4 = cfg.addresses_for_role("general-egress", family=4)
    egress_v6 = cfg.addresses_for_role("general-egress", family=6) if cfg.network.ipv6.egress == "enabled" else []
    inbound_tag = f"VLESS-{cfg.node.id.upper()}"
    egress_mark = int(cfg.network.fwmarks.get("general", 1296454481))

    outbounds: list[dict[str, Any]] = [
        {"tag": "DIRECT", "protocol": "freedom"},
    ]
    if cfg.warp.enabled:
        outbounds.append(
            {
                "tag": cfg.warp.outbound_tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{"address": cfg.warp.socks_host, "port": cfg.warp.socks_port}],
                },
            }
        )
    outbounds.append({"tag": "BLOCK", "protocol": "blackhole"})

    client_direct: dict[str, Any] = {"tag": "CLIENT-DIRECT", "protocol": "freedom"}
    if not cfg.network.nat_mode:
        if egress_v4:
            client_direct["sendThrough"] = egress_v4[0].ip
        client_direct["streamSettings"] = {"sockopt": {"mark": egress_mark}}
    outbounds.append(client_direct)

    rules: list[dict[str, Any]] = [
        {"type": "field", "inboundTag": [inbound_tag], "ip": list(CANONICAL_PRIVATE_BOGON_CIDRS), "outboundTag": "BLOCK"},
        {"type": "field", "inboundTag": [inbound_tag], "network": "tcp", "port": CANONICAL_DANGEROUS_TCP_PORTS, "outboundTag": "BLOCK"},
        {"type": "field", "inboundTag": [inbound_tag], "network": "udp", "port": CANONICAL_DANGEROUS_UDP_PORTS, "outboundTag": "BLOCK"},
        {"type": "field", "inboundTag": [inbound_tag], "protocol": ["bittorrent"], "outboundTag": "BLOCK"},
    ]
    if egress_v6 and not cfg.network.nat_mode:
        outbounds.append(
            {
                "tag": "CLIENT-DIRECT-V6",
                "protocol": "freedom",
                "sendThrough": egress_v6[0].ip,
                "settings": {"domainStrategy": "UseIPv6"},
                "streamSettings": {"sockopt": {"mark": egress_mark}},
            }
        )
        rules.append({"type": "field", "inboundTag": [inbound_tag], "ip": ["::/0"], "outboundTag": "CLIENT-DIRECT-V6"})
    rules.append({"type": "field", "inboundTag": [inbound_tag], "network": "tcp,udp", "outboundTag": "CLIENT-DIRECT"})

    inbound_settings: dict[str, Any] = {"clients": [], "decryption": "none"}
    if cfg.node.fqdn:
        inbound_settings["fallbacks"] = [
            {"dest": "/run/betternode-fallback/nginx.sock", "xver": 2},
        ]
        tls_settings: dict[str, Any] = {
            "serverName": cfg.node.fqdn,
            "alpn": ["h2", "http/1.1"],
            "minVersion": "1.3",
            "maxVersion": "1.3",
            "rejectUnknownSni": False,
            "certificates": [
                {
                    "usage": "encipherment",
                    "oneTimeLoading": False,
                    "certificateFile": f"/var/lib/remnawave/configs/xray/ssl/{cfg.node.fqdn}/fullchain.pem",
                    "keyFile": f"/var/lib/remnawave/configs/xray/ssl/{cfg.node.fqdn}/privkey.pem",
                }
            ],
        }
        ech = ech_keypair or load_ech_keypair(cfg.node.fqdn)
        if ech is not None:
            tls_settings["echConfigList"] = ech.config_list
            tls_settings["echServerKeys"] = ech.server_keys
        stream_settings: dict[str, Any] = {
            "network": "raw",
            "security": "tls",
            "finalmask": deepcopy(CANONICAL_FINALMASK),
            "rawSettings": {
                "header": {"type": "none"},
                "acceptProxyProtocol": False,
            },
            "tlsSettings": tls_settings,
        }
    else:
        stream_settings = {
            "network": "raw",
            "security": "none",
            "finalmask": deepcopy(CANONICAL_FINALMASK),
        }

    listen_addr = "::" if cfg.network.ipv6.ingress == "enabled" else "0.0.0.0"
    base_config: dict[str, Any] = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": inbound_tag,
                "listen": listen_addr,
                "port": 443,
                "protocol": "vless",
                "settings": inbound_settings,
                "streamSettings": stream_settings,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }

    existing_tags = {ob["tag"] for ob in outbounds}
    overrides, _ = build_active_overrides(cfg, state, existing_outbounds=existing_tags)
    report = compile_xray_config(
        base_config,
        service_overrides=overrides,
        default_inbound_tags=(inbound_tag,),
        strict=True,
    )
    return report.config


def _remna_state_path(state: StateStore) -> Path:
    return state.root / "remna-state.json"


def _load_remna_state(state: StateStore) -> dict[str, Any]:
    p = _remna_state_path(state)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_remna_state(state: StateStore, data: dict[str, Any]) -> None:
    atomic_write_text(_remna_state_path(state), json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def _backup_profile_json(state: StateStore, profile_uuid: str, raw_cfg: dict[str, Any]) -> Path:
    bdir = state.root / "backups"
    bdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bpath = bdir / f"profile_{profile_uuid}_{ts}.json"
    atomic_write_text(bpath, json.dumps(raw_cfg, indent=2, ensure_ascii=False) + "\n", mode=0o600)
    return bpath


def provision_or_adopt_node(
    cfg: NodeConfig,
    state: StateStore,
    *,
    node_name: str,
    adopt: bool = False,
    client: Any = None,
    secret_key_path: Path | None = None,
) -> dict[str, Any]:
    """UUID-first Remnawave provisioning or safe adoption of an existing node.

    Guarantees:
    - Automatically fetches SECRET_KEY via GET /api/keygen if secret_key_file does not exist.
    - Persists profileUuid / nodeUuid incrementally to remna-state.json for idempotent retries.
    - In Adopt mode, NEVER modifies existing inbounds (Reality keys/shortIds/tags stay untouched)
      and refuses to mutate a profile shared across >1 node.
    """
    token = cfg.remnawave_api.effective_api_token()
    panel = client or RemnawavePanelClient(cfg.remnawave_api.panel_url, token)

    # 1. Ensure SECRET_KEY file exists
    sk_path = secret_key_path or Path(cfg.remnawave_api.secret_key_file if hasattr(cfg.remnawave_api, "secret_key_file") else cfg.remnanode.secret_key_file)
    secret_fetched = False
    if not sk_path.is_file() or not sk_path.read_text(encoding="utf-8", errors="ignore").strip():
        secret_key = panel.get_secret_key()
        sk_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(sk_path, f"SECRET_KEY={secret_key}\n", mode=0o600)
        secret_fetched = True

    rstate = _load_remna_state(state)
    nodes = panel.list_nodes()
    profiles = panel.list_config_profiles()

    existing = find_existing_node(cfg, nodes)
    if existing and (adopt or rstate.get("nodeUuid") == existing.get("uuid")):
        node_uuid = str(existing["uuid"])
        cp = existing.get("configProfile") or {}
        profile_uuid = str(cp.get("activeConfigProfileUuid") or rstate.get("profileUuid") or "")
        rstate.update(nodeUuid=node_uuid, profileUuid=profile_uuid, mode="adopted")
        _save_remna_state(state, rstate)
        sync_res = sync_profile_with_panel(cfg, state, client=panel, profile_uuid_override=profile_uuid) if profile_uuid else {"applied": False}
        return {
            "ok": True,
            "mode": "adopted",
            "node_uuid": node_uuid,
            "profile_uuid": profile_uuid,
            "secret_fetched": secret_fetched,
            "sync": sync_res,
        }

    # Create new profile (unless resuming from rstate)
    profile_uuid = str(rstate.get("profileUuid") or "")
    inbound_uuid = str(rstate.get("inboundUuid") or "")
    if not profile_uuid or not any(p.get("uuid") == profile_uuid for p in profiles):
        existing_pnames = {str(p.get("name") or "") for p in profiles}
        prof_name = resolve_unique_name(f"1-6-18 {node_name}", existing_pnames)
        compiled_cfg = export_standalone_profile(cfg, state)
        created_prof = panel.create_config_profile(prof_name, compiled_cfg)
        profile_uuid = str(created_prof["uuid"])
        inbs = created_prof.get("inbounds") or []
        inbound_uuid = str(inbs[0]["uuid"]) if inbs else ""
        rstate.update(profileUuid=profile_uuid, inboundUuid=inbound_uuid, profileName=prof_name)
        _save_remna_state(state, rstate)

    # Create new node attached to profile
    node_uuid = str(rstate.get("nodeUuid") or "")
    if not node_uuid or not any(n.get("uuid") == node_uuid for n in nodes):
        existing_nnames = {str(n.get("name") or "") for n in nodes}
        final_node_name = resolve_unique_name(node_name, existing_nnames)
        ingress_v4 = cfg.addresses_for_role("ingress", family=4)
        fallback_ip = cfg.node.public_ip if (cfg.network.nat_mode and cfg.node.public_ip) else (ingress_v4[0].ip if ingress_v4 else cfg.node.public_ip)
        node_address = cfg.node.fqdn or fallback_ip
        created_node = panel.create_node(
            {
                "name": final_node_name,
                "address": node_address,
                "port": cfg.firewall.panel_port,
                "countryCode": cfg.node.country,
                "configProfile": {
                    "activeConfigProfileUuid": profile_uuid,
                    "activeInbounds": [inbound_uuid] if inbound_uuid else [],
                },
            }
        )
        node_uuid = str(created_node["uuid"])
        rstate.update(nodeUuid=node_uuid, nodeName=final_node_name, mode="created")
        _save_remna_state(state, rstate)

    return {
        "ok": True,
        "mode": "created",
        "node_uuid": node_uuid,
        "profile_uuid": profile_uuid,
        "inbound_uuid": inbound_uuid,
        "secret_fetched": secret_fetched,
    }


def sync_profile_with_panel(
    cfg: NodeConfig,
    state: StateStore,
    *,
    client: Any = None,
    dry_run: bool = False,
    profile_uuid_override: str = "",
) -> dict[str, Any]:
    """Reconcile this node's Remnawave Config Profile via REST API (strict no-op on unchanged JSON).

    Guarantees:
    - Matches node by FQDN or any configured IPv4/IPv6.
    - Refuses to mutate a profile shared by >1 node (prevents multi-node reload ping-pong).
    - Preserves existing `inbounds` bit-for-bit (never overwrites Reality keys/shortIds/tags).
    - Saves a local backup of the profile JSON before calling PATCH.
    """
    if not cfg.remnawave_api.enabled and client is None:
        return {"ok": True, "applied": False, "changed": False, "skipped_reasons": ["remnawave_api:disabled"]}

    panel = client or RemnawavePanelClient(cfg.remnawave_api.panel_url, cfg.remnawave_api.effective_api_token())
    rstate = _load_remna_state(state)
    profile_uuid = profile_uuid_override or cfg.remnawave_api.config_profile_uuid or str(rstate.get("profileUuid") or "")

    nodes = panel.list_nodes()
    if not profile_uuid:
        matched = find_existing_node(cfg, nodes)
        if matched:
            profile_uuid = str((matched.get("configProfile") or {}).get("activeConfigProfileUuid") or "")
    if not profile_uuid:
        raise BetterNodeError(
            "Could not resolve config_profile_uuid from config, state, or Remnawave nodes list",
            hint="Set remnawave_api.config_profile_uuid in /etc/betternode/node.toml.",
        )

    attached = [
        n.get("address")
        for n in nodes
        if (n.get("configProfile") or {}).get("activeConfigProfileUuid") == profile_uuid
    ]
    if len(attached) > 1:
        return {
            "ok": True,
            "profile_uuid": profile_uuid,
            "applied": False,
            "changed": False,
            "skipped_reasons": [f"shared_profile:{len(attached)}_nodes"],
        }

    profile = panel.get_config_profile(profile_uuid)
    raw_cfg = profile.get("config")
    if not isinstance(raw_cfg, dict):
        raise BetterNodeError(f"Profile {profile_uuid} returned no valid Xray JSON config")

    original_inbounds = deepcopy(raw_cfg.get("inbounds"))

    existing_tags = {
        str(ob.get("tag"))
        for ob in (raw_cfg.get("outbounds") or [])
        if isinstance(ob, dict) and ob.get("tag")
    }
    overrides, skipped = build_active_overrides(cfg, state, existing_outbounds=existing_tags)
    pre_violations = validate_xray_routing(raw_cfg)
    report = compile_xray_config(raw_cfg, service_overrides=overrides, strict=True)
    # Hard guarantee: never mutate existing inbounds during sync/adopt
    if original_inbounds is not None:
        report.config["inbounds"] = original_inbounds

    post_violations = validate_xray_routing(report.config)
    if post_violations:
        raise BetterNodeError(f"Compiled profile failed validation: {post_violations}")

    changed = report.config != raw_cfg
    applied = False
    backup_path: str | None = None
    if changed and not dry_run:
        backup_path = str(_backup_profile_json(state, profile_uuid, raw_cfg))
        panel.update_config_profile(profile_uuid, report.config)
        applied = True

    return {
        "ok": True,
        "profile_uuid": profile_uuid,
        "dry_run": dry_run,
        "changed": changed,
        "applied": applied,
        "backup_path": backup_path,
        "pre_violations": pre_violations,
        "post_violations": post_violations,
        "skipped_reasons": skipped,
        "report": report.to_dict(),
    }


def render_sync_profile_systemd_units(cfg: NodeConfig) -> dict[str, str]:
    """Render systemd service + timer for periodic YouTube/Reddit probe + Remnawave profile sync."""
    hours = max(1, int(cfg.remnawave_api.sync_interval_hours))
    service = (
        "[Unit]\n"
        "Description=BetterNode periodic YouTube/Reddit check and Remnawave profile sync\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/bin/sh -c '/usr/local/bin/betternode youtube-route --check || true; "
        "/usr/local/bin/betternode reddit-route --check || true; "
        "/usr/local/bin/betternode sync-profile'\n"
    )
    timer = (
        "[Unit]\n"
        "Description=Run BetterNode Remnawave profile sync periodically\n\n"
        "[Timer]\n"
        f"OnBootSec=5min\n"
        f"OnUnitActiveSec={hours}h\n"
        "RandomizedDelaySec=10min\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return {
        "betternode-sync-profile.service": service,
        "betternode-sync-profile.timer": timer,
    }


def cloudflare_resolve_zone_id(cf_token: str, base_domain: str) -> str:
    """Resolve Cloudflare Zone ID automatically by base domain name (requires Zone:Read)."""
    clean = base_domain.strip().lower().rstrip(".")
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones?name={clean}",
        headers={
            "Authorization": f"Bearer {cf_token.strip()}",
            "Accept": "application/json",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    if not out.get("success") or not out.get("result"):
        raise BetterNodeError(f"Cloudflare zone not found for {clean!r} (check Zone:Read permission or enter Zone ID)")
    return str(out["result"][0]["id"])


def cloudflare_upsert_dns(
    cf_token: str,
    zone_id: str,
    fqdn: str,
    *,
    ipv4: str | None = None,
    ipv6: str | None = None,
    ech_config_list: str | None = None,
    proxied: bool = False,
) -> dict[str, Any]:
    """Create or update A, optional AAAA, and optional HTTPS (ECH) DNS records in Cloudflare."""
    headers = {
        "Authorization": f"Bearer {cf_token.strip()}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    base = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"

    def _cf(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=15) as resp:
            out = json.loads(resp.read().decode("utf-8"))
        if not out.get("success"):
            raise BetterNodeError(f"Cloudflare API error: {out.get('errors')}")
        return out

    updated: list[str] = []
    for rtype, content in (("A", ipv4), ("AAAA", ipv6)):
        if not content:
            continue
        existing = _cf("GET", f"{base}?type={rtype}&name={fqdn}").get("result") or []
        payload = {"type": rtype, "name": fqdn, "content": content, "ttl": 120, "proxied": proxied}
        if existing:
            rec_id = existing[0]["id"]
            _cf("PUT", f"{base}/{rec_id}", payload)
        else:
            _cf("POST", base, payload)
        updated.append(f"{rtype}:{content}")

    if ech_config_list:
        existing_https = _cf("GET", f"{base}?type=HTTPS&name={fqdn}").get("result") or []
        https_payload = {
            "type": "HTTPS",
            "name": fqdn,
            "ttl": 120,
            "data": {"priority": 1, "target": ".", "value": f'ech="{ech_config_list}"'},
        }
        if existing_https:
            _cf("PUT", f"{base}/{existing_https[0]['id']}", https_payload)
        else:
            _cf("POST", base, https_payload)
        updated.append("HTTPS:ech")

    return {"ok": True, "fqdn": fqdn, "records": updated}
