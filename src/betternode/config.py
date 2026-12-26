"""Declarative node configuration (/etc/betternode/node.toml) with strict validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import base64
import ipaddress
import json
from pathlib import Path
import re
import struct
import tomllib
from typing import Any

from betternode import CANONICAL_FWMARKS, SCHEMA_VERSION
from betternode.models import ConfigError


DEFAULT_CONFIG_PATH = Path("/etc/betternode/node.toml")
VALID_ROLES = frozenset({"ingress", "general-egress", "ai-egress", "spotify-egress"})
VALID_KERNEL_PROFILES = frozenset({"xanmod", "default"})
VALID_XANMOD_FLAVORS = frozenset({"auto", "x64v2", "x64v3"})
VALID_IPV6_INGRESS = frozenset({"disabled", "enabled"})
VALID_IPV6_EGRESS = frozenset({"disabled", "probe_only", "enabled"})
VALID_REDDIT_MODES = frozenset({"disabled", "auto", "detour", "warp"})
VALID_FALLBACK_TEMPLATES = frozenset(
    {"auto", "nordic_arch", "baltic_logistics", "csv_toolkit_docs", "studio_lens", "craft_press"}
)
FQDN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SSH_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
)
TIME_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


@dataclass(slots=True)
class AddressRole:
    id: str
    ip: str
    family: int
    roles: tuple[str, ...]


@dataclass(slots=True)
class NodeIdentity:
    id: str
    fqdn: str
    country: str = "EU"
    environment: str = "production"
    public_ip: str = ""


@dataclass(slots=True)
class SshConfig:
    port: int = 22
    authorized_keys: tuple[str, ...] = ()
    disable_password_auth: bool = True
    preserve_root_console_password: bool = True
    allow_v4: tuple[str, ...] = ()
    allow_v6: tuple[str, ...] = ()


@dataclass(slots=True)
class KernelConfig:
    profile: str = "xanmod"
    xanmod_flavor: str = "auto"
    auto_reboot: bool = False


@dataclass(slots=True)
class Ipv6Policy:
    ingress: str = "disabled"
    egress: str = "disabled"
    transfer_probe_url: str = ""
    reason: str = "ipv4_only_default"


@dataclass(slots=True)
class NetworkConfig:
    interface: str = "auto"
    addresses: tuple[AddressRole, ...] = ()
    fwmarks: dict[str, int] = field(default_factory=lambda: dict(CANONICAL_FWMARKS))
    ipv6: Ipv6Policy = field(default_factory=Ipv6Policy)
    nat_mode: bool = False


@dataclass(slots=True)
class FirewallConfig:
    panel_port: int = 2222
    panel_allow_v4: tuple[str, ...] = ()
    panel_allow_v6: tuple[str, ...] = ()
    core_api_port: int = 9443
    core_allow_v4: tuple[str, ...] = ()
    core_allow_v6: tuple[str, ...] = ()
    synproxy: bool = False
    docker_forward_guard: bool = True
    scanners_block_v4: tuple[str, ...] = ()
    scanners_block_v6: tuple[str, ...] = ()


@dataclass(slots=True)
class FallbackConfig:
    template: str = "auto"
    site_title: str = ""
    listen_host: str = "127.0.0.1"
    listen_port: int = 18080
    fallback_metrics_port: int = 18081
    acme_method: str = "http01"
    acme_email: str = ""
    tls_cert_path: str = ""
    tls_key_path: str = ""


@dataclass(slots=True)
class RemnanodeConfig:
    image: str = "ghcr.io/remnawave/node:latest"
    node_port: int = 2222
    compose_dir: str = "/opt/remnanode"
    secret_key_file: str = "/opt/remnanode/.env"
    auto_update: bool = True
    prefetch_time: str = "02:45"
    update_time: str = "03:00"
    timezone: str = "Europe/Moscow"
    health_timeout_sec: int = 30
    rollback_on_failure: bool = True


@dataclass(slots=True)
class TelemetryConfig:
    xray_api_addr: str = "127.0.0.1:61000"
    poll_interval_sec: int = 30
    real_user_bytes_threshold: int = 65536
    probe_bytes_ceiling: int = 16384
    long_session_min_sec: int = 10
    vnstat_enabled: bool = True
    beszel_enabled: bool = False
    beszel_hub_url: str = ""


@dataclass(slots=True)
class AgentConfig:
    enabled: bool = False
    socket_path: str = "/run/betternode/agent.sock"
    mtls_ca_cert: str = "/etc/betternode/mtls/ca.crt"
    mtls_server_cert: str = "/etc/betternode/mtls/node.crt"
    mtls_server_key: str = "/etc/betternode/mtls/node.key"


@dataclass(slots=True)
class WarpConfig:
    """Local Cloudflare WARP SOCKS5 outbound (enabled by default as clean fallback egress)."""

    enabled: bool = True
    socks_host: str = "127.0.0.1"
    socks_port: int = 40000
    outbound_tag: str = "WARP"


@dataclass(slots=True)
class RedditRoutingConfig:
    """Declarative Reddit egress policy: detour node (primary) with WARP as automatic fallback."""

    mode: str = "auto"  # "disabled" | "auto" | "detour" | "warp"
    detour_outbound_tag: str = ""
    warp_outbound_tag: str = "WARP"
    warp_socks_proxy: str = "socks5h://127.0.0.1:40000"


@dataclass(slots=True)
class RemnawaveApiConfig:
    """Direct sync & provisioning with vanilla Remnawave panel via scoped API token.

    Token is stored in api_token_file (0600) rather than node.toml so it never leaks into revisions/.
    Minimum required Remnawave API token scopes:
      - Sync only: nodes:list, config-profiles:get, config-profiles:update
      - Full autopilot: + nodes:create, nodes:update, config-profiles:list, config-profiles:create, keygen:get
    """

    enabled: bool = False
    panel_url: str = ""
    api_token: str = ""
    api_token_file: str = "/etc/betternode/remnawave.token"
    config_profile_uuid: str = ""
    sync_interval_hours: int = 24

    def effective_api_token(self) -> str:
        if self.api_token:
            return self.api_token
        if self.api_token_file:
            p = Path(self.api_token_file)
            if p.is_file():
                return p.read_text(encoding="utf-8", errors="ignore").strip()
        return ""


@dataclass(slots=True)
class OptionalServicesConfig:
    """Optional external detour outbounds (all empty/disabled by default)."""

    youtube_detour_outbound: str = ""
    spotify_outbound: str = ""
    ai_outbound: str = ""


@dataclass(slots=True)
class NodeConfig:
    schema_version: int
    node: NodeIdentity
    ssh: SshConfig = field(default_factory=SshConfig)
    kernel: KernelConfig = field(default_factory=KernelConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    fallback: FallbackConfig = field(default_factory=FallbackConfig)
    remnanode: RemnanodeConfig = field(default_factory=RemnanodeConfig)
    telemetry: TelemetryConfig = field(default_factory=TelemetryConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    warp: WarpConfig = field(default_factory=WarpConfig)
    reddit: RedditRoutingConfig = field(default_factory=RedditRoutingConfig)
    remnawave_api: RemnawaveApiConfig = field(default_factory=RemnawaveApiConfig)
    services: OptionalServicesConfig = field(default_factory=OptionalServicesConfig)

    def addresses_for_role(self, role: str, family: int | None = None) -> list[AddressRole]:
        return [
            addr
            for addr in self.network.addresses
            if role in addr.roles and (family is None or addr.family == family)
        ]

    def effective_tls_paths(self) -> tuple[str, str]:
        label = self.node.fqdn or self.node.id
        cert = self.fallback.tls_cert_path or f"/etc/betternode/tls/{label}/fullchain.pem"
        key = self.fallback.tls_key_path or f"/etc/betternode/tls/{label}/privkey.pem"
        return cert, key


def _validate_port(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= 65535):
        raise ConfigError(f"{name} must be an integer TCP port between 1 and 65535, got {value!r}")
    return value


def _validate_cidrs(values: Any, family: int, name: str) -> tuple[str, ...]:
    if values is None:
        return ()
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError(f"{name} must be a list of IPv{family} addresses or CIDRs")
    out: list[str] = []
    for raw in values:
        item = raw.strip()
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ConfigError(f"{name} contains invalid IP/CIDR {raw!r}") from exc
        if net.version != family:
            raise ConfigError(f"{name} expected IPv{family}, got {raw!r}")
        out.append(str(net) if "/" in item else str(net.network_address))
    return tuple(out)


def _validate_ssh_keys(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError("ssh.authorized_keys must be a list of SSH public key strings")
    cleaned: list[str] = []
    for raw in values:
        key = raw.strip()
        if not key or "\n" in key or "\r" in key:
            raise ConfigError("ssh.authorized_keys entries must be non-empty single-line strings")
        if not key.startswith(SSH_KEY_PREFIXES):
            raise ConfigError(
                f"Unsupported SSH public key format: {key[:32]!r}",
                hint="Use ed25519, RSA, or ECDSA public keys (e.g. 'ssh-ed25519 AAAA...').",
            )
        parts = key.split()
        if len(parts) < 2:
            raise ConfigError(f"Incomplete SSH public key entry: {key[:32]!r}")
        key_type, key_b64 = parts[0], parts[1]
        try:
            blob = base64.b64decode(key_b64.encode("ascii"), validate=True)
            if len(blob) < 4:
                raise ValueError("key blob too short")
            (type_len,) = struct.unpack(">I", blob[:4])
            embedded_type = blob[4 : 4 + type_len].decode("ascii")
            if embedded_type != key_type or len(blob) <= 4 + type_len:
                raise ValueError(f"wire key type mismatch: {embedded_type!r} != {key_type!r}")
        except Exception as exc:
            raise ConfigError(
                f"Corrupted or invalid SSH public key payload for {key_type}: {exc}",
                hint="Paste the complete, unmodified public key line (e.g. from ~/.ssh/id_ed25519.pub or Termius).",
            ) from exc
        cleaned.append(key)
    return tuple(cleaned)


def parse_config_dict(raw: dict[str, Any]) -> NodeConfig:
    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a table/object")

    schema_version = raw.get("schema_version", SCHEMA_VERSION)
    if schema_version != SCHEMA_VERSION:
        raise ConfigError(f"Unsupported schema_version {schema_version!r}; expected {SCHEMA_VERSION}")

    node_raw = raw.get("node")
    if not isinstance(node_raw, dict):
        raise ConfigError("Missing required [node] section")
    node_id = str(node_raw.get("id", "")).strip()
    fqdn = str(node_raw.get("fqdn", "")).strip().lower()
    if not NODE_ID_RE.fullmatch(node_id):
        raise ConfigError(f"Invalid node.id {node_id!r}; use 2-32 chars [a-z0-9_-]")
    if fqdn and not FQDN_RE.fullmatch(fqdn):
        raise ConfigError(f"Invalid node.fqdn {fqdn!r}")
    node = NodeIdentity(
        id=node_id,
        fqdn=fqdn,
        country=str(node_raw.get("country", "EU")).strip().upper() or "EU",
        environment=str(node_raw.get("environment", "production")).strip() or "production",
        public_ip=str(node_raw.get("public_ip", "")).strip(),
    )

    ssh_raw = raw.get("ssh", {})
    if not isinstance(ssh_raw, dict):
        raise ConfigError("[ssh] must be a table")
    ssh = SshConfig(
        port=_validate_port(ssh_raw.get("port", 22), "ssh.port"),
        authorized_keys=_validate_ssh_keys(ssh_raw.get("authorized_keys", [])),
        disable_password_auth=bool(ssh_raw.get("disable_password_auth", True)),
        preserve_root_console_password=bool(ssh_raw.get("preserve_root_console_password", True)),
        allow_v4=_validate_cidrs(ssh_raw.get("allow_v4", []), 4, "ssh.allow_v4"),
        allow_v6=_validate_cidrs(ssh_raw.get("allow_v6", []), 6, "ssh.allow_v6"),
    )
    if ssh.disable_password_auth and not ssh.authorized_keys:
        raise ConfigError(
            "ssh.disable_password_auth=true requires at least one key in ssh.authorized_keys",
            hint="Add your SSH public key (e.g. from Termius) to ssh.authorized_keys before applying.",
        )

    kernel_raw = raw.get("kernel", {})
    if not isinstance(kernel_raw, dict):
        raise ConfigError("[kernel] must be a table")
    k_profile = str(kernel_raw.get("profile", "xanmod")).strip().lower()
    k_flavor = str(kernel_raw.get("xanmod_flavor", "auto")).strip().lower()
    if k_profile not in VALID_KERNEL_PROFILES:
        raise ConfigError(f"kernel.profile must be one of {sorted(VALID_KERNEL_PROFILES)}")
    if k_flavor not in VALID_XANMOD_FLAVORS:
        raise ConfigError(f"kernel.xanmod_flavor must be one of {sorted(VALID_XANMOD_FLAVORS)}")
    kernel = KernelConfig(
        profile=k_profile,
        xanmod_flavor=k_flavor,
        auto_reboot=bool(kernel_raw.get("auto_reboot", False)),
    )

    net_raw = raw.get("network", {})
    if not isinstance(net_raw, dict):
        raise ConfigError("[network] must be a table")
    addresses: list[AddressRole] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(net_raw.get("addresses", [])):
        if not isinstance(entry, dict):
            raise ConfigError(f"network.addresses[{idx}] must be a table")
        addr_id = str(entry.get("id", f"addr-{idx}")).strip()
        if not addr_id or addr_id in seen_ids:
            raise ConfigError(f"Duplicate or empty network address id {addr_id!r}")
        seen_ids.add(addr_id)
        raw_ip = str(entry.get("ip", "")).strip()
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ConfigError(f"network.addresses[{idx}].ip invalid: {raw_ip!r}") from exc
        roles_raw = entry.get("roles", [])
        if not isinstance(roles_raw, list) or not roles_raw:
            raise ConfigError(f"network.addresses[{idx}].roles must be a non-empty list")
        roles: list[str] = []
        for role in roles_raw:
            role_s = str(role).strip()
            if role_s not in VALID_ROLES:
                raise ConfigError(f"Unknown network role {role_s!r}; valid: {sorted(VALID_ROLES)}")
            if role_s not in roles:
                roles.append(role_s)
        addresses.append(
            AddressRole(id=addr_id, ip=str(parsed_ip), family=parsed_ip.version, roles=tuple(roles))
        )

    fwmarks_raw = net_raw.get("fwmarks", {})
    fwmarks = dict(CANONICAL_FWMARKS)
    if isinstance(fwmarks_raw, dict):
        for role_name, val in fwmarks_raw.items():
            if not isinstance(val, int) or isinstance(val, bool) or not (1 <= val <= 0xFFFFFFFF):
                raise ConfigError(f"network.fwmarks.{role_name} must be uint32 > 0")
            fwmarks[str(role_name)] = val

    v6_raw = net_raw.get("ipv6", {})
    if not isinstance(v6_raw, dict):
        raise ConfigError("[network.ipv6] must be a table")
    v6_in = str(v6_raw.get("ingress", "disabled")).strip().lower()
    v6_out = str(v6_raw.get("egress", "disabled")).strip().lower()
    if v6_in not in VALID_IPV6_INGRESS:
        raise ConfigError(f"network.ipv6.ingress must be one of {sorted(VALID_IPV6_INGRESS)}")
    if v6_out not in VALID_IPV6_EGRESS:
        raise ConfigError(f"network.ipv6.egress must be one of {sorted(VALID_IPV6_EGRESS)}")
    ipv6 = Ipv6Policy(
        ingress=v6_in,
        egress=v6_out,
        transfer_probe_url=str(v6_raw.get("transfer_probe_url", "")).strip(),
        reason=str(v6_raw.get("reason", "ipv4_only_default")).strip(),
    )
    network = NetworkConfig(
        interface=str(net_raw.get("interface", "auto")).strip() or "auto",
        addresses=tuple(addresses),
        fwmarks=fwmarks,
        ipv6=ipv6,
        nat_mode=bool(net_raw.get("nat_mode", False)),
    )

    fw_raw = raw.get("firewall", {})
    if not isinstance(fw_raw, dict):
        raise ConfigError("[firewall] must be a table")
    firewall = FirewallConfig(
        panel_port=_validate_port(fw_raw.get("panel_port", 2222), "firewall.panel_port"),
        panel_allow_v4=_validate_cidrs(fw_raw.get("panel_allow_v4", []), 4, "firewall.panel_allow_v4"),
        panel_allow_v6=_validate_cidrs(fw_raw.get("panel_allow_v6", []), 6, "firewall.panel_allow_v6"),
        core_api_port=_validate_port(fw_raw.get("core_api_port", 9443), "firewall.core_api_port"),
        core_allow_v4=_validate_cidrs(fw_raw.get("core_allow_v4", []), 4, "firewall.core_allow_v4"),
        core_allow_v6=_validate_cidrs(fw_raw.get("core_allow_v6", []), 6, "firewall.core_allow_v6"),
        synproxy=bool(fw_raw.get("synproxy", False)),
        docker_forward_guard=bool(fw_raw.get("docker_forward_guard", True)),
        scanners_block_v4=_validate_cidrs(fw_raw.get("scanners_block_v4", []), 4, "firewall.scanners_block_v4"),
        scanners_block_v6=_validate_cidrs(fw_raw.get("scanners_block_v6", []), 6, "firewall.scanners_block_v6"),
    )

    fb_raw = raw.get("fallback", {})
    if not isinstance(fb_raw, dict):
        raise ConfigError("[fallback] must be a table")
    fb_tpl = str(fb_raw.get("template", "auto")).strip().lower()
    if fb_tpl not in VALID_FALLBACK_TEMPLATES:
        raise ConfigError(f"fallback.template must be one of {sorted(VALID_FALLBACK_TEMPLATES)}")
    fb_port = _validate_port(fb_raw.get("listen_port", 18080), "fallback.listen_port")
    fb_metrics_port = _validate_port(fb_raw.get("fallback_metrics_port", 18081), "fallback.fallback_metrics_port")
    if fb_port == fb_metrics_port:
        raise ConfigError("fallback.listen_port and fallback.fallback_metrics_port must differ")
    fallback = FallbackConfig(
        template=fb_tpl,
        site_title=str(fb_raw.get("site_title", "")).strip(),
        listen_host=str(fb_raw.get("listen_host", "127.0.0.1")).strip() or "127.0.0.1",
        listen_port=fb_port,
        fallback_metrics_port=fb_metrics_port,
        acme_method=str(fb_raw.get("acme_method", "http01")).strip().lower(),
        acme_email=str(fb_raw.get("acme_email", "")).strip(),
        tls_cert_path=str(fb_raw.get("tls_cert_path", "")).strip(),
        tls_key_path=str(fb_raw.get("tls_key_path", "")).strip(),
    )
    if fallback.acme_method not in {"http01", "managed"}:
        raise ConfigError("fallback.acme_method must be 'http01' or 'managed'")

    rn_raw = raw.get("remnanode", {})
    if not isinstance(rn_raw, dict):
        raise ConfigError("[remnanode] must be a table")
    rn_image = str(rn_raw.get("image", "ghcr.io/remnawave/node:latest")).strip()
    if not rn_image or any(ch.isspace() for ch in rn_image):
        raise ConfigError(f"Invalid remnanode.image {rn_image!r}")
    prefetch_time = str(rn_raw.get("prefetch_time", "02:45")).strip()
    update_time = str(rn_raw.get("update_time", "03:00")).strip()
    if not TIME_HHMM_RE.fullmatch(prefetch_time) or not TIME_HHMM_RE.fullmatch(update_time):
        raise ConfigError("remnanode.prefetch_time and update_time must use HH:MM 24h format")
    remnanode = RemnanodeConfig(
        image=rn_image,
        node_port=_validate_port(rn_raw.get("node_port", firewall.panel_port), "remnanode.node_port"),
        compose_dir=str(rn_raw.get("compose_dir", "/opt/remnanode")).strip(),
        secret_key_file=str(rn_raw.get("secret_key_file", "/opt/remnanode/.env")).strip(),
        auto_update=bool(rn_raw.get("auto_update", True)),
        prefetch_time=prefetch_time,
        update_time=update_time,
        timezone=str(rn_raw.get("timezone", "Europe/Moscow")).strip(),
        health_timeout_sec=max(5, int(rn_raw.get("health_timeout_sec", 30))),
        rollback_on_failure=bool(rn_raw.get("rollback_on_failure", True)),
    )

    tel_raw = raw.get("telemetry", {})
    if not isinstance(tel_raw, dict):
        raise ConfigError("[telemetry] must be a table")
    telemetry = TelemetryConfig(
        xray_api_addr=str(tel_raw.get("xray_api_addr", "127.0.0.1:61000")).strip(),
        poll_interval_sec=max(5, int(tel_raw.get("poll_interval_sec", 30))),
        real_user_bytes_threshold=max(1024, int(tel_raw.get("real_user_bytes_threshold", 65536))),
        probe_bytes_ceiling=max(512, int(tel_raw.get("probe_bytes_ceiling", 16384))),
        long_session_min_sec=max(2, int(tel_raw.get("long_session_min_sec", 10))),
        vnstat_enabled=bool(tel_raw.get("vnstat_enabled", True)),
        beszel_enabled=bool(tel_raw.get("beszel_enabled", False)),
        beszel_hub_url=str(tel_raw.get("beszel_hub_url", "")).strip(),
    )

    ag_raw = raw.get("agent", {})
    if not isinstance(ag_raw, dict):
        raise ConfigError("[agent] must be a table")
    agent = AgentConfig(
        enabled=bool(ag_raw.get("enabled", False)),
        socket_path=str(ag_raw.get("socket_path", "/run/betternode/agent.sock")).strip(),
        mtls_ca_cert=str(ag_raw.get("mtls_ca_cert", "/etc/betternode/mtls/ca.crt")).strip(),
        mtls_server_cert=str(ag_raw.get("mtls_server_cert", "/etc/betternode/mtls/node.crt")).strip(),
        mtls_server_key=str(ag_raw.get("mtls_server_key", "/etc/betternode/mtls/node.key")).strip(),
    )

    warp_raw = raw.get("warp", {})
    if not isinstance(warp_raw, dict):
        raise ConfigError("[warp] must be a table")
    warp = WarpConfig(
        enabled=bool(warp_raw.get("enabled", True)),
        socks_host=str(warp_raw.get("socks_host", "127.0.0.1")).strip() or "127.0.0.1",
        socks_port=_validate_port(warp_raw.get("socks_port", 40000), "warp.socks_port"),
        outbound_tag=str(warp_raw.get("outbound_tag", "WARP")).strip() or "WARP",
    )

    rd_raw = raw.get("reddit", {})
    if not isinstance(rd_raw, dict):
        raise ConfigError("[reddit] must be a table")
    rd_mode = str(rd_raw.get("mode", "auto" if warp.enabled else "disabled")).strip().lower()
    if rd_mode not in VALID_REDDIT_MODES:
        raise ConfigError(f"reddit.mode must be one of {sorted(VALID_REDDIT_MODES)}")
    reddit = RedditRoutingConfig(
        mode=rd_mode,
        detour_outbound_tag=str(rd_raw.get("detour_outbound_tag", "")).strip(),
        warp_outbound_tag=str(rd_raw.get("warp_outbound_tag", warp.outbound_tag if warp.enabled else "")).strip(),
        warp_socks_proxy=str(
            rd_raw.get("warp_socks_proxy", f"socks5h://{warp.socks_host}:{warp.socks_port}" if warp.enabled else "")
        ).strip(),
    )

    if len({ssh.port, 80, 443, firewall.panel_port, firewall.core_api_port}) < 5:
        raise ConfigError(
            "Ports ssh.port, 80, 443, firewall.panel_port, and firewall.core_api_port must all be distinct"
        )

    rw_raw = raw.get("remnawave_api", {})
    if not isinstance(rw_raw, dict):
        raise ConfigError("[remnawave_api] must be a table")
    remnawave_api = RemnawaveApiConfig(
        enabled=bool(rw_raw.get("enabled", False)),
        panel_url=str(rw_raw.get("panel_url", "")).strip().rstrip("/"),
        api_token=str(rw_raw.get("api_token", "")).strip(),
        api_token_file=str(rw_raw.get("api_token_file", "/etc/betternode/remnawave.token")).strip(),
        config_profile_uuid=str(rw_raw.get("config_profile_uuid", "")).strip(),
        sync_interval_hours=max(1, int(rw_raw.get("sync_interval_hours", 24))),
    )

    svc_raw = raw.get("services", {})
    if not isinstance(svc_raw, dict):
        raise ConfigError("[services] must be a table")
    services = OptionalServicesConfig(
        youtube_detour_outbound=str(svc_raw.get("youtube_detour_outbound", "")).strip(),
        spotify_outbound=str(svc_raw.get("spotify_outbound", "")).strip(),
        ai_outbound=str(svc_raw.get("ai_outbound", "")).strip(),
    )

    return NodeConfig(
        schema_version=schema_version,
        node=node,
        ssh=ssh,
        kernel=kernel,
        network=network,
        firewall=firewall,
        fallback=fallback,
        remnanode=remnanode,
        telemetry=telemetry,
        agent=agent,
        warp=warp,
        reddit=reddit,
        remnawave_api=remnawave_api,
        services=services,
    )


def load_config(path: Path | str = DEFAULT_CONFIG_PATH) -> NodeConfig:
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise ConfigError(
            f"Configuration file not found: {cfg_path}",
            hint="Create /etc/betternode/node.toml or run 'betternode setup'.",
        )
    text = cfg_path.read_text(encoding="utf-8")
    try:
        if cfg_path.suffix.lower() == ".json":
            raw = json.loads(text)
        else:
            raw = tomllib.loads(text)
    except Exception as exc:
        raise ConfigError(
            f"Failed to parse {cfg_path}: {exc}",
            hint="Fix syntax errors in node.toml and run 'betternode doctor'.",
        ) from exc
    return parse_config_dict(raw)


def _toml_val(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_val(v) for v in value) + "]"
    raise TypeError(f"Unsupported TOML value: {value!r}")


def dump_toml(cfg: NodeConfig) -> str:
    """Render NodeConfig as clean, human-editable TOML with zero external deps."""
    lines = [
        "# BetterNode 1.6.18 — Node Configuration",
        "# Edit this file and run 'betternode apply --plan' to preview changes.",
        f"schema_version = {cfg.schema_version}",
        "",
        "[node]",
        f"id = {_toml_val(cfg.node.id)}",
        f"fqdn = {_toml_val(cfg.node.fqdn)}",
        f"country = {_toml_val(cfg.node.country)}",
        f"environment = {_toml_val(cfg.node.environment)}",
        f"public_ip = {_toml_val(cfg.node.public_ip)}",
        "",
        "[ssh]",
        f"port = {_toml_val(cfg.ssh.port)}",
        f"authorized_keys = {_toml_val(cfg.ssh.authorized_keys)}",
        f"disable_password_auth = {_toml_val(cfg.ssh.disable_password_auth)}",
        f"preserve_root_console_password = {_toml_val(cfg.ssh.preserve_root_console_password)}",
        f"allow_v4 = {_toml_val(cfg.ssh.allow_v4)}",
        f"allow_v6 = {_toml_val(cfg.ssh.allow_v6)}",
        "",
        "[kernel]",
        f"profile = {_toml_val(cfg.kernel.profile)}",
        f"xanmod_flavor = {_toml_val(cfg.kernel.xanmod_flavor)}",
        f"auto_reboot = {_toml_val(cfg.kernel.auto_reboot)}",
        "",
        "[network]",
        f"interface = {_toml_val(cfg.network.interface)}",
        f"nat_mode = {_toml_val(cfg.network.nat_mode)}",
        "",
        "[network.fwmarks]",
    ]
    for role_name, mark in sorted(cfg.network.fwmarks.items()):
        lines.append(f"{role_name} = {mark}")
    lines.extend(
        [
            "",
            "[network.ipv6]",
            f"ingress = {_toml_val(cfg.network.ipv6.ingress)}",
            f"egress = {_toml_val(cfg.network.ipv6.egress)}",
            f"transfer_probe_url = {_toml_val(cfg.network.ipv6.transfer_probe_url)}",
            f"reason = {_toml_val(cfg.network.ipv6.reason)}",
        ]
    )
    for addr in cfg.network.addresses:
        lines.extend(
            [
                "",
                "[[network.addresses]]",
                f"id = {_toml_val(addr.id)}",
                f"ip = {_toml_val(addr.ip)}",
                f"roles = {_toml_val(addr.roles)}",
            ]
        )
    lines.extend(
        [
            "",
            "[firewall]",
            f"panel_port = {_toml_val(cfg.firewall.panel_port)}",
            f"panel_allow_v4 = {_toml_val(cfg.firewall.panel_allow_v4)}",
            f"panel_allow_v6 = {_toml_val(cfg.firewall.panel_allow_v6)}",
            f"core_api_port = {_toml_val(cfg.firewall.core_api_port)}",
            f"core_allow_v4 = {_toml_val(cfg.firewall.core_allow_v4)}",
            f"core_allow_v6 = {_toml_val(cfg.firewall.core_allow_v6)}",
            f"synproxy = {_toml_val(cfg.firewall.synproxy)}",
            f"docker_forward_guard = {_toml_val(cfg.firewall.docker_forward_guard)}",
            f"scanners_block_v4 = {_toml_val(cfg.firewall.scanners_block_v4)}",
            f"scanners_block_v6 = {_toml_val(cfg.firewall.scanners_block_v6)}",
            "",
            "[fallback]",
            f"template = {_toml_val(cfg.fallback.template)}",
            f"site_title = {_toml_val(cfg.fallback.site_title)}",
            f"listen_host = {_toml_val(cfg.fallback.listen_host)}",
            f"listen_port = {_toml_val(cfg.fallback.listen_port)}",
            f"fallback_metrics_port = {_toml_val(cfg.fallback.fallback_metrics_port)}",
            f"acme_method = {_toml_val(cfg.fallback.acme_method)}",
            f"acme_email = {_toml_val(cfg.fallback.acme_email)}",
            f"tls_cert_path = {_toml_val(cfg.fallback.tls_cert_path)}",
            f"tls_key_path = {_toml_val(cfg.fallback.tls_key_path)}",
            "",
            "[remnanode]",
            f"image = {_toml_val(cfg.remnanode.image)}",
            f"node_port = {_toml_val(cfg.remnanode.node_port)}",
            f"compose_dir = {_toml_val(cfg.remnanode.compose_dir)}",
            f"secret_key_file = {_toml_val(cfg.remnanode.secret_key_file)}",
            f"auto_update = {_toml_val(cfg.remnanode.auto_update)}",
            f"prefetch_time = {_toml_val(cfg.remnanode.prefetch_time)}",
            f"update_time = {_toml_val(cfg.remnanode.update_time)}",
            f"timezone = {_toml_val(cfg.remnanode.timezone)}",
            f"health_timeout_sec = {_toml_val(cfg.remnanode.health_timeout_sec)}",
            f"rollback_on_failure = {_toml_val(cfg.remnanode.rollback_on_failure)}",
            "",
            "[telemetry]",
            f"xray_api_addr = {_toml_val(cfg.telemetry.xray_api_addr)}",
            f"poll_interval_sec = {_toml_val(cfg.telemetry.poll_interval_sec)}",
            f"real_user_bytes_threshold = {_toml_val(cfg.telemetry.real_user_bytes_threshold)}",
            f"probe_bytes_ceiling = {_toml_val(cfg.telemetry.probe_bytes_ceiling)}",
            f"long_session_min_sec = {_toml_val(cfg.telemetry.long_session_min_sec)}",
            f"vnstat_enabled = {_toml_val(cfg.telemetry.vnstat_enabled)}",
            f"beszel_enabled = {_toml_val(cfg.telemetry.beszel_enabled)}",
            f"beszel_hub_url = {_toml_val(cfg.telemetry.beszel_hub_url)}",
            "",
            "[agent]",
            f"enabled = {_toml_val(cfg.agent.enabled)}",
            f"socket_path = {_toml_val(cfg.agent.socket_path)}",
            f"mtls_ca_cert = {_toml_val(cfg.agent.mtls_ca_cert)}",
            f"mtls_server_cert = {_toml_val(cfg.agent.mtls_server_cert)}",
            f"mtls_server_key = {_toml_val(cfg.agent.mtls_server_key)}",
            "",
            "[warp]",
            f"enabled = {_toml_val(cfg.warp.enabled)}",
            f"socks_host = {_toml_val(cfg.warp.socks_host)}",
            f"socks_port = {_toml_val(cfg.warp.socks_port)}",
            f"outbound_tag = {_toml_val(cfg.warp.outbound_tag)}",
            "",
            "[reddit]",
            f"mode = {_toml_val(cfg.reddit.mode)}",
            f"detour_outbound_tag = {_toml_val(cfg.reddit.detour_outbound_tag)}",
            f"warp_outbound_tag = {_toml_val(cfg.reddit.warp_outbound_tag)}",
            f"warp_socks_proxy = {_toml_val(cfg.reddit.warp_socks_proxy)}",
            "",
            "[services]",
            f"youtube_detour_outbound = {_toml_val(cfg.services.youtube_detour_outbound)}",
            f"spotify_outbound = {_toml_val(cfg.services.spotify_outbound)}",
            f"ai_outbound = {_toml_val(cfg.services.ai_outbound)}",
            "",
            "[remnawave_api]",
            f"enabled = {_toml_val(cfg.remnawave_api.enabled)}",
            f"panel_url = {_toml_val(cfg.remnawave_api.panel_url)}",
            f"api_token_file = {_toml_val(cfg.remnawave_api.api_token_file)}",
            f"config_profile_uuid = {_toml_val(cfg.remnawave_api.config_profile_uuid)}",
            f"sync_interval_hours = {_toml_val(cfg.remnawave_api.sync_interval_hours)}",
            "",
        ]
    )
    return "\n".join(lines)
