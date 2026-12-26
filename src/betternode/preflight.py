"""Host preflight inspection, DNS verification matrix, Cloudflare Proxy detection, and node identity.

Runs read-only checks before any system mutation so operators see every potential pitfall
(DNS mismatches, dead IPv6 AAAA, Cloudflare-proxied panel, 1:1 NAT, LXC, occupied ports,
SSH port conflicts, clock skew) upfront instead of failing mid-apply.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import urllib.error
import urllib.request
from typing import Any

from betternode.network import discover_local_addresses, probe_ipv6_egress
from betternode.shell import CommandRunner

# Official Cloudflare IPv4/IPv6 proxy ranges (used to detect orange-clouded Remnawave panels)
CLOUDFLARE_V4_CIDRS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(c)
    for c in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    )
)

CLOUDFLARE_V6_CIDRS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(c)
    for c in (
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

RFC1918_V4_CIDRS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
)

_PROVIDER_NOISE_RE = re.compile(
    r"\b(?:AS\d+|LLC|LTD|INC|GMBH|S\.R\.O\.?|A\.S\.?|B\.V\.?|S\.A\.?|PTE|LIMITED|CORP(?:ORATION)?|HOLDINGS?|GROUP|TECHNOLOGIES|SOLUTIONS|COMMUNICATIONS|NETWORKS?|SERVICES?|HOSTING|CLOUD|SYSTEMS?|INTERNET)\b",
    re.IGNORECASE,
)


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.version == 4:
        return any(addr in net for net in CLOUDFLARE_V4_CIDRS)
    return any(addr in net for net in CLOUDFLARE_V6_CIDRS)


def is_rfc1918_or_cgnat(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return addr.version == 4 and any(addr in net for net in RFC1918_V4_CIDRS)


def clean_provider_name(raw_org: str) -> str:
    """Turn 'AS24940 Hetzner Online GmbH' into clean 'Hetzner Online'."""
    cleaned = re.sub(r"^AS\d+\s+", "", raw_org.strip(), flags=re.IGNORECASE)
    cleaned = re.sub(r"[^A-Za-z0-9\s-]", " ", cleaned)
    cleaned = _PROVIDER_NOISE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" -")
    return cleaned[:18].strip() or "VPS"


def build_default_node_name(country: str, provider: str, city: str) -> str:
    """Build a Remnawave-safe node/profile name (<=30 chars, [A-Za-z0-9 _-])."""
    parts = [p for p in (country.upper()[:2], clean_provider_name(provider), re.sub(r"[^A-Za-z0-9 -]", "", city).strip()) if p]
    name = re.sub(r"\s+", " ", " ".join(parts)).strip()
    return (name[:30].rstrip() if name else "BetterNode")


@dataclass(slots=True)
class DnsCheckResult:
    """Complete DNS preflight verification result for a node FQDN."""

    fqdn: str
    status: str  # "no_domain" | "ok" | "missing_a" | "a_mismatch" | "aaaa_dead_ipv6" | "aaaa_mismatch"
    can_issue_le: bool
    resolved_v4: tuple[str, ...] = ()
    resolved_v6: tuple[str, ...] = ()
    expected_v4: str | None = None
    expected_v6: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fqdn": self.fqdn,
            "status": self.status,
            "can_issue_le": self.can_issue_le,
            "resolved_v4": list(self.resolved_v4),
            "resolved_v6": list(self.resolved_v6),
            "expected_v4": self.expected_v4,
            "expected_v6": self.expected_v6,
            "warnings": list(self.warnings),
        }


def resolve_dns_records(hostname: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Resolve A and AAAA records via stdlib getaddrinfo."""
    v4: list[str] = []
    v6: list[str] = []
    for fam, target in ((socket.AF_INET, v4), (socket.AF_INET6, v6)):
        try:
            infos = socket.getaddrinfo(hostname, None, fam, socket.SOCK_STREAM)
            for info in infos:
                ip = str(info[4][0])
                if ip not in target:
                    target.append(ip)
        except OSError:
            pass
    return tuple(v4), tuple(v6)


def check_domain_dns(
    fqdn: str,
    *,
    expected_v4: str | None,
    expected_v6: str | None = None,
    ipv6_egress_ok: bool = False,
    resolver=resolve_dns_records,
) -> DnsCheckResult:
    """Check A and AAAA records thoroughly before calling Let's Encrypt HTTP-01.

    Handles every real-world mismatch:
    - no_domain: fqdn is empty (pure IP / Reality mode)
    - missing_a: no A record found
    - a_mismatch: A record exists but does not match expected_v4
    - aaaa_dead_ipv6: AAAA record exists while server IPv6 is broken/disabled (LE hits IPv6 first!)
    - aaaa_mismatch: AAAA record exists and server has IPv6, but AAAA points to a DIFFERENT IPv6
    - ok: A matches expected_v4 and (no AAAA, or AAAA matches working expected_v6)
    """
    clean_fqdn = fqdn.strip().lower().rstrip(".")
    if not clean_fqdn:
        return DnsCheckResult(fqdn="", status="no_domain", can_issue_le=False)

    res_v4, res_v6 = resolver(clean_fqdn)
    warnings: list[str] = []

    if not res_v4:
        warnings.append(
            f"DNS A-record for {clean_fqdn} not found (expected {expected_v4 or 'server IPv4'}). "
            "Will use temporary self-signed TLS; run 'betternode apply' after updating DNS."
        )
        return DnsCheckResult(
            fqdn=clean_fqdn,
            status="missing_a",
            can_issue_le=False,
            resolved_v4=res_v4,
            resolved_v6=res_v6,
            expected_v4=expected_v4,
            expected_v6=expected_v6,
            warnings=warnings,
        )

    if expected_v4 and expected_v4 not in res_v4:
        warnings.append(
            f"DNS A-record mismatch for {clean_fqdn}: resolves to {', '.join(res_v4)}, "
            f"but this server's ingress IPv4 is {expected_v4}."
        )
        return DnsCheckResult(
            fqdn=clean_fqdn,
            status="a_mismatch",
            can_issue_le=False,
            resolved_v4=res_v4,
            resolved_v6=res_v6,
            expected_v4=expected_v4,
            expected_v6=expected_v6,
            warnings=warnings,
        )

    if res_v6:
        if not ipv6_egress_ok or not expected_v6:
            warnings.append(
                f"DNS AAAA-record ({', '.join(res_v6)}) exists for {clean_fqdn}, but IPv6 on this server "
                "is unavailable/disabled. Let's Encrypt tries IPv6 first and will fail — remove AAAA or fix IPv6."
            )
            return DnsCheckResult(
                fqdn=clean_fqdn,
                status="aaaa_dead_ipv6",
                can_issue_le=False,
                resolved_v4=res_v4,
                resolved_v6=res_v6,
                expected_v4=expected_v4,
                expected_v6=expected_v6,
                warnings=warnings,
            )
        norm_expected_v6 = str(ipaddress.ip_address(expected_v6))
        norm_res_v6 = tuple(str(ipaddress.ip_address(x)) for x in res_v6)
        if norm_expected_v6 not in norm_res_v6:
            warnings.append(
                f"DNS AAAA-record mismatch for {clean_fqdn}: resolves to {', '.join(norm_res_v6)}, "
                f"but this server's IPv6 is {norm_expected_v6}. Update or remove AAAA before issuing TLS."
            )
            return DnsCheckResult(
                fqdn=clean_fqdn,
                status="aaaa_mismatch",
                can_issue_le=False,
                resolved_v4=res_v4,
                resolved_v6=norm_res_v6,
                expected_v4=expected_v4,
                expected_v6=norm_expected_v6,
                warnings=warnings,
            )

    return DnsCheckResult(
        fqdn=clean_fqdn,
        status="ok",
        can_issue_le=True,
        resolved_v4=res_v4,
        resolved_v6=res_v6,
        expected_v4=expected_v4,
        expected_v6=expected_v6,
        warnings=warnings,
    )


@dataclass(slots=True)
class PanelAclResolution:
    """Result of resolving a Remnawave panel URL for :2222 firewall ACL."""

    hostname: str
    resolved_v4: tuple[str, ...] = ()
    resolved_v6: tuple[str, ...] = ()
    behind_cloudflare_proxy: bool = False
    cf_ray_detected: bool = False
    warnings: list[str] = field(default_factory=list)


def resolve_panel_acl(
    panel_url: str,
    *,
    resolver=resolve_dns_records,
    header_probe=None,
) -> PanelAclResolution:
    """Resolve panel hostname and detect Cloudflare Proxy (orange cloud) before touching :2222 ACL."""
    clean = panel_url.strip()
    host = re.sub(r"^https?://", "", clean).split("/", 1)[0].split(":", 1)[0].strip().lower()
    if not host:
        return PanelAclResolution(hostname="", warnings=["Empty panel URL"])

    res_v4, res_v6 = resolver(host)
    cf_ip = any(is_cloudflare_ip(ip) for ip in (*res_v4, *res_v6))
    cf_ray = False

    if header_probe is not None:
        cf_ray = bool(header_probe(clean))
    else:
        try:
            req = urllib.request.Request(clean, method="HEAD", headers={"User-Agent": "betternode/1.6.18"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                cf_ray = "cf-ray" in {k.lower() for k in resp.headers.keys()}
        except urllib.error.HTTPError as exc:
            cf_ray = "cf-ray" in {k.lower() for k in exc.headers.keys()}
        except OSError:
            cf_ray = False

    behind_cf = cf_ip or cf_ray
    warnings: list[str] = []
    if behind_cf:
        warnings.append(
            f"Panel {host} is behind Cloudflare Proxy (orange cloud). "
            "Do NOT put Cloudflare proxy IPs into port 2222 ACL — enter the real origin IPv4 of your panel server."
        )
    elif not res_v4 and not res_v6:
        warnings.append(f"Could not resolve DNS for panel host {host}; enter panel origin IPv4 manually.")

    return PanelAclResolution(
        hostname=host,
        resolved_v4=() if behind_cf else res_v4,
        resolved_v6=() if behind_cf else res_v6,
        behind_cloudflare_proxy=behind_cf,
        cf_ray_detected=cf_ray,
        warnings=warnings,
    )


def detect_node_identity(http_get=None) -> dict[str, str]:
    """Cascade GeoIP lookup (ipinfo.io -> ip-api.com -> ifconfig.co -> hostname fallback)."""
    def _default_get(url: str) -> dict[str, Any]:
        req = urllib.request.Request(url, headers={"User-Agent": "betternode/1.6.18", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    getter = http_get or _default_get
    providers = (
        ("https://ipinfo.io/json", lambda d: (d.get("ip", ""), d.get("country", ""), d.get("city", ""), d.get("org", ""))),
        ("http://ip-api.com/json/?fields=query,countryCode,city,org,isp", lambda d: (d.get("query", ""), d.get("countryCode", ""), d.get("city", ""), d.get("org") or d.get("isp") or "")),
        ("https://ifconfig.co/json", lambda d: (d.get("ip", ""), d.get("country_iso", ""), d.get("city", ""), d.get("asn_org", ""))),
    )
    for url, extract in providers:
        try:
            data = getter(url)
            ip, country, city, org = extract(data)
            if ip:
                country_c = str(country or "EU").upper()[:2]
                city_c = str(city or "").strip()
                org_c = str(org or "").strip()
                return {
                    "public_ip": str(ip).strip(),
                    "country": country_c,
                    "city": city_c,
                    "provider": clean_provider_name(org_c),
                    "suggested_name": build_default_node_name(country_c, org_c, city_c),
                }
        except Exception:
            continue

    host = socket.gethostname() or "node-1"
    return {
        "public_ip": "",
        "country": "EU",
        "city": "",
        "provider": "VPS",
        "suggested_name": re.sub(r"[^A-Za-z0-9 _-]", "", host)[:30] or "BetterNode",
    }


def detect_current_ssh_port(sshd_config_path: Path = Path("/etc/ssh/sshd_config")) -> int:
    """Detect active SSH daemon port so interactive setup never accidentally resets a custom port."""
    candidates = [sshd_config_path]
    d_dir = sshd_config_path.parent / "sshd_config.d"
    if d_dir.is_dir():
        candidates.extend(sorted(d_dir.glob("*.conf")))
    for path in candidates:
        if not path.is_file():
            continue
        try:
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if stripped.startswith("#") or not stripped:
                    continue
                m = re.match(r"^Port\s+(\d+)$", stripped, re.IGNORECASE)
                if m:
                    port = int(m.group(1))
                    if 1 <= port <= 65535:
                        return port
        except OSError:
            continue
    return 22


def discover_existing_ssh_keys() -> tuple[str, ...]:
    """Read existing authorized_keys from root (and SUDO_USER) to prevent lockout."""
    paths = [Path("/root/.ssh/authorized_keys")]
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user and sudo_user != "root":
        paths.append(Path(f"/home/{sudo_user}/.ssh/authorized_keys"))
    keys: list[str] = []
    for p in paths:
        if not p.is_file():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if s and not s.startswith("#") and s.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
                    if s not in keys:
                        keys.append(s)
        except OSError:
            continue
    return tuple(keys)


@dataclass(slots=True)
class HostPreflightReport:
    """Structured preflight snapshot of a VPS before BetterNode touches anything."""

    os_pretty: str
    is_container: bool  # LXC / OpenVZ
    virt_type: str
    nic_v4s: tuple[str, ...]
    nic_v6s: tuple[str, ...]
    public_v4: str
    nat_mode: bool  # True when NIC only has RFC1918/CGNAT IPs (e.g. Oracle/AWS/GCP 1:1 NAT)
    ipv6_egress_ok: bool
    ssh_port: int
    recommended_panel_port: int
    existing_ssh_keys: tuple[str, ...]
    occupied_web_ports: dict[int, str]
    foreign_docker_containers: tuple[str, ...]
    ntp_synced: bool
    identity: dict[str, str]
    warnings: list[str] = field(default_factory=list)


def inspect_host_environment(runner: CommandRunner, *, http_get=None) -> HostPreflightReport:
    """Run all non-destructive host checks before interactive wizard or apply."""
    warnings: list[str] = []

    # 1. OS name
    os_pretty = "Linux"
    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        for line in os_rel.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
                break

    # 2. Virtualization (KVM vs LXC/OpenVZ container)
    virt_res = runner.run(["systemd-detect-virt", "--container"], check=False, timeout=5)
    is_container = virt_res.ok and virt_res.stdout.strip() not in ("", "none")
    virt_all = runner.run(["systemd-detect-virt"], check=False, timeout=5)
    virt_type = (virt_all.stdout.strip() or "bare-metal") if virt_all.ok else "unknown"
    if is_container:
        warnings.append(f"Container virtualization ({virt_type}) detected: XanMod kernel and SYNPROXY will be disabled.")

    # 3. NIC IPv4/IPv6 + NAT detection
    nic_v4s: list[str] = []
    nic_v6s: list[str] = []
    try:
        for item in discover_local_addresses(runner):
            if item.scope != "global":
                continue
            if item.family == 4 and item.ip not in nic_v4s:
                nic_v4s.append(item.ip)
            elif item.family == 6 and item.ip not in nic_v6s:
                nic_v6s.append(item.ip)
    except Exception:
        pass

    identity = detect_node_identity(http_get=http_get)
    public_v4 = identity.get("public_ip", "")
    nat_mode = bool(nic_v4s) and all(is_rfc1918_or_cgnat(ip) for ip in nic_v4s)
    if nat_mode:
        warnings.append(
            f"1:1 NAT detected (NIC={nic_v4s[0]}, public={public_v4 or 'unknown'}): "
            "BetterNode will skip public-IP SNAT and sendThrough to keep outbound traffic working."
        )

    # 4. IPv6 egress usability check
    ipv6_egress_ok = False
    if nic_v6s:
        v6_probe = probe_ipv6_egress(runner, source_ip=nic_v6s[0])
        ipv6_egress_ok = bool(v6_probe.get("available"))
        if not ipv6_egress_ok:
            warnings.append("Global IPv6 is present on interface, but outbound IPv6 connectivity failed; IPv6 egress will stay disabled.")

    # 5. SSH port + port 2222 collision + keys
    ssh_port = detect_current_ssh_port()
    recommended_panel_port = 2223 if ssh_port == 2222 else 2222
    if ssh_port == 2222:
        warnings.append("SSH is running on port 2222; RemnaNode panel_port will default to 2223 to avoid port conflict.")

    existing_keys = discover_existing_ssh_keys()
    if not existing_keys:
        warnings.append("No SSH public keys found in authorized_keys; password auth will stay enabled to prevent lockout.")

    # 6. Occupied web ports (80 / 443)
    occupied: dict[int, str] = {}
    ss_res = runner.run(["ss", "-tlnp"], check=False, timeout=5)
    if ss_res.ok:
        for line in ss_res.stdout.splitlines():
            for port in (80, 443):
                if re.search(rf":{port}\b", line):
                    proc = re.search(r'users:\(\("([^"]+)"', line)
                    occupied[port] = proc.group(1) if proc else "unknown"
    if occupied:
        details = ", ".join(f":{p} ({proc})" for p, proc in sorted(occupied.items()))
        warnings.append(f"Web port(s) already in use: {details}.")

    # 7. Foreign Docker containers
    foreign_docker: list[str] = []
    dk_res = runner.run(["docker", "ps", "--format", "{{.Names}}"], check=False, timeout=5)
    if dk_res.ok:
        for name in dk_res.stdout.splitlines():
            n = name.strip()
            if n and "remnanode" not in n.lower() and "betternode" not in n.lower():
                foreign_docker.append(n)
    if foreign_docker:
        warnings.append(
            f"Other Docker containers detected ({', '.join(foreign_docker[:5])}): "
            "docker_forward_guard will be disabled by default to avoid breaking them."
        )

    # 8. NTP / clock skew
    ntp_res = runner.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False, timeout=5)
    ntp_synced = ntp_res.ok and ntp_res.stdout.strip().lower() == "yes"
    if ntp_res.ok and not ntp_synced:
        warnings.append("System clock is not NTP-synchronized; BetterNode will enable systemd-timesyncd.")

    return HostPreflightReport(
        os_pretty=os_pretty,
        is_container=is_container,
        virt_type=virt_type,
        nic_v4s=tuple(nic_v4s),
        nic_v6s=tuple(nic_v6s),
        public_v4=public_v4,
        nat_mode=nat_mode,
        ipv6_egress_ok=ipv6_egress_ok,
        ssh_port=ssh_port,
        recommended_panel_port=recommended_panel_port,
        existing_ssh_keys=existing_keys,
        occupied_web_ports=occupied,
        foreign_docker_containers=tuple(foreign_docker),
        ntp_synced=ntp_synced,
        identity=identity,
        warnings=warnings,
    )
