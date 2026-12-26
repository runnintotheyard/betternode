"""Scanner-friendly multi-page static fallback pool, nginx config, HTTP-01 ACME, and mTLS proxy."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any

from betternode.config import NodeConfig
from betternode.models import PlanStep, SecurityError
from betternode.shell import CommandRunner
from betternode.state import atomic_write_text


FALLBACK_ROOT = Path("/var/lib/betternode/fallback/site")
NGINX_SITE_CONF = Path("/etc/nginx/conf.d/betternode.conf")
FALLBACK_METRICS_LOG = Path("/var/log/nginx/fallback-metrics.log")

# Strictly forbidden anywhere in fallback HTML/CSS/SVG/meta/robots/sitemap/headers
FORBIDDEN_TERMS: tuple[str, ...] = (
    "betternode",
    "vpn",
    "proxy",
    "xray",
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "remnawave",
    "remnanode",
    "betternode",
    "bypass",
    "tunnel",
    "detour",
)
FORBIDDEN_RE = re.compile(r"\b(?:" + "|".join(re.escape(w) for w in FORBIDDEN_TERMS) + r")\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class FallbackSiteProfile:
    key: str
    brand: str
    tagline: str
    city: str
    email: str
    accent: str
    bg: str
    surface: str
    ink: str
    hero_heading: str
    hero_copy: str
    sections: tuple[tuple[str, str], ...]
    about_copy: str


SITE_PROFILES: dict[str, FallbackSiteProfile] = {
    "nordic_arch": FallbackSiteProfile(
        key="nordic_arch",
        brand="Klara & Lind Architects",
        tagline="Timber residential architecture and coastal renovation studio",
        city="Gothenburg, Sweden",
        email="studio@klara-lind-arch.example",
        accent="#2c5f4b",
        bg="#f6f5f0",
        surface="#ffffff",
        ink="#1e2421",
        hero_heading="Quiet buildings shaped for northern light.",
        hero_copy="We design cross-laminated timber residences, public libraries, and adaptive re-use projects across western Sweden.",
        sections=(
            ("Residential", "Single-family homes engineered around seasonal daylight, passive insulation, and local spruce."),
            ("Public Spaces", "Small-scale municipal libraries, community halls, and waterfront pavilions."),
            ("Restoration", "Structural timber surveys and sensitive interior renewal for 20th-century brickwork."),
        ),
        about_copy="Founded in 2018 in Gothenburg, our practice of nine architects works directly with regional sawmills and structural engineers from feasibility through site completion.",
    ),
    "baltic_logistics": FallbackSiteProfile(
        key="baltic_logistics",
        brand="Vistula Freight Advisory",
        tagline="Maritime documentation, customs classification, and port scheduling",
        city="Gdansk, Poland",
        email="desk@vistula-freight.example",
        accent="#1d4d7a",
        bg="#f3f6f9",
        surface="#ffffff",
        ink="#16212c",
        hero_heading="Predictable customs clearance for Baltic container corridors.",
        hero_copy="Independent tariff classification, phytosanitary pre-checks, and bonded warehouse scheduling for mid-sized European importers.",
        sections=(
            ("Tariff Audits", "HS code verification and binding origin documentation ahead of vessel arrival."),
            ("Port Coordination", "Slot booking and drayage handoff for Gdansk and Gdynia deep-water terminals."),
            ("Compliance Archive", "Structured 5-year electronic customs folders prepared for routine statutory audits."),
        ),
        about_copy="Vistula Freight Advisory operates as a specialist desk supporting manufacturing and agricultural shippers moving cargo between northern Europe and inland rail hubs.",
    ),
    "csv_toolkit_docs": FallbackSiteProfile(
        key="csv_toolkit_docs",
        brand="TabulaSpec Documentation",
        tagline="Deterministic schema validation for delimited text and ledger exports",
        city="Munich, Germany",
        email="maintainers@tabulaspec.example",
        accent="#3d4ea8",
        bg="#f7f8fb",
        surface="#ffffff",
        ink="#1c2030",
        hero_heading="Validate CSV and TSV ledgers before they reach your warehouse.",
        hero_copy="TabulaSpec checks column types, decimal precision, ISO-8601 timestamps, and UTF-8 encoding in a single streaming pass.",
        sections=(
            ("Schema Rules", "Declare required headers, nullable fields, regex patterns, and cross-column totals in plain JSON."),
            ("Streaming Engine", "Constant-memory validation suitable for nightly accounting dumps and CI pipelines."),
            ("Exit Codes", "Machine-readable summaries with line numbers, column indices, and deterministic non-zero exit statuses."),
        ),
        about_copy="TabulaSpec started as an internal finance engineering utility in 2021 to stop malformed bank exports from breaking nightly ETL imports.",
    ),
    "studio_lens": FallbackSiteProfile(
        key="studio_lens",
        brand="Martin Novak Photography",
        tagline="Architectural, editorial, and medium-format documentary archive",
        city="Prague, Czechia",
        email="bookings@novak-frames.example",
        accent="#8a4b2a",
        bg="#faf7f4",
        surface="#ffffff",
        ink="#231e1b",
        hero_heading="Still frames of urban craft, interiors, and winter transit.",
        hero_copy="Commissioned architectural studies and long-form editorial essays photographed on digital and 120 film across Central Europe.",
        sections=(
            ("Interiors", "Natural-light documentation for furniture makers, ceramic workshops, and independent hotels."),
            ("Editorial", "Print features and book monographs produced in collaboration with regional journals."),
            ("Archival Prints", "Small-edition pigment prints on cotton rag paper signed and numbered in Prague."),
        ),
        about_copy="Martin Novak is an independent photographer working out of Karlin, Prague. Selected prints are held in private collections in Vienna, Zurich, and Berlin.",
    ),
    "craft_press": FallbackSiteProfile(
        key="craft_press",
        brand="Havel Letterpress & Bindery",
        tagline="Small-run relief printing, thread-sewn editions, and cotton stationery",
        city="Vienna, Austria",
        email="workshop@havel-press.example",
        accent="#6e2c3b",
        bg="#f8f4f0",
        surface="#ffffff",
        ink="#261c1e",
        hero_heading="Tactile print crafted on restored platen presses.",
        hero_copy="We print museum catalogues, exhibition invitations, and numbered chapbooks using metal type, photopolymer plates, and archival inks.",
        sections=(
            ("Relief Printing", "Crisp impression on 300-600 gsm cotton and recycled linen stocks."),
            ("Bookbinding", "Smyth-sewn flat-lay spines, cloth boards, and blind debossing for small runs."),
            ("Paper Samples", "Order a quarterly swatch pack showing current European mill stocks."),
        ),
        about_copy="Our workshop in Neubau has operated continuously since 1996, combining traditional letterpress tooling with modern digital prepress workflows.",
    ),
}


def select_fallback_profile(cfg: NodeConfig) -> FallbackSiteProfile:
    if cfg.fallback.template != "auto" and cfg.fallback.template in SITE_PROFILES:
        return SITE_PROFILES[cfg.fallback.template]
    keys = sorted(SITE_PROFILES.keys())
    idx = int(hashlib.sha256(cfg.node.id.encode("utf-8")).hexdigest(), 16) % len(keys)
    return SITE_PROFILES[keys[idx]]


def _render_layout(profile: FallbackSiteProfile, page_title: str, active: str, body_html: str) -> str:
    brand = profile.brand
    nav_items = [
        ("index.html", "Overview", "home"),
        ("about.html", "Practice", "about"),
        ("contact.html", "Contact", "contact"),
        ("privacy.html", "Privacy", "privacy"),
    ]
    nav_html = "".join(
        f'<a href="/{href}" class="{"active" if key == active else ""}">{label}</a>'
        for href, label, key in nav_items
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{page_title} — {brand}</title>
  <meta name="description" content="{profile.tagline}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header class="site-header">
    <div class="wrap bar">
      <a class="brand" href="/">{brand}</a>
      <nav aria-label="Main navigation">{nav_html}</nav>
    </div>
  </header>
  <main class="wrap">
{body_html}
  </main>
  <footer class="site-footer">
    <div class="wrap foot">
      <span>&copy; 2026 {brand} &middot; {profile.city}</span>
      <span><a href="/privacy.html">Privacy Notice</a> &middot; <a href="/contact.html">Inquiries</a></span>
    </div>
  </footer>
</body>
</html>
"""


def render_fallback_files(cfg: NodeConfig) -> dict[str, str]:
    """Generate a complete multi-page static website with zero forbidden keywords."""
    profile = select_fallback_profile(cfg)
    brand = cfg.fallback.site_title or profile.brand
    if FORBIDDEN_RE.search(brand):
        raise SecurityError(
            f"fallback.site_title contains a forbidden term: {brand!r}",
            hint="Use a neutral, ordinary business or portfolio name with zero VPN/brand terms.",
        )
    effective = FallbackSiteProfile(
        key=profile.key,
        brand=brand,
        tagline=profile.tagline,
        city=profile.city,
        email=profile.email,
        accent=profile.accent,
        bg=profile.bg,
        surface=profile.surface,
        ink=profile.ink,
        hero_heading=profile.hero_heading,
        hero_copy=profile.hero_copy,
        sections=profile.sections,
        about_copy=profile.about_copy,
    )

    cards_html = "\n".join(
        f'      <article class="card"><h2>{title}</h2><p>{desc}</p></article>'
        for title, desc in effective.sections
    )
    index_body = f"""    <section class="hero">
      <p class="eyebrow">{effective.city}</p>
      <h1>{effective.hero_heading}</h1>
      <p class="lead">{effective.hero_copy}</p>
      <p><a class="btn" href="/contact.html">Request Information</a></p>
    </section>
    <section class="grid">
{cards_html}
    </section>"""

    about_body = f"""    <section class="prose">
      <h1>About {effective.brand}</h1>
      <p>{effective.about_copy}</p>
      <p>We publish project summaries and documentation quarterly. Direct inquiries are answered during standard Central European business hours (Monday to Friday, 09:00–17:30).</p>
    </section>"""

    contact_body = f"""    <section class="prose">
      <h1>Contact</h1>
      <p><strong>Office:</strong> {effective.city}</p>
      <p><strong>Email:</strong> {effective.email}</p>
      <p>Please include project timeline, scope, and reference documents when reaching out. Unsolicited commercial mailings are discarded.</p>
    </section>"""

    privacy_body = f"""    <section class="prose">
      <h1>Privacy Notice</h1>
      <p>{effective.brand} serves purely informational static pages. This website does not set advertising cookies, run third-party analytics trackers, or collect personal profiles.</p>
      <p>Standard web server operational logs are rotated automatically and retained only for basic reliability and abuse prevention.</p>
    </section>"""

    not_found_body = """    <section class="prose">
      <h1>404 — Page Not Found</h1>
      <p>The requested document could not be located on this server.</p>
      <p><a href="/">Return to the overview page</a></p>
    </section>"""

    css = f""":root {{
  --accent: {effective.accent};
  --bg: {effective.bg};
  --surface: {effective.surface};
  --ink: {effective.ink};
  --muted: #5a626a;
  --border: #e2e4e8;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--ink);
  line-height: 1.6;
}}
.wrap {{ max-width: 960px; margin: 0 auto; padding: 0 20px; }}
.site-header {{ background: var(--surface); border-bottom: 1px solid var(--border); }}
.bar {{ display: flex; justify-content: space-between; align-items: center; min-height: 64px; gap: 16px; flex-wrap: wrap; }}
.brand {{ font-weight: 600; color: var(--ink); text-decoration: none; font-size: 1.05rem; }}
nav a {{ color: var(--muted); text-decoration: none; margin-left: 18px; font-size: 0.95rem; }}
nav a.active, nav a:hover {{ color: var(--accent); }}
.hero {{ padding: 64px 0 36px; max-width: 680px; }}
.eyebrow {{ text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.78rem; color: var(--accent); margin: 0 0 10px; }}
h1 {{ font-size: 2.1rem; line-height: 1.2; margin: 0 0 16px; font-weight: 600; }}
.lead {{ color: var(--muted); font-size: 1.08rem; margin: 0 0 24px; }}
.btn {{ display: inline-block; background: var(--accent); color: #fff; padding: 10px 18px; border-radius: 6px; text-decoration: none; font-size: 0.95rem; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; padding: 16px 0 64px; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 22px; }}
.card h2 {{ margin: 0 0 8px; font-size: 1.08rem; }}
.card p {{ margin: 0; color: var(--muted); font-size: 0.95rem; }}
.prose {{ max-width: 680px; padding: 48px 0 72px; }}
.site-footer {{ border-top: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: 0.88rem; }}
.foot {{ display: flex; justify-content: space-between; padding: 22px 20px; flex-wrap: wrap; gap: 12px; }}
.foot a {{ color: var(--muted); text-decoration: none; }}
"""

    favicon = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="6" fill="{effective.accent}"/>
  <rect x="8" y="8" width="16" height="16" rx="2" fill="#ffffff" fill-opacity="0.9"/>
</svg>
"""

    robots = "User-agent: *\nAllow: /\nSitemap: /sitemap.xml\n"
    sitemap = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>/</loc></url>
  <url><loc>/about.html</loc></url>
  <url><loc>/contact.html</loc></url>
  <url><loc>/privacy.html</loc></url>
</urlset>
"""

    files = {
        "index.html": _render_layout(effective, "Overview", "home", index_body),
        "about.html": _render_layout(effective, "Practice", "about", about_body),
        "contact.html": _render_layout(effective, "Contact", "contact", contact_body),
        "privacy.html": _render_layout(effective, "Privacy", "privacy", privacy_body),
        "404.html": _render_layout(effective, "Not Found", "", not_found_body),
        "styles.css": css,
        "favicon.svg": favicon,
        "robots.txt": robots,
        "sitemap.xml": sitemap,
    }
    violations = audit_fallback_dict(files)
    if violations:
        raise SecurityError(
            "Generated fallback site failed scanner-hygiene check",
            details={"violations": violations},
        )
    return files


def audit_fallback_dict(files: dict[str, str]) -> list[str]:
    """Return any forbidden keyword hits across rendered fallback files."""
    hits: list[str] = []
    for name, content in files.items():
        found = sorted({m.group(0).lower() for m in FORBIDDEN_RE.finditer(content)})
        if found:
            hits.append(f"{name}: forbidden terms {found}")
    return hits


def audit_fallback_dir(root: Path = FALLBACK_ROOT) -> list[str]:
    if not root.is_dir():
        return [f"Fallback directory missing: {root}"]
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            files[str(path.relative_to(root))] = path.read_text(encoding="utf-8", errors="replace")
    return audit_fallback_dict(files)


def mtls_certs_present(cfg: NodeConfig) -> bool:
    return all(
        Path(p).is_file()
        for p in (cfg.agent.mtls_ca_cert, cfg.agent.mtls_server_cert, cfg.agent.mtls_server_key)
    )


def _nginx_supports_http2_directive(runner: CommandRunner) -> bool:
    """Return True if installed nginx is >= 1.25.1 (supports standalone `http2 on;` directive)."""
    res = runner.run(["nginx", "-v"], check=False, timeout=5)
    raw = (res.stderr or "") + (res.stdout or "")
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", raw)
    if not m:
        return True
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return ver >= (1, 25, 1)


def render_nginx_config(
    cfg: NodeConfig,
    *,
    site_root: Path = FALLBACK_ROOT,
    include_mtls: bool | None = None,
    enable_http2_directive: bool = True,
) -> str:
    """Render clean nginx config: HTTP-01 ACME :80, static fallback, dedicated Xray fallback metrics listener, and mTLS Core API."""
    fb_host = cfg.fallback.listen_host
    fb_port = cfg.fallback.listen_port
    fb_metrics_port = cfg.fallback.fallback_metrics_port
    enable_mtls = cfg.agent.enabled if include_mtls is None else include_mtls

    blocks: list[str] = [
        "# Managed by BetterNode 1.6.18 — edit /etc/betternode/node.toml and run 'betternode apply'",
        "log_format fs_fallback_metric '$time_iso8601 $status $bytes_sent $request_time';",
        "",
        "# Port 80: HTTP-01 ACME challenge + clean redirect to HTTPS",
        "server {",
        "    listen 80;",
    ]
    if cfg.network.ipv6.ingress == "enabled":
        blocks.append("    listen [::]:80;")
    blocks.extend(
        [
            f"    server_name {cfg.node.fqdn};",
            "    server_tokens off;",
            "    location ^~ /.well-known/acme-challenge/ {",
            "        root /var/www/acme;",
            "        default_type text/plain;",
            "    }",
            "    location / {",
            "        return 301 https://$host$request_uri;",
            "    }",
            "}",
            "",
            f"# Primary local static fallback listener ({fb_host}:{fb_port})",
            "server {",
            f"    listen {fb_host}:{fb_port};",
            "    server_name _;",
            "    server_tokens off;",
            f"    root {site_root};",
            "    index index.html;",
            "    error_page 404 /404.html;",
            "    location / {",
            "        try_files $uri $uri/ =404;",
            "    }",
            "}",
            "",
            "# Xray fallback Unix socket listener (HTTP/1.1 + HTTP/2 on a single socket with PROXY protocol v2)",
            "server {",
            "    listen unix:/run/betternode-fallback/nginx.sock proxy_protocol;",
            *(["    http2 on;"] if enable_http2_directive else []),
            "    server_name _;",
            "    server_tokens off;",
            "    set_real_ip_from unix:;",
            "    real_ip_header proxy_protocol;",
            f"    root {site_root};",
            "    index index.html;",
            "    error_page 404 /404.html;",
            f"    access_log {FALLBACK_METRICS_LOG} fs_fallback_metric;",
            "    location / {",
            "        try_files $uri $uri/ =404;",
            "    }",
            "}",
        ]
    )

    if enable_mtls:
        blocks.extend(
            [
                "",
                f"# BetterNode Monitoring Core mTLS Node API (:{cfg.firewall.core_api_port} -> Unix socket)",
                "server {",
                f"    listen {cfg.firewall.core_api_port} ssl;",
            ]
        )
        if cfg.firewall.core_allow_v6:
            blocks.append(f"    listen [::]:{cfg.firewall.core_api_port} ssl;")
        blocks.extend(
            [
                "    server_name _;",
                "    server_tokens off;",
                "    ssl_protocols TLSv1.3;",
                f"    ssl_certificate {cfg.agent.mtls_server_cert};",
                f"    ssl_certificate_key {cfg.agent.mtls_server_key};",
                f"    ssl_client_certificate {cfg.agent.mtls_ca_cert};",
                "    ssl_verify_client on;",
                "    location / {",
                f"        proxy_pass http://unix:{cfg.agent.socket_path}:;",
                "        proxy_set_header X-Client-CN $ssl_client_s_dn;",
                "        proxy_read_timeout 100s;",
                "    }",
                "}",
            ]
        )

    return "\n".join(blocks) + "\n"


def _ensure_nginx_socket_group(runner: CommandRunner) -> bool:
    """Ensure the `nginx` worker user (used by nginx.org packages) belongs to `www-data`
    so it can connect to `/run/betternode/agent.sock` (mode 0660, root:www-data).
    Returns True if group membership was updated (requiring `systemctl restart nginx`).
    """
    id_res = runner.run(["id", "-nG", "nginx"], check=False, timeout=10)
    if id_res.returncode != 0:
        return False
    groups = set(id_res.stdout.split())
    if "www-data" in groups:
        return False
    grp_res = runner.run(["getent", "group", "www-data"], check=False, timeout=10)
    if grp_res.returncode != 0:
        return False
    runner.run(["usermod", "-aG", "www-data", "nginx"], check=True, timeout=15)
    return True


def apply_fallback_and_nginx(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    site_root: Path = FALLBACK_ROOT,
    nginx_conf: Path = NGINX_SITE_CONF,
    dry_run: bool = False,
) -> list[PlanStep]:
    files = render_fallback_files(cfg)
    profile = select_fallback_profile(cfg)
    site_changed = any(
        (not (site_root / name).is_file())
        or ((site_root / name).read_text(encoding="utf-8", errors="replace") != content)
        for name, content in files.items()
    )
    include_mtls = cfg.agent.enabled and mtls_certs_present(cfg)
    http2_supported = True if dry_run else _nginx_supports_http2_directive(runner)
    nginx_text = render_nginx_config(
        cfg,
        site_root=site_root,
        include_mtls=include_mtls,
        enable_http2_directive=http2_supported,
    )
    nginx_changed = (not nginx_conf.is_file()) or (nginx_conf.read_text(encoding="utf-8", errors="replace") != nginx_text)

    mtls_note = "with mTLS Core API" if include_mtls else "without mTLS block (certs not yet provisioned)"
    steps = [
        PlanStep("fallback", "site", f"Install fallback template '{profile.key}' ({len(files)} files)", changed=site_changed),
        PlanStep("fallback", "nginx", f"Write and validate {nginx_conf} ({mtls_note})", changed=nginx_changed),
    ]
    if dry_run:
        return steps

    if site_changed:
        site_root.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            atomic_write_text(site_root / name, content, mode=0o644)

    group_updated = _ensure_nginx_socket_group(runner) if include_mtls else False

    if nginx_changed:
        Path("/var/www/acme").mkdir(parents=True, exist_ok=True)
        Path("/run/betternode-fallback").mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            Path("/etc/tmpfiles.d/betternode-fallback.conf"),
            "d /run/betternode-fallback 0755 root root -\n",
            mode=0o644,
        )
        prev = nginx_conf.read_text(encoding="utf-8", errors="replace") if nginx_conf.is_file() else None
        atomic_write_text(nginx_conf, nginx_text, mode=0o644)
        try:
            runner.run(["nginx", "-t"], check=True, timeout=15)
            action = "restart" if group_updated else "reload"
            runner.run(["systemctl", action, "nginx"], check=True, timeout=20)
        except Exception:
            if prev is None:
                nginx_conf.unlink(missing_ok=True)
            else:
                atomic_write_text(nginx_conf, prev, mode=0o644)
            raise
    elif group_updated:
        runner.run(["systemctl", "restart", "nginx"], check=True, timeout=20)
    return steps


def ensure_http01_certificate(
    cfg: NodeConfig,
    runner: CommandRunner,
    *,
    dry_run: bool = False,
) -> PlanStep:
    """Issue TLS certificate via HTTP-01 webroot on port 80 with DNS preflight & self-signed fallback."""
    cert_path_str, key_path_str = cfg.effective_tls_paths()
    cert_path = Path(cert_path_str)
    key_path = Path(key_path_str)
    self_signed_marker = cert_path.parent / ".self-signed"
    if not cfg.node.fqdn:
        return PlanStep("fallback", "tls_cert", "No FQDN configured (pure IP mode); skipping TLS cert", changed=False)
    if cfg.fallback.acme_method != "http01":
        return PlanStep("fallback", "tls_cert", f"Using externally managed TLS cert ({cert_path})", changed=False)
    if cert_path.is_file() and key_path.is_file() and not self_signed_marker.is_file():
        return PlanStep("fallback", "tls_cert", f"TLS certificate already present ({cert_path})", changed=False)
    if dry_run:
        return PlanStep("fallback", "tls_cert", f"Issue HTTP-01 TLS cert for {cfg.node.fqdn} via certbot webroot", changed=True)

    from betternode.preflight import check_domain_dns

    ingress_v4 = cfg.addresses_for_role("ingress", family=4)
    ingress_v6 = cfg.addresses_for_role("ingress", family=6)
    expected_v4 = cfg.node.public_ip if (cfg.network.nat_mode and cfg.node.public_ip) else (ingress_v4[0].ip if ingress_v4 else None)
    expected_v6 = ingress_v6[0].ip if ingress_v6 else None
    dns_res = check_domain_dns(
        cfg.node.fqdn,
        expected_v4=expected_v4,
        expected_v6=expected_v6,
        ipv6_egress_ok=(cfg.network.ipv6.egress == "enabled"),
    )

    Path("/var/www/acme").mkdir(parents=True, exist_ok=True)
    cert_path.parent.mkdir(parents=True, exist_ok=True)

    def _issue_self_signed(reason: str) -> PlanStep:
        runner.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "30",
                "-subj",
                f"/CN={cfg.node.fqdn}",
            ],
            check=True,
            timeout=30,
        )
        self_signed_marker.write_text(f"{reason}\n", encoding="utf-8")
        runner.run(["systemctl", "reload", "nginx"], check=False, timeout=15)
        return PlanStep(
            "fallback",
            "tls_cert",
            f"Issued temporary self-signed TLS cert for {cfg.node.fqdn} ({reason}); run 'betternode apply' after fixing DNS",
            changed=True,
            details={"self_signed": True, "reason": reason, "dns_status": dns_res.status},
        )

    if not dns_res.can_issue_le:
        return _issue_self_signed(f"dns={dns_res.status}")

    deploy_hook = (
        f"cp -L /etc/letsencrypt/live/{cfg.node.fqdn}/fullchain.pem {cert_path} && "
        f"cp -L /etc/letsencrypt/live/{cfg.node.fqdn}/privkey.pem {key_path} && "
        f"chmod 600 {key_path} && systemctl reload nginx"
    )
    cmd = [
        "certbot",
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--keep-until-expiring",
        "--webroot",
        "-w",
        "/var/www/acme",
        "-d",
        cfg.node.fqdn,
        "--deploy-hook",
        deploy_hook,
    ]
    if cfg.fallback.acme_email:
        cmd.extend(["--email", cfg.fallback.acme_email])
    else:
        cmd.append("--register-unsafely-without-email")
    res = runner.run(cmd, check=False, timeout=120)
    if not res.ok:
        return _issue_self_signed("certbot_failed")
    le_live = Path(f"/etc/letsencrypt/live/{cfg.node.fqdn}")
    if (le_live / "fullchain.pem").is_file() and (le_live / "privkey.pem").is_file():
        atomic_write_text(cert_path, (le_live / "fullchain.pem").read_text(encoding="utf-8"), mode=0o644)
        atomic_write_text(key_path, (le_live / "privkey.pem").read_text(encoding="utf-8"), mode=0o600)
        runner.run(["systemctl", "reload", "nginx"], check=False, timeout=15)
    self_signed_marker.unlink(missing_ok=True)
    return PlanStep("fallback", "tls_cert", f"Issued HTTP-01 TLS cert for {cfg.node.fqdn}", changed=True)


def read_fallback_metrics(log_path: Path = FALLBACK_METRICS_LOG, *, max_lines: int = 5000) -> dict[str, Any]:
    """Read aggregated Xray fallback hit counts and bytes from the dedicated listener log."""
    if not log_path.is_file():
        return {"hits_total": 0, "bytes_total": 0, "status_counts": {}}
    hits = 0
    total_bytes = 0
    statuses: dict[str, int] = {}
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-max_lines:]
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        status = parts[1]
        try:
            sent = int(parts[2])
        except ValueError:
            continue
        hits += 1
        total_bytes += sent
        statuses[status] = statuses.get(status, 0) + 1
    return {"hits_total": hits, "bytes_total": total_bytes, "status_counts": statuses}
