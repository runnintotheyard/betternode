"""Interactive zero-dependency ANSI TUI wizard and management menu for BetterNode.

Invoked automatically when running `betternode` without subcommands or via `betternode init`.
"""

from __future__ import annotations

import getpass
from pathlib import Path
import re
import sys

from betternode import __version__
from betternode.apply import apply_config, rollback_revision
from betternode.config import (
    DEFAULT_CONFIG_PATH,
    AgentConfig,
    FallbackConfig,
    FirewallConfig,
    Ipv6Policy,
    KernelConfig,
    NetworkConfig,
    NodeConfig,
    NodeIdentity,
    OptionalServicesConfig,
    RedditRoutingConfig,
    RemnanodeConfig,
    RemnawaveApiConfig,
    SshConfig,
    WarpConfig,
    dump_toml,
    load_config,
    parse_config_dict,
)
from betternode.doctor import format_doctor_human, repair_node, run_doctor
from betternode.ech import load_ech_keypair
from betternode.network import reconcile_ipv4_topology
from betternode.preflight import (
    check_domain_dns,
    inspect_host_environment,
    resolve_panel_acl,
)
from betternode.reddit_routing import reconcile_reddit_routing
from betternode.remnawave_sync import (
    REQUIRED_AUTOPILOT_SCOPES,
    RemnawavePanelClient,
    cloudflare_resolve_zone_id,
    cloudflare_upsert_dns,
    export_standalone_profile,
    find_existing_node,
    provision_or_adopt_node,
    sync_profile_with_panel,
)
from betternode.shell import CommandRunner, SubprocessRunner
from betternode.state import StateStore, atomic_write_text
from betternode.youtube_routing import make_default_apply_routing_fn, reconcile_youtube_routing

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore


BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
CYAN = "\033[36m"
RESET = "\033[0m"


def _box(title: str, lines: list[str]) -> None:
    width = max(62, min(78, max((len(l) for l in lines), default=40) + 6))
    bar = "─" * max(2, width - len(title) - 5)
    print(f"\n{CYAN}╭─ {BOLD}{title}{RESET}{CYAN} {bar}╮{RESET}")
    for line in lines:
        print(f"{CYAN}│{RESET} {line}")
    print(f"{CYAN}╰{'─' * (width - 2)}╯{RESET}")


def _ask(prompt: str, default: str = "", *, secret: bool = False) -> str:
    suffix = f" [{default}]" if default and not secret else ""
    full = f"  {prompt}{suffix}: "
    raw = getpass.getpass(full) if secret else input(full)
    val = raw.strip()
    return val if val else default


def _ask_yes_no(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    ans = input(f"  {prompt} [{hint}]: ").strip().lower()
    if not ans:
        return default
    return ans in ("y", "yes", "д", "да")


def run_interactive_wizard(
    config_path: Path = DEFAULT_CONFIG_PATH,
    state_dir: Path | str = "/var/lib/betternode",
    *,
    runner: CommandRunner | None = None,
) -> NodeConfig | None:
    """Guided 5-screen TUI installation wizard (no mutations until final confirmation)."""
    cmd_runner = runner or SubprocessRunner()
    state = StateStore(state_dir)

    print(f"\n{BOLD}BetterNode v{__version__}{RESET} — автонастройка ноды для Remnawave")
    print(f"{DIM}Сканирование системы и сети...{RESET}")
    pf = inspect_host_environment(cmd_runner)

    # Screen 1: Preflight summary
    v4_list = list(pf.nic_v4s) if pf.nic_v4s else ([pf.public_v4] if pf.public_v4 else [])
    addresses = reconcile_ipv4_topology((), v4_list) if v4_list else ()
    if pf.ipv6_egress_ok and pf.nic_v6s:
        from betternode.config import AddressRole

        addresses = (*addresses, AddressRole(id="egress-v6", ip=pf.nic_v6s[0], family=6, roles=("ingress", "general-egress")))

    v4_summary = (
        f"Dual-IPv4 (ingress={addresses[0].ip} / egress={addresses[1].ip})"
        if len([a for a in addresses if a.family == 4]) >= 2
        else (f"Single-IPv4 ({addresses[0].ip})" if addresses else "не определён")
    )
    if pf.nat_mode:
        v4_summary += f" [1:1 NAT, public={pf.public_v4}]"

    s1_lines = [
        f"ОС / Вирт. : {pf.os_pretty} · {pf.virt_type}",
        f"Локация    : {pf.identity.get('country')} · {pf.identity.get('city') or '-'} · {pf.identity.get('provider')}",
        f"Сеть IPv4  : {v4_summary}",
        f"Сеть IPv6  : {pf.nic_v6s[0]} ({'работает ✓' if pf.ipv6_egress_ok else 'не работает — выкл'})" if pf.nic_v6s else "Сеть IPv6  : отсутствует",
        f"SSH        : порт {pf.ssh_port} · ключей: {len(pf.existing_ssh_keys)}",
        f"Порты      : {'заняты ' + str(pf.occupied_web_ports) if pf.occupied_web_ports else '80, 443 свободны ✓'}",
    ]
    for w in pf.warnings:
        s1_lines.append(f"{YELLOW}⚠ {w}{RESET}")
    _box(f"BetterNode v{__version__} · 1/5 Диагностика VPS", s1_lines)

    if not _ask_yes_no("Продолжить настройку?", default=True):
        return None

    # Screen 2: Remnawave Panel + live token & Cloudflare Proxy check
    _box(
        f"BetterNode v{__version__} · 2/5 Панель Remnawave",
        [
            "Нужные права API-токена (без доступа к юзерам/хостам/сквадам):",
            f"  {DIM}{', '.join(REQUIRED_AUTOPILOT_SCOPES)}{RESET}",
            "Оставьте URL пустым (Enter) для автономного режима без API.",
        ],
    )
    panel_url = _ask("URL панели (например https://panel.example.com)", "").rstrip("/")
    api_token = ""
    panel_allow_v4: tuple[str, ...] = ()
    panel_allow_v6: tuple[str, ...] = ()
    node_name = pf.identity.get("suggested_name") or "BetterNode"
    adopt_existing = False
    panel_client: RemnawavePanelClient | None = None

    if panel_url:
        acl = resolve_panel_acl(panel_url)
        if acl.behind_cloudflare_proxy:
            print(f"  {YELLOW}⚠ Панель за Cloudflare Proxy (оранжевое облако).{RESET}")
            print("    Узнать реальный IP панели можно командой на сервере панели: curl -4 ifconfig.me")
            origin_ip = _ask("Реальный (origin) IPv4 сервера панели для порта 2222")
            if origin_ip:
                panel_allow_v4 = (origin_ip,)
        elif acl.resolved_v4 or acl.resolved_v6:
            panel_allow_v4 = acl.resolved_v4
            panel_allow_v6 = acl.resolved_v6
            print(f"  {GREEN}✓ IP панели определён автоматически: {', '.join((*panel_allow_v4, *panel_allow_v6))}{RESET}")
        else:
            origin_ip = _ask("Не удалось резолвить панель. Введите IPv4 панели для порта 2222")
            if origin_ip:
                panel_allow_v4 = (origin_ip,)

        while True:
            api_token = _ask("API-токен Remnawave (скрытый ввод, Enter = пропустить)", "", secret=True)
            if not api_token:
                break
            panel_client = RemnawavePanelClient(panel_url, api_token)
            try:
                perm = panel_client.check_token_permissions(require_keygen=True)
                if perm["ok"]:
                    print(f"  {GREEN}✓ Панель и API-токен проверены!{RESET}")
                    existing = find_existing_node(
                        NodeConfig(
                            schema_version=1,
                            node=NodeIdentity(id="tmp", fqdn="", country="EU", public_ip=pf.public_v4),
                            network=NetworkConfig(addresses=addresses, nat_mode=pf.nat_mode),
                        ),
                        panel_client.list_nodes(),
                    )
                    if existing:
                        print(f"  {YELLOW}Найдена существующая нода: {existing.get('name')} ({existing.get('address')}){RESET}")
                        adopt_existing = _ask_yes_no("Подхватить существующую ноду (сохранив её inbounds и ключи)?", default=True)
                        if adopt_existing:
                            node_name = str(existing.get("name") or node_name)
                    if not adopt_existing:
                        node_name = _ask("Имя ноды в Remnawave", node_name)
                    break
                print(f"  {RED}✗ Не хватает прав (scopes): {', '.join(perm['missing_scopes'])}{RESET}")
                if not _ask_yes_no("Ввести другой токен?", default=True):
                    api_token = ""
                    panel_client = None
                    break
            except Exception as exc:
                print(f"  {RED}✗ Ошибка подключения к панели: {exc}{RESET}")
                if not _ask_yes_no("Попробовать снова?", default=True):
                    api_token = ""
                    panel_client = None
                    break
    else:
        manual_panel_ip = _ask("IPv4 панели Remnawave для открытия порта 2222 (ОБЯЗАТЕЛЬНО для подключения)")
        if manual_panel_ip:
            panel_allow_v4 = (manual_panel_ip,)

    # Screen 3: Domain & DNS verification matrix
    _box(
        f"BetterNode v{__version__} · 3/5 Домен и TLS",
        [
            "  [1] Ввести свой домен (проверим A/AAAA автоматически)",
            "  [2] Создать поддомен автоматически через Cloudflare DNS",
            "  [3] Без домена (чистый VLESS Reality по IP)",
        ],
    )
    domain_choice = _ask("Выбор [1/2/3]", "1")
    fqdn = ""
    cf_token = ""
    cf_zone = ""
    ingress_v4_ip = next((a.ip for a in addresses if a.family == 4 and "ingress" in a.roles), pf.public_v4 or None)
    ingress_v6_ip = pf.nic_v6s[0] if (pf.ipv6_egress_ok and pf.nic_v6s) else None

    if domain_choice == "1":
        fqdn = _ask("Домен ноды (например de1.example.com)").lower()
        if fqdn:
            dns_res = check_domain_dns(
                fqdn,
                expected_v4=pf.public_v4 if pf.nat_mode else ingress_v4_ip,
                expected_v6=ingress_v6_ip,
                ipv6_egress_ok=pf.ipv6_egress_ok,
            )
            if dns_res.can_issue_le:
                print(f"  {GREEN}✓ DNS проверен: {fqdn} -> {', '.join(dns_res.resolved_v4)}{RESET}")
            else:
                for w in dns_res.warnings:
                    print(f"  {YELLOW}⚠ {w}{RESET}")
    elif domain_choice == "2":
        import secrets

        cf_token = _ask("Cloudflare API Token (Zone:Read + DNS:Edit)", secret=True)
        base_domain = _ask("Базовый домен в Cloudflare (например example.com)").lower().strip(".")
        if cf_token and base_domain:
            try:
                cf_zone = cloudflare_resolve_zone_id(cf_token, base_domain)
                print(f"  {GREEN}✓ Zone ID найден автоматически: {cf_zone}{RESET}")
            except Exception as exc:
                print(f"  {YELLOW}⚠ Не удалось определить Zone ID автоматически ({exc}){RESET}")
                cf_zone = _ask("Введите Cloudflare Zone ID вручную")
        default_fqdn = f"{secrets.token_hex(4)}.{base_domain}" if base_domain else ""
        fqdn = _ask("Домен ноды (Enter = случайный {hex8})", default_fqdn).lower()
        if cf_token and cf_zone and fqdn:
            try:
                cf_res = cloudflare_upsert_dns(
                    cf_token,
                    cf_zone,
                    fqdn,
                    ipv4=pf.public_v4 if pf.nat_mode else ingress_v4_ip,
                    ipv6=ingress_v6_ip,
                )
                print(f"  {GREEN}✓ Cloudflare DNS создан: {', '.join(cf_res['records'])}{RESET}")
            except Exception as exc:
                print(f"  {YELLOW}⚠ Ошибка Cloudflare DNS: {exc} (продолжим с временным TLS){RESET}")

    # Screen 4: Smart defaults + optional detours
    _box(
        f"BetterNode v{__version__} · 4/5 Возможности ноды",
        [
            f"  {GREEN}[x]{RESET} WARP outbound (127.0.0.1:40000) — включён по умолчанию",
            f"  {GREEN}[x]{RESET} YouTube: авто Google GeoCheck → RU Direct (egress → ingress)",
            f"  {GREEN}[x]{RESET} Reddit: авто-проверка с fallback на WARP",
            f"  {GREEN}[x]{RESET} Firewall (nftables) + автообновление RemnaNode",
        ],
    )
    use_synproxy = False if pf.is_container else _ask_yes_no("Включить SYNPROXY (защита от SYN-флуда)?", default=True)
    custom_detours = _ask_yes_no("Настроить свои detour-ноды (Spotify / AI / Reddit / RU-YouTube)?", default=False)
    yt_detour = sp_out = ai_out = rd_detour = ""
    if custom_detours:
        yt_detour = _ask("Outbound tag для YouTube detour (Enter = нет)", "")
        rd_detour = _ask("Outbound tag для Reddit detour (Enter = WARP)", "")
        sp_out = _ask("Outbound tag для Spotify (Enter = нет)", "")
        ai_out = _ask("Outbound tag для AI/Gemini (Enter = нет)", "")

    node_id = re.sub(r"[^a-z0-9_-]", "-", node_name.lower()).strip("-")[:24] or "node-1"
    token_file = Path("/etc/betternode/remnawave.token")

    cfg = NodeConfig(
        schema_version=1,
        node=NodeIdentity(id=node_id, fqdn=fqdn, country=pf.identity.get("country") or "EU", public_ip=pf.public_v4),
        ssh=SshConfig(
            port=pf.ssh_port,
            authorized_keys=pf.existing_ssh_keys,
            disable_password_auth=bool(pf.existing_ssh_keys),
        ),
        kernel=KernelConfig(profile="default" if pf.is_container else "xanmod"),
        network=NetworkConfig(
            addresses=addresses,
            ipv6=Ipv6Policy(
                ingress="enabled" if pf.ipv6_egress_ok else "disabled",
                egress="enabled" if pf.ipv6_egress_ok else "disabled",
                reason="preflight_verified" if pf.ipv6_egress_ok else "ipv6_unavailable",
            ),
            nat_mode=pf.nat_mode,
        ),
        firewall=FirewallConfig(
            panel_port=pf.recommended_panel_port,
            panel_allow_v4=panel_allow_v4,
            panel_allow_v6=panel_allow_v6,
            synproxy=use_synproxy,
            docker_forward_guard=not bool(pf.foreign_docker_containers),
        ),
        fallback=FallbackConfig(template="auto"),
        remnanode=RemnanodeConfig(node_port=pf.recommended_panel_port),
        agent=AgentConfig(enabled=False),
        warp=WarpConfig(enabled=True),
        reddit=RedditRoutingConfig(mode="auto", detour_outbound_tag=rd_detour, warp_outbound_tag="WARP"),
        remnawave_api=RemnawaveApiConfig(
            enabled=bool(panel_url and api_token),
            panel_url=panel_url,
            api_token_file=str(token_file),
        ),
        services=OptionalServicesConfig(
            youtube_detour_outbound=yt_detour,
            spotify_outbound=sp_out,
            ai_outbound=ai_out,
        ),
    )

    # Validate before writing anything
    toml_text = dump_toml(cfg)
    parse_config_dict(tomllib.loads(toml_text))

    # Screen 5: Confirmation
    _box(
        f"BetterNode v{__version__} · 5/5 Подтверждение",
        [
            f"Нода в Remnawave : {node_name} ({'подхватить' if adopt_existing else 'создать'})",
            f"Сеть             : {v4_summary}",
            f"Домен / TLS      : {fqdn or 'без домена (Reality по IP)'}",
            f"Панель ACL :{cfg.firewall.panel_port} : {', '.join((*panel_allow_v4, *panel_allow_v6)) or 'ВНИМАНИЕ: пусто!'}",
            f"SSH              : порт {cfg.ssh.port} (ключи: {len(cfg.ssh.authorized_keys)})",
            f"Маршрутизация    : WARP=ON · YouTube RU Direct · авто-синк={'ON' if cfg.remnawave_api.enabled else 'OFF'}",
        ],
    )
    if not _ask_yes_no("Начать установку?", default=True):
        print("Установка отменена — на сервере ничего не изменено.")
        return None

    # Save token separately (0600, never inside node.toml / revisions)
    if api_token:
        atomic_write_text(token_file, api_token + "\n", mode=0o600)
    atomic_write_text(config_path, toml_text, mode=0o600)

    # Fetch SECRET_KEY before apply_config() so RemnaNode can start during apply;
    # run provision_or_adopt_node() AFTER apply_config() so ECH keypair is already generated!
    secret_path = Path(cfg.remnanode.secret_key_file)
    if panel_client is not None and not secret_path.is_file():
        print(f"\n{CYAN}[Remnawave]{RESET} Получение SECRET_KEY...")
        sk = panel_client.get_secret_key()
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(secret_path, f"SECRET_KEY={sk}\n", mode=0o600)
    elif panel_client is None and not secret_path.is_file():
        sk = _ask("Вставьте SECRET_KEY из панели Remnawave для /opt/remnanode/.env", "", secret=True)
        if sk:
            secret_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(secret_path, f"SECRET_KEY={sk}\n", mode=0o600)

    print(f"\n{CYAN}[Apply]{RESET} Применение конфигурации (Docker, TLS, ECH, WARP, RemnaNode)...")
    res = apply_config(cfg, cmd_runner, state, plan_only=False)

    if res.ok and cf_token and cf_zone and fqdn:
        ech = load_ech_keypair(fqdn)
        if ech is not None:
            try:
                cloudflare_upsert_dns(cf_token, cf_zone, fqdn, ech_config_list=ech.config_list)
                print(f"  {GREEN}✓ Cloudflare HTTPS (ECH) DNS-запись опубликована для {fqdn}{RESET}")
            except Exception as exc:
                print(f"  {YELLOW}⚠ Не удалось опубликовать HTTPS (ECH) в Cloudflare: {exc}{RESET}")

    if res.ok and panel_client is not None:
        print(f"\n{CYAN}[Remnawave]{RESET} Регистрация ноды и канонического профиля (с ECH + finalmask)...")
        prov = provision_or_adopt_node(cfg, state, node_name=node_name, adopt=adopt_existing, client=panel_client)
        print(f"  {GREEN}✓ Готово ({prov['mode']}): node={prov['node_uuid']} profile={prov['profile_uuid']}{RESET}")

    if res.ok:
        ech_pair = load_ech_keypair(fqdn) if fqdn else None
        ech_line = (
            "ECH     : ключи сгенерированы и добавлены в профиль ✓"
            if ech_pair
            else "ECH     : выключен (нет домена)"
        )
        _box(
            "✓ Нода готова!",
            [
                f"Нода    : {node_name} ({cfg.node.id})",
                f"Сеть    : {v4_summary}",
                f"Домен   : {fqdn or 'без домена'}",
                ech_line,
                "",
                "Что осталось в браузере (1 шаг):",
                "  → Откройте Remnawave → Hosts / Squads и выдайте inbound пользователям.",
                "",
                "Управление нодой в любое время: просто введите  betternode",
            ],
        )
    else:
        print(f"{RED}✗ Ошибка установки: {'; '.join(res.errors)}{RESET}")
    return cfg


def run_management_menu(
    config_path: Path = DEFAULT_CONFIG_PATH,
    state_dir: Path | str = "/var/lib/betternode",
    *,
    runner: CommandRunner | None = None,
) -> int:
    """Interactive management menu shown when running `betternode` on an already configured node."""
    cmd_runner = runner or SubprocessRunner()
    state = StateStore(state_dir)
    if not config_path.is_file():
        run_interactive_wizard(config_path, state_dir, runner=cmd_runner)
        return 0

    cfg = load_config(config_path)
    while True:
        _box(
            f"BetterNode v{__version__} · {cfg.node.id} ({cfg.node.fqdn or 'IP-only'})",
            [
                "  [1] Диагностика (Doctor)",
                "  [2] Применить конфигурацию (apply)",
                "  [3] Проверить YouTube & Reddit маршрутизацию",
                "  [4] Синхронизировать профиль с Remnawave API",
                "  [5] Экспортировать Xray Config Profile JSON",
                "  [6] Авто-ремонт (repair) / Откат (rollback)",
                "  [0] Выход",
            ],
        )
        choice = _ask("Выберите действие", "0")
        if choice == "0":
            return 0
        try:
            if choice == "1":
                print(format_doctor_human(run_doctor(cfg, cmd_runner, state)))
            elif choice == "2":
                res = apply_config(cfg, cmd_runner, state, plan_only=False)
                print(f"Apply ok={res.ok} revision={res.revision} errors={res.errors}")
            elif choice == "3":
                yt = reconcile_youtube_routing(cfg, cmd_runner, state, apply_routing_fn=make_default_apply_routing_fn(cmd_runner, state))
                rd = reconcile_reddit_routing(cfg, cmd_runner, state)
                print(f"YouTube: {yt.route_mode} ({yt.selected_ip or '-'}) | Reddit: {rd.get('route_mode')} -> {rd.get('outbound_tag')}")
            elif choice == "4":
                print(sync_profile_with_panel(cfg, state))
            elif choice == "5":
                import json

                print(json.dumps(export_standalone_profile(cfg, state), indent=2, ensure_ascii=False))
            elif choice == "6":
                if _ask_yes_no("Выполнить авто-ремонт (repair)?", default=True):
                    print(repair_node(cfg, cmd_runner, state, force=True))
                elif _ask_yes_no("Выполнить откат на предыдущую ревизию (rollback)?", default=False):
                    print(rollback_revision(cmd_runner, state, config_path=config_path))
        except Exception as exc:
            print(f"  {RED}✗ Ошибка: {exc}{RESET}")
