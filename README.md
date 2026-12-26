# BetterNode (`v1.6.18`)

Автонастройка и обслуживание VPS-нод для **ванильной Remnawave** (без сторонних панелей и форков).

## Что делает из коробки
- **Сеть и IP:** нативная поддержка `1-IPv4`, `2-IPv4` и `IPv6` (policy routing + `nftables` SNAT). При появлении второго IPv4 новый адрес автоматически становится `ingress`, старый остаётся `egress` (`ingress` не светится в общем интернете). При пропаже второго IP — автооткат на `1-IPv4`.
- **Защита и ядро:** `nftables` + `SYNPROXY` (IPv4/IPv6), безопасная настройка SSH, sysctl/BBR, XanMod (где поддерживается), nginx fallback + TLS.
- **Умная маршрутизация Xray:** 5-тировый компилятор и валидатор правил (`routing_compiler`). **WARP** (`127.0.0.1:40000`) включён по умолчанию. Автоматический **Google GeoCheck → YouTube Direct** через локальный IP (приоритет: сначала `egress`, при необходимости доверенный `ingress`), авто-детект Reddit с fallback на WARP, опциональные слоты для своих detour-нод (`youtube`, `reddit`, `spotify`, `ai`).
- **RemnaNode + авто-синк с панелью:** Docker RemnaNode с автообновлением и откатом, плюс авто-синхронизация Xray-профиля с панелью Remnawave по REST API (строго no-op без лишних рестартов Xray, защита от перезаписи shared-профилей).

## Быстрый старт (Ubuntu 24.04 / 26.04)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/runnintotheyard/betternode/main/bootstrap/install.sh)
```

Или через `git clone`:

```bash
rm -rf /tmp/betternode && git clone https://github.com/runnintotheyard/betternode.git /tmp/betternode && sudo bash /tmp/betternode/bootstrap/install.sh
```

Скрипт сам проведёт разведку VPS, откроет интерактивный мастер, настроит панель Remnawave (создаст или безопасно подхватит существующую ноду, не трогая `inbounds`), выпустит TLS и запустит RemnaNode.

## Права (Scopes) для API-токена Remnawave

Создайте в Remnawave отдельный API-токен — нажмите **Paste scopes** и вставьте этот JSON (доступ к пользователям, подпискам, сквадам, хостам и удалению **не требуется**):

```json
["nodes:list","nodes:get","nodes:create","nodes:update","config-profiles:list","config-profiles:get","config-profiles:list-inbounds","config-profiles:create","config-profiles:update","keygen:get"]
```

*(Коротко через resource-scopes: `nodes:read`, `nodes:write`, `config-profiles:read`, `config-profiles:write`, `keygen:read`.)*  
Токен хранится отдельно в `/etc/betternode/remnawave.token` (`0600`) и никогда не попадает в историю ревизий.  
Если не хотите подключать API — просто пропустите шаг в мастере и выгрузите JSON вручную: `betternode export-profile --output profile.json`.

### Cloudflare DNS (опционально)

Если выберете в мастере авто-создание домена `{hex8}.yourdomain.com` через Cloudflare (включая `A`, `AAAA` и `HTTPS` запись для ECH), создайте в Cloudflare токен с правами:
- `Zone → Zone → Read` *(для автопоиска Zone ID)*
- `Zone → DNS → Edit`

## Основные команды

| Команда | Назначение |
|---|---|
| `betternode` | Открыть интерактивное меню управления (или мастер при первом запуске) |
| `betternode init` | Запустить мастер настройки `/etc/betternode/node.toml` |
| `betternode apply --plan` | Показать план изменений без применения |
| `betternode apply` | Применить конфигурацию (с авто-откатом при сбое) |
| `betternode status` | Состояние ноды, ресурсов и активных сессий |
| `betternode doctor` | Диагностика сети, SYNPROXY, IPv6, TLS и RemnaNode |
| `betternode youtube-route --check` | Проверить Google Geo по всем IP и обновить маршрут YouTube |
| `betternode sync-profile` | Синхронизировать скомпилированный профиль с Remnawave API |
| `betternode export-profile` | Сгенерировать валидный Xray JSON-профиль для ручной вставки |
| `betternode compile-routing in.json -o out.json` | Пересобрать и провалидировать существующий Xray-профиль |
| `betternode probe --services` | Проверить доступность и packet loss популярных сервисов |
| `betternode rollback` | Откатиться на предыдущую рабочую ревизию |
