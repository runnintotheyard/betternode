"""Lightweight read-only + fixed-whitelist HTTP API over Unix socket for BetterNode Monitoring Core."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import socketserver
import threading
import time
from typing import Any, Callable

try:
    import grp
except ImportError:  # Windows test hosts
    grp = None  # type: ignore[assignment]

from betternode import __version__
from betternode.config import NodeConfig, load_config
from betternode.doctor import repair_node, run_doctor
from betternode.firewall import verify_synproxy_status
from betternode.models import StateError
from betternode.network import probe_egress_role, probe_ipv6_egress, probe_popular_services
from betternode.reddit_routing import inspect_reddit_routing, reconcile_reddit_routing
from betternode.shell import CommandRunner
from betternode.state import StateStore
from betternode.telemetry import XraySessionTracker, collect_full_metrics
from betternode.youtube_routing import (
    YoutubeRoutingBusyError,
    inspect_youtube_routing,
    make_default_apply_routing_fn,
    reconcile_youtube_routing,
)


class NodeApiService:
    """In-process API controller shared by Unix-socket server and unit tests."""

    def __init__(
        self,
        cfg: NodeConfig,
        runner: CommandRunner,
        state: StateStore,
        *,
        config_path: Path | str | None = None,
        xray_fetcher: Callable[[], dict[str, int]] | None = None,
        youtube_event_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.runner = runner
        self.state = state
        self._config_path = Path(config_path) if config_path else None
        self._config_mtime_ns: int | None = None
        if self._config_path and self._config_path.is_file():
            try:
                self._config_mtime_ns = self._config_path.stat().st_mtime_ns
            except OSError:
                self._config_mtime_ns = None
        self.xray_fetcher = xray_fetcher
        self.youtube_event_callback = youtube_event_callback
        self.started_at = time.monotonic()
        self.tracker = XraySessionTracker(
            real_user_bytes_threshold=cfg.telemetry.real_user_bytes_threshold,
            probe_bytes_ceiling=cfg.telemetry.probe_bytes_ceiling,
            long_session_min_sec=cfg.telemetry.long_session_min_sec,
        )
        self._lock = threading.Lock()
        self._prev_cpu: dict[str, int] | None = None
        self._latest_metrics: dict[str, Any] | None = None

    def _maybe_reload_config(self) -> None:
        """Hot-reload node.toml on mtime change so agent reflects 'betternode apply' without restart."""
        if not self._config_path:
            return
        try:
            st = self._config_path.stat()
        except OSError:
            return
        if self._config_mtime_ns == st.st_mtime_ns:
            return
        try:
            new_cfg = load_config(self._config_path)
        except Exception:
            return
        with self._lock:
            self.cfg = new_cfg
            self._config_mtime_ns = st.st_mtime_ns

    def poll_once(self) -> dict[str, Any]:
        self._maybe_reload_config()
        with self._lock:
            snap, cur_cpu = collect_full_metrics(
                self.cfg,
                self.runner,
                self.tracker,
                prev_cpu=self._prev_cpu,
                xray_fetcher=self.xray_fetcher,
            )
            self._prev_cpu = cur_cpu
            self._latest_metrics = snap
            return snap

    def handle_request(self, method: str, path: str, body: bytes = b"") -> tuple[int, dict[str, Any]]:
        self._maybe_reload_config()
        clean_path = path.split("?", 1)[0].rstrip("/") or "/"

        if method == "GET" and clean_path == "/v1/health":
            return 200, {
                "ok": True,
                "version": __version__,
                "node_id": self.cfg.node.id,
                "fqdn": self.cfg.node.fqdn,
                "paused": self.state.is_paused(),
                "uptime_sec": int(time.monotonic() - self.started_at),
                "capabilities": ["pause", "resume", "guarded_actions"],
                "poll_interval_sec": self.cfg.telemetry.poll_interval_sec,
                "interface": self.cfg.network.interface,
                "revision": self.state.current_revision(),
                "panel_pause": (self.state.pause_info() or {}).get("source") == "panel",

            }

        if method == "GET" and clean_path == "/v1/metrics":
            with self._lock:
                metrics = self._latest_metrics
            if metrics is None:
                metrics = self.poll_once()
            return 200, metrics

        if method == "GET" and clean_path == "/v1/doctor":
            return 200, run_doctor(self.cfg, self.runner, self.state)

        if method == "GET" and clean_path == "/v1/status":
            doc = run_doctor(self.cfg, self.runner, self.state)
            yt = inspect_youtube_routing(self.state)
            yt_state = yt["state"]
            yt_events = yt["events"]
            with self._lock:
                metrics = self._latest_metrics
            if metrics is None:
                metrics = self.poll_once()
            return 200, {
                "version": __version__,
                "node_id": self.cfg.node.id,
                "fqdn": self.cfg.node.fqdn,
                "overall": doc["overall"],
                "paused": doc["paused"],
                "revision": doc["revision"],
                "errors": doc["errors"],
                "warnings": doc["warnings"],
                "sessions": metrics["sessions"],
                "cpu": metrics["system"]["cpu"],
                "memory": metrics["system"]["memory"],
                "conntrack": metrics["system"]["conntrack"],
                "youtube_routing": {
                    "route_mode": yt_state["route_mode"],
                    "selected_ip": yt_state["selected_ip"],
                    "selected_geo": yt_state["selected_geo"],
                    "stale": yt_state["stale"],
                    "warnings": yt_state["warnings"],
                    "events_count": len(yt_events),
                    "latest_event": yt_events[-1] if yt_events else None,
                },
            }

        if method == "GET" and clean_path == "/v1/geocheck":
            results = []
            for role in ("general-egress", "ai-egress", "spotify-egress"):
                addrs = self.cfg.addresses_for_role(role, family=4)
                addr = addrs[0] if addrs else None
                results.append(probe_egress_role(role, addr, self.cfg.node.country, self.runner).to_dict())
            general_v4 = self.cfg.addresses_for_role("general-egress", family=4)
            include_services = "services=1" in path or "services=true" in path
            payload: dict[str, Any] = {
                "node_id": self.cfg.node.id,
                "roles": results,
                "youtube_routing": inspect_youtube_routing(self.state),
                "reddit_routing": inspect_reddit_routing(self.state),
            }
            if include_services:
                payload["service_quality"] = probe_popular_services(
                    self.runner,
                    source_ip=general_v4[0].ip if general_v4 else None,
                    family=4,
                )
            if self.cfg.network.ipv6.egress != "disabled":
                v6_addrs = self.cfg.addresses_for_role("general-egress", family=6)
                payload["ipv6_egress"] = probe_ipv6_egress(
                    self.runner,
                    source_ip=v6_addrs[0].ip if v6_addrs else None,
                )
            return 200, payload

        if method == "GET" and clean_path == "/v1/synproxy":
            return 200, {"node_id": self.cfg.node.id, **verify_synproxy_status(self.cfg, self.runner)}

        if method == "GET" and clean_path == "/v1/reddit-route":
            return 200, {"node_id": self.cfg.node.id, **inspect_reddit_routing(self.state)}

        if method == "POST" and clean_path == "/v1/reddit-route/check":
            res = reconcile_reddit_routing(self.cfg, self.runner, self.state)
            return 200, {"node_id": self.cfg.node.id, **res}

        if method == "GET" and clean_path == "/v1/youtube-route":
            return 200, {"node_id": self.cfg.node.id, **inspect_youtube_routing(self.state)}

        if method == "POST" and clean_path == "/v1/youtube-route/check":
            try:
                res = reconcile_youtube_routing(
                    self.cfg,
                    self.runner,
                    self.state,
                    event_callback=self.youtube_event_callback,
                    apply_routing_fn=make_default_apply_routing_fn(self.runner, self.state),
                    non_blocking=True,
                )
            except YoutubeRoutingBusyError as exc:
                return 409, {"error": exc.message, "code": exc.code, "busy": True}
            return 200, {"node_id": self.cfg.node.id, **res.to_dict()}

        if method == "POST" and clean_path in ("/v1/actions/pause", "/v1/actions/resume"):
            try:
                request = json.loads(body)
                if request != {"node_id": self.cfg.node.id}:
                    return 409, {"error": "Node mismatch"}
            except (ValueError, UnicodeDecodeError):
                return 400, {"error": "Invalid JSON"}
            try:
                with self.state.lock():
                    prior = self.state.pause_info()
                    if prior and prior.get("source") != "panel":
                        return 409, {"error": "Local maintenance in progress"}
                    if clean_path.endswith("/pause"):
                        if not prior:
                            self.state.pause("Panel", source="panel")
                    else:
                        self.state.resume()
                    return 200, {"ok": True, "node_id": self.cfg.node.id, "paused": self.state.is_paused()}
            except StateError:
                return 409, {"error": "Node busy"}

        if method == "POST" and clean_path in ("/v1/actions/repair", "/v1/actions/remediate"):
            try:
                payload = json.loads(body or b"{}")
                if not isinstance(payload, dict):
                    return 400, {"error": "Invalid JSON"}
                with self.state.lock():
                    if payload.get("node_id") != self.cfg.node.id:
                        return 409, {"error": "Node mismatch"}
                    if self.state.is_paused():
                        return 409, {"error": "Paused"}
                    status, result = self._perform_action(clean_path, payload)
                    return status, {**result, "node_id": self.cfg.node.id}
            except (ValueError, UnicodeDecodeError):
                return 400, {"error": "Invalid JSON"}
            except StateError:
                return 409, {"error": "Node busy"}

        return 404, {"error": "Unknown endpoint"}

    def _perform_action(self, clean_path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if clean_path == "/v1/actions/repair":
            res = repair_node(self.cfg, self.runner, self.state, force=payload.get("force") is True)
            return (200 if res["ok"] else 500), res

        if clean_path == "/v1/actions/remediate":
            action_id = str(payload.get("action_id", "")).strip()
            remediation_map: dict[str, list[list[str]]] = {
                "firewall_pkg_conflicts": [
                    [
                        "env",
                        "DEBIAN_FRONTEND=noninteractive",
                        "apt-get",
                        "purge",
                        "-y",
                        "iptables-persistent",
                        "netfilter-persistent",
                    ],
                ],
                "reload_nftables": [["systemctl", "restart", "nftables"]],
                "reload_nginx": [["systemctl", "reload", "nginx"]],
                "restart_remnanode": [["docker", "compose", "-f", "/opt/remnanode/docker-compose.yml", "restart"]],
                "renew_tls": [["certbot", "renew", "--quiet", "--deploy-hook", "systemctl reload nginx"]],
            }
            cmds = remediation_map.get(action_id)
            if cmds is None:
                return 400, {"error": f"Unsupported remediation action_id: {action_id!r}"}
            outputs: list[str] = []
            for argv in cmds:
                r = self.runner.run(argv, check=False, timeout=90)
                outputs.append((r.stdout or r.stderr or "").strip()[:400])
                if r.returncode != 0:
                    return 500, {"ok": False, "action_id": action_id, "returncode": r.returncode, "output": outputs}
            return 200, {"ok": True, "action_id": action_id, "output": outputs}

        # Strictly reject everything outside the fixed whitelist (NEVER allow shell/exec)
        return 404, {"error": "Unknown endpoint"}


class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    address_family = getattr(socket, "AF_UNIX", socket.AF_INET)


def serve_unix_agent(
    service: NodeApiService,
    socket_path: Path | str | None = None,
    *,
    stop_event: threading.Event | None = None,
) -> None:
    """Serve NodeApiService over a Unix domain socket (fronted by nginx TLS 1.3 + mTLS)."""
    sock_path = Path(socket_path or service.cfg.agent.socket_path)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(min(length, 65536)) if length > 0 else b""
            status, payload = service.handle_request(method, self.path, body)
            encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    def _poller() -> None:
        ev = stop_event or threading.Event()
        while not ev.is_set():
            try:
                service.poll_once()
            except Exception:
                pass
            ev.wait(service.cfg.telemetry.poll_interval_sec)

    poller_thread = threading.Thread(target=_poller, daemon=True)
    poller_thread.start()

    server = _UnixThreadingHTTPServer(str(sock_path), Handler)
    try:
        if grp is not None:
            try:
                www_gid = grp.getgrnam("www-data").gr_gid
                os.chown(sock_path, -1, www_gid)
            except (KeyError, AttributeError, PermissionError, OSError):
                pass
        os.chmod(sock_path, 0o660)
    except OSError:
        pass
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        sock_path.unlink(missing_ok=True)


def render_agent_systemd_units(
    bin_path: str = "/usr/local/bin/betternode",
    config_path: str = "/etc/betternode/node.toml",
) -> dict[str, str]:
    agent_svc = f"""[Unit]
Description=BetterNode 1.6.18 Node API Agent
After=network-online.target nginx.service docker.service
Wants=network-online.target

[Service]
Type=simple
Group=www-data
RuntimeDirectory=betternode
RuntimeDirectoryMode=0750
UMask=0007
ExecStart={bin_path} --config {config_path} agent
Restart=always
RestartSec=5
MemoryMax=80M
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""
    repair_svc = f"""[Unit]
Description=BetterNode 1.6.18 periodic self-healing check
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart={bin_path} --config {config_path} repair
"""
    repair_tmr = """[Unit]
Description=Run BetterNode self-healing check every 5 minutes

[Timer]
OnBootSec=90s
OnUnitActiveSec=5min
AccuracySec=10s

[Install]
WantedBy=timers.target
"""
    return {
        "betternode-agent.service": agent_svc,
        "betternode-repair.service": repair_svc,
        "betternode-repair.timer": repair_tmr,
    }
