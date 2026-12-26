"""Tests for remnanode auto-update rollback, Xray real-session filter, Core Node API, bundle, and CLI."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.agent import NodeApiService
from betternode.cli import main as cli_main
from betternode.config import load_config
from betternode.deploy import CoreDeploySpec, build_release_bundle, deploy_node_over_ssh
from betternode.remnanode import render_compose, safe_update_remnanode
from betternode.shell import CommandResult
from betternode.state import StateStore
from betternode.telemetry import (
    XraySessionTracker,
    compute_cpu_percentages,
    parse_established_443_peers,
    parse_proc_meminfo,
    parse_proc_stat_cpu,
    parse_xray_stats_json,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


class DynamicRunner:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[tuple[tuple[str, ...], str | None]] = []

    def run(self, argv, *, check=True, timeout=60.0, input_text=None, env=None, cwd=None):
        cmd = tuple(str(x) for x in argv)
        self.calls.append((cmd, input_text))
        res = self.handler(cmd, input_text)
        if check and not res.ok:
            raise RuntimeError(f"Command failed: {' '.join(cmd)}")
        return res


class TestRemnanodeTelemetryAgentDeploy(unittest.TestCase):
    def test_remnanode_compose_and_automatic_rollback_on_unhealthy_update(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        cfg.remnanode.image = "ghcr.io/remnawave/node:2.1.0"
        cfg.remnanode.health_timeout_sec = 5

        compose_text = render_compose(cfg)
        self.assertIn("image: ghcr.io/remnawave/node:2.1.0", compose_text)
        self.assertIn("network_mode: host", compose_text)

        with tempfile.TemporaryDirectory() as tmp:
            cfg.remnanode.compose_dir = tmp
            store = StateStore(Path(tmp) / "state")

            def handler(cmd, inp):
                if cmd[:2] == ("docker", "inspect"):
                    return CommandResult(cmd, 0, "true|sha256:old111|ghcr.io/remnawave/node:2.0.0|0|host", "")
                if cmd[:3] == ("docker", "image", "inspect"):
                    return CommandResult(cmd, 0, "sha256:new222", "")
                return CommandResult(cmd, 0, "", "")

            runner = DynamicRunner(handler)
            # Simulate failed healthcheck on new image, then healthy on rollback -> verifies real rollback + --env-file
            probe_calls = [0]

            def port_probe(port: int) -> bool:
                probe_calls[0] += 1
                # First wait loop times out (new image unhealthy), rollback check succeeds
                return probe_calls[0] > 1 and "sha256:old111" in (Path(tmp) / "docker-compose.yml").read_text(encoding="utf-8")

            outcome = safe_update_remnanode(
                cfg,
                runner,
                store,
                port_probe=port_probe,
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(outcome.updated)
            self.assertTrue(outcome.rolled_back)
            self.assertEqual(outcome.current_image_id, "sha256:old111")
            rolled_compose = (Path(tmp) / "docker-compose.yml").read_text(encoding="utf-8")
            self.assertIn("image: sha256:old111", rolled_compose)
            self.assertTrue(any("--env-file" in cmd for cmd, _ in runner.calls))

            # Respects pause mode
            store.pause("maintenance")
            paused_outcome = safe_update_remnanode(cfg, runner, store)
            self.assertFalse(paused_outcome.updated)
            self.assertIn("pause", paused_outcome.message.lower())

    def test_xray_session_tracker_filters_generate_204_and_handles_restart(self) -> None:
        raw_t0 = parse_xray_stats_json(
            json.dumps(
                {
                    "stat": [
                        {"name": "user>>>alice>>>traffic>>>uplink", "value": "1000"},
                        {"name": "user>>>alice>>>traffic>>>downlink", "value": "5000"},
                        {"name": "user>>>probe_bot>>>traffic>>>uplink", "value": "500"},
                        {"name": "user>>>probe_bot>>>traffic>>>downlink", "value": "1000"},
                        {"name": "inbound>>>vless-main>>>traffic>>>downlink", "value": "6000"},
                        {"name": "outbound>>>DIRECT>>>traffic>>>downlink", "value": "6000"},
                    ]
                }
            )
        )
        # Window 1 (+30s): alice downloads 200 KiB (real user!), probe_bot does 2.5 KiB (generate_204!)
        raw_t1 = {
            "user>>>alice>>>traffic>>>uplink": 20000,
            "user>>>alice>>>traffic>>>downlink": 220000,
            "user>>>probe_bot>>>traffic>>>uplink": 1200,
            "user>>>probe_bot>>>traffic>>>downlink": 2800,
            "inbound>>>vless-main>>>traffic>>>downlink": 222800,
            "outbound>>>DIRECT>>>traffic>>>downlink": 222800,
        }
        tracker = XraySessionTracker(real_user_bytes_threshold=65536, probe_bytes_ceiling=16384, long_session_min_sec=10)
        peers_t0 = parse_established_443_peers("0 0 198.51.100.74:443 1.2.3.4:50001\n0 0 198.51.100.74:443 5.6.7.8:50002\n")
        peers_t1 = parse_established_443_peers("0 0 198.51.100.74:443 1.2.3.4:50001\n")

        tracker.update(raw_t0, established_peers=peers_t0, now=100.0)
        snap = tracker.update(raw_t1, established_peers=peers_t1, now=130.0)

        self.assertEqual(snap["real_active_users"], 1)
        self.assertEqual(snap["probe_only_users"], 1)
        self.assertEqual(snap["long_tcp_sessions"], 1)
        self.assertGreater(snap["inbounds"]["vless-main"]["downlink_bps"], 0)
        # Ensure zero user PII leaks into returned snapshot
        self.assertNotIn("alice", json.dumps(snap))
        self.assertNotIn("probe_bot", json.dumps(snap))

        # Window 2 (+30s): Xray restarted (counters reset < prev); alice sends 80 KiB -> handled safely
        raw_t2 = {
            "user>>>alice>>>traffic>>>uplink": 10000,
            "user>>>alice>>>traffic>>>downlink": 75000,
        }
        snap2 = tracker.update(raw_t2, established_peers=peers_t1, now=160.0)
        self.assertEqual(snap2["real_active_users"], 1)

    def test_proc_cpu_steal_and_meminfo_parsers(self) -> None:
        c1 = parse_proc_stat_cpu("cpu  100 0 50 800 20 0 0 30 0 0\n")
        c2 = parse_proc_stat_cpu("cpu  150 0 70 840 20 0 0 50 0 0\n")
        pct = compute_cpu_percentages(c1, c2)
        self.assertGreater(pct["usage_pct"], 50.0)
        self.assertGreater(pct["steal_pct"], 10.0)

        mem = parse_proc_meminfo("MemTotal: 2000000 kB\nMemAvailable: 500000 kB\nSwapTotal: 1000000 kB\nSwapFree: 900000 kB\n")
        self.assertEqual(mem["mem_available_pct"], 25.0)
        self.assertEqual(mem["swap_used_kb"], 100000)

    def test_core_node_api_endpoints_and_whitelist_security(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = DynamicRunner(lambda cmd, inp: CommandResult(cmd, 0, "", ""))
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            api = NodeApiService(cfg, runner, store, xray_fetcher=lambda: {})

            code, health = api.handle_request("GET", "/v1/health")
            self.assertEqual(code, 200)
            self.assertTrue(health["ok"])
            self.assertEqual(health["node_id"], "pl-1")

            code_m, metrics = api.handle_request("GET", "/v1/metrics")
            self.assertEqual(code_m, 200)
            self.assertIn("sessions", metrics)

            code_s, status = api.handle_request("GET", "/v1/status")
            self.assertEqual(code_s, 200)
            self.assertEqual(status["node_id"], "pl-1")

            for action, expected in (("pause", True), ("pause", True), ("resume", False)):
                path = "/v1/actions/" + action
                self.assertEqual(api.handle_request("POST", path, b'{"node_id":"other"}')[0], 409)
                code, result = api.handle_request("POST", path, b'{"node_id":"pl-1"}')
                self.assertEqual(code, 200)
                self.assertEqual(result["paused"], expected)
            store.pause("Panel")
            for endpoint in ("repair", "remediate"):
                path = "/v1/actions/" + endpoint
                self.assertEqual(api.handle_request("POST", path, b'{"node_id":"other"}')[0], 409)
                self.assertEqual(api.handle_request("POST", path, b'{"node_id":"pl-1"}')[0], 409)
            self.assertEqual(api.handle_request("POST", "/v1/actions/resume", b'{"node_id":"pl-1"}')[0], 409)
            self.assertTrue(store.is_paused())

            # Pause prevents repair unless force=true
            store.pause("manual work")
            code_r, rep = api.handle_request("POST", "/v1/actions/repair", b"{}")
            self.assertEqual(code_r, 409)
            self.assertEqual(api.handle_request("POST", "/v1/actions/repair",
                             b'{"node_id":"pl-1","force":true}')[0], 409)

            # Strictly reject arbitrary exec/shell endpoints
            code_bad, _ = api.handle_request("POST", "/v1/exec", b'{"cmd":"id"}')
            self.assertEqual(code_bad, 404)

    def test_bundle_builder_and_ssh_push_deploy_never_uploads_master_tokens(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "betternode-1.6.18-bundle.tar.gz"
            info = build_release_bundle(REPO_ROOT, bundle)
            self.assertTrue(bundle.is_file())
            self.assertGreater(info["files_count"], 10)
            with tarfile.open(bundle, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("betternode-1.6.18/SHA256SUMS", names)
                self.assertIn("betternode-1.6.18/bootstrap/bootstrap.sh", names)
                self.assertIn("betternode-1.6.18/install.sh", names)
                bs_bytes = tf.extractfile("betternode-1.6.18/bootstrap/bootstrap.sh").read()
                self.assertNotIn(b"\r\n", bs_bytes)  # LF normalized

            runner = DynamicRunner(lambda cmd, inp: CommandResult(cmd, 0, '{"ok": true}', ""))
            spec = CoreDeploySpec(
                host="198.51.100.74",
                ssh_user="root",
                initial_ssh_port=22,
                ssh_identity_file="~/.ssh/id_ed25519",
                node_config=cfg,
                remnanode_secret_key="node-only-secret-xyz",
                mtls_ca_cert_pem="---CA---",
                mtls_node_cert_pem="---CERT---",
                mtls_node_key_pem="---KEY---",
            )
            res = deploy_node_over_ssh(spec, bundle, runner)
            self.assertEqual(res["node_id"], "pl-1")
            all_sent = "\n".join((inp or "") + " " + " ".join(cmd) for cmd, inp in runner.calls)
            self.assertIn("SECRET_KEY=node-only-secret-xyz", all_sent)
            self.assertNotIn("GITHUB_TOKEN", all_sent)
            self.assertNotIn("REMNAWAVE_API_TOKEN", all_sent)
            self.assertNotIn("CLOUDFLARE_API_TOKEN", all_sent)

    def test_cli_plan_pause_resume(self) -> None:
        runner = DynamicRunner(lambda cmd, inp: CommandResult(cmd, 0, "", ""))
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = str(Path(tmp) / "state")
            cfg_path = str(REPO_ROOT / "node.toml.example")
            self.assertEqual(cli_main(["--config", cfg_path, "--state-dir", state_dir, "apply", "--plan", "--json"], runner=runner), 0)
            self.assertEqual(cli_main(["--config", cfg_path, "--state-dir", state_dir, "pause", "testing"], runner=runner), 0)
            self.assertEqual(cli_main(["--config", cfg_path, "--state-dir", state_dir, "resume"], runner=runner), 0)
            self.assertEqual(cli_main(["--config", cfg_path, "--state-dir", state_dir, "ssh-config", "--host", "198.51.100.74"], runner=runner), 0)


if __name__ == "__main__":
    unittest.main()
