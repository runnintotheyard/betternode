"""Tests for config parsing/serialization and atomic state management."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.config import dump_toml, load_config, parse_config_dict
from betternode.models import ConfigError, RebootState
from betternode.state import StateStore


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestConfigAndState(unittest.TestCase):
    def test_example_toml_roundtrip(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        self.assertEqual(cfg.node.id, "pl-1")
        self.assertEqual(cfg.ssh.port, 22220)
        self.assertEqual(cfg.network.fwmarks["general"], 0x4D465351)
        self.assertEqual(cfg.network.fwmarks["ai"], 0x4D465352)
        self.assertEqual(cfg.network.fwmarks["spotify"], 0x4D465353)
        self.assertEqual(cfg.network.ipv6.egress, "disabled")
        self.assertFalse(cfg.firewall.synproxy)
        self.assertTrue(cfg.firewall.docker_forward_guard)

        rendered = dump_toml(cfg)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "node.toml"
            p.write_text(rendered, encoding="utf-8")
            reloaded = load_config(p)
        self.assertEqual(reloaded.node.fqdn, cfg.node.fqdn)
        self.assertEqual(reloaded.ssh.port, cfg.ssh.port)
        self.assertEqual(len(reloaded.network.addresses), 2)

    def test_rejects_password_auth_off_without_ssh_keys(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config_dict(
                {
                    "schema_version": 1,
                    "node": {"id": "nl-1", "fqdn": "nl1.example.com"},
                    "ssh": {"port": 22, "disable_password_auth": True, "authorized_keys": []},
                }
            )

    def test_rejects_port_collision(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config_dict(
                {
                    "schema_version": 1,
                    "node": {"id": "nl-1", "fqdn": "nl1.example.com"},
                    "ssh": {
                        "port": 2222,
                        "authorized_keys": [
                            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g user@host"
                        ],
                    },
                    "firewall": {"panel_port": 2222},
                }
            )

    def test_rejects_corrupted_ssh_key_wire_blob(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config_dict(
                {
                    "schema_version": 1,
                    "node": {"id": "nl-1", "fqdn": "nl1.example.com"},
                    "ssh": {
                        "port": 22,
                        "disable_password_auth": True,
                        "authorized_keys": ["ssh-ed25519 NOT_VALID_BASE64!!! user@host"],
                    },
                }
            )

    def test_state_pause_revisions_and_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            self.assertFalse(store.is_paused())
            store.pause("manual nftables check")
            self.assertTrue(store.is_paused())
            self.assertEqual(store.pause_info()["reason"], "manual nftables check")
            self.assertTrue(store.resume())
            self.assertFalse(store.is_paused())

            rev1 = store.save_revision("schema_version = 1\n# rev1\n")
            rev2 = store.save_revision("schema_version = 1\n# rev2\n")
            self.assertEqual(store.current_revision(), rev2)
            self.assertEqual(store.previous_revision(), rev1)
            self.assertIn("# rev1", store.load_revision_toml(rev1))

            store.set_reboot_state(RebootState.REBOOT_REQUIRED, boot_id="abc-123")
            self.assertEqual(store.get_reboot_state()["state"], "reboot_required")

            self.assertFalse(store.record_repair_attempt(ok=False, summary="fail 1")["degraded"])
            self.assertFalse(store.record_repair_attempt(ok=False, summary="fail 2")["degraded"])
            self.assertTrue(store.record_repair_attempt(ok=False, summary="fail 3")["degraded"])
            self.assertFalse(store.record_repair_attempt(ok=True, summary="recovered")["degraded"])


if __name__ == "__main__":
    unittest.main()
