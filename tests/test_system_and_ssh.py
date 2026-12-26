"""Tests for system hygiene, XanMod CPU/reboot FSM, and safe 2-step SSH port migration."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from betternode.config import load_config
from betternode.models import RebootState, SecurityError
from betternode.shell import CommandResult
from betternode.ssh import apply_ssh_hardening, render_ssh_config_snippet, render_sshd_dropin
from betternode.state import StateStore
from betternode.system import (
    BASE_PACKAGES,
    CONFLICTING_FIREWALL_PACKAGES,
    detect_xanmod_flavor,
    ensure_locale_and_inputrc,
    reconcile_kernel,
    render_sysctl,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


class FakeRunner:
    def __init__(self, fail_on: set[str] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail_on = fail_on or set()

    def run(self, argv, *, check=True, timeout=60.0, input_text=None, env=None, cwd=None):
        cmd = tuple(str(x) for x in argv)
        self.calls.append(cmd)
        joined = " ".join(cmd)
        if any(marker in joined for marker in self.fail_on):
            if check:
                raise RuntimeError(f"Simulated failure: {joined}")
            return CommandResult(cmd, 1, "", "simulated error")
        return CommandResult(cmd, 0, "", "")


class TestSystemAndSsh(unittest.TestCase):
    def test_no_conflicting_firewall_packages_in_base(self) -> None:
        for pkg in CONFLICTING_FIREWALL_PACKAGES:
            self.assertNotIn(pkg, BASE_PACKAGES)
        self.assertIn("locales", BASE_PACKAGES)
        self.assertIn("nftables", BASE_PACKAGES)

    def test_xanmod_flavor_checks_complete_v3_flags(self) -> None:
        # Old 1.6.x bug: only avx2+bmi2 checked without fma/movbe/f16c/abm
        partial_cpuinfo = "flags : fpu cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx2 bmi2\n"
        self.assertEqual(detect_xanmod_flavor(partial_cpuinfo, "x86_64"), "linux-xanmod-x64v2")

        full_v3 = (
            "flags : fpu cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 "
            "avx avx2 bmi1 bmi2 f16c fma movbe xsave abm\n"
        )
        self.assertEqual(detect_xanmod_flavor(full_v3, "x86_64"), "linux-xanmod-x64v3")
        self.assertIsNone(detect_xanmod_flavor(full_v3, "aarch64"))

    def test_locale_and_inputrc_written(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            loc = Path(tmp) / "locale"
            inp = Path(tmp) / "inputrc"
            step = ensure_locale_and_inputrc(runner, locale_file=loc, inputrc_file=inp)
            self.assertTrue(step.changed)
            self.assertIn("en_US.UTF-8", loc.read_text(encoding="utf-8"))
            self.assertIn("convert-meta off", inp.read_text(encoding="utf-8"))
            # Second run is idempotent
            step2 = ensure_locale_and_inputrc(runner, locale_file=loc, inputrc_file=inp)
            self.assertFalse(step2.changed)

    def test_sysctl_scales_conntrack_and_preserves_loopback_v6(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        txt = render_sysctl(cfg, mem_total_kb=1_000_000)
        self.assertIn("net.netfilter.nf_conntrack_max = 65536", txt)
        self.assertIn("net.netfilter.nf_conntrack_tcp_loose = 1", txt)  # synproxy=false
        self.assertIn("net.ipv6.conf.lo.disable_ipv6 = 0", txt)

    def test_xanmod_fsm_gracefully_handles_active_and_unsupported_cpu(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            out_ready = reconcile_kernel(cfg, runner, store, uname_release="6.12.1-x64v3-xanmod1", arch="x86_64")
            self.assertFalse(out_ready.reboot_required)
            self.assertEqual(store.get_reboot_state()["state"], RebootState.READY.value)

            out_arm = reconcile_kernel(cfg, runner, store, uname_release="6.8.0-generic", arch="aarch64")
            self.assertFalse(out_arm.reboot_required)
            self.assertIsNotNone(out_arm.warning)
            self.assertEqual(store.get_reboot_state()["state"], RebootState.FALLBACK_DEFAULT.value)

    def test_ssh_two_step_port_migration_and_rollback(self) -> None:
        cfg = load_config(REPO_ROOT / "node.toml.example")  # ssh.port = 22220
        runner = FakeRunner()
        transition_events: list[object] = []

        with tempfile.TemporaryDirectory() as tmp:
            dropin = Path(tmp) / "90-betternode.conf"
            keys = Path(tmp) / "authorized_keys"
            steps = apply_ssh_hardening(
                cfg,
                runner,
                open_transition_ports=lambda ports: transition_events.append(("open", ports)),
                finalize_firewall=lambda: transition_events.append(("finalize",)),
                banner_probe=lambda host, port: port == 22220,
                sshd_dropin=dropin,
                keys_path=keys,
            )
            self.assertTrue(all(s.changed for s in steps))
            self.assertEqual(transition_events, [("open", [22, 22220]), ("finalize",)])
            self.assertIn("Port 22220", dropin.read_text(encoding="utf-8"))
            self.assertIn("PasswordAuthentication no", dropin.read_text(encoding="utf-8"))
            self.assertIn("PermitRootLogin prohibit-password", dropin.read_text(encoding="utf-8"))
            # Must never lock local root password (VNC console stays open)
            self.assertFalse(any("passwd" in " ".join(c) for c in runner.calls))

        # Rollback test when new SSH port fails banner probe: BOTH sshd AND temporary firewall port roll back
        rb_events: list[int] = []
        with tempfile.TemporaryDirectory() as tmp:
            dropin = Path(tmp) / "90-betternode.conf"
            dropin.write_text("Port 22\n", encoding="utf-8")
            keys = Path(tmp) / "authorized_keys"
            with self.assertRaises(SecurityError):
                apply_ssh_hardening(
                    cfg,
                    runner,
                    rollback_firewall=lambda old_port: rb_events.append(old_port),
                    banner_probe=lambda host, port: False,
                    sshd_dropin=dropin,
                    keys_path=keys,
                )
            self.assertEqual(dropin.read_text(encoding="utf-8"), "Port 22\n")
            self.assertEqual(rb_events, [22])

    def test_termius_ssh_config_export(self) -> None:
        snippet = render_ssh_config_snippet([("pl-1", "198.51.100.74", 22220)])
        self.assertIn("Host pl-1", snippet)
        self.assertIn("Port 22220", snippet)
        self.assertIn("Termius", snippet)
        self.assertIn("PermitRootLogin prohibit-password", render_sshd_dropin(load_config(REPO_ROOT / "node.toml.example")))


if __name__ == "__main__":
    unittest.main()
