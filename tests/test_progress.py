"""Run the actual CLI and apply orchestration without modifying the host."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from betternode.progress import stream_command


# All mutating OS operations are replaced in a separate process. The CLI, state
# store (temporary), step dispatch, JSON and progress transport are real.
DRIVER = """
from unittest.mock import Mock
from types import SimpleNamespace
import sys
sys.path.insert(0,sys.argv.pop(1))
from betternode import apply, cli
from betternode.models import PlanStep
step = PlanStep('test','test','test')
for operation in ('ensure_locale_and_inputrc ensure_base_packages ensure_docker apply_sysctl '
                  'apply_network_policy apply_firewall ensure_http01_certificate apply_warp apply_remnanode '
                  '_install_systemd_units').split():
    setattr(apply, operation, Mock(return_value=step))
apply.ensure_ech_keypair = Mock(return_value=(step, None))
apply.detect_default_interface = Mock(return_value='eth0')
apply.apply_ssh_hardening = apply.apply_fallback_and_nginx = Mock(return_value=[step])
apply.reconcile_kernel = Mock(return_value=SimpleNamespace(step=step, warning=None, reboot_required=False))
apply.apply_youtube_routing_step = Mock(return_value=(step, ['offline']))
if sys.argv.pop(1)=='fail':
    apply.apply_network_policy.side_effect=RuntimeError('sensitive diagnostic')
raise SystemExit(cli.main(sys.argv[1:],runner=Mock()))
"""


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.report = lambda *event: self.events.append(event)

    def cli(self, *args, fail=False):
        with tempfile.TemporaryDirectory() as state:
            return json.loads(stream_command(
                [sys.executable, "-B", "-c", DRIVER, str(ROOT / "src"), "fail" if fail else "ok",
                 "--config", str(ROOT / "node.toml.example"), "--state-dir", state, "apply", "--json", *args],
                self.report, 20))

    def test_apply_and_json(self):
        steps = ("interface locale packages docker sysctl kernel ssh network firewall nginx "
                 "certificate ech warp remnanode services revision youtube").split()
        result = self.cli("--progress")
        self.assertTrue(result["ok"])
        self.assertEqual(self.events, [(name, status) for name in steps for status in
                                      ("running", "warning" if name == "youtube" else "ok")])

    def test_plan_and_legacy_silent(self):
        self.cli("--plan", "--progress")
        self.cli()
        self.assertEqual(self.events, [])

    def test_skip_and_failure(self):
        with self.assertRaisesRegex(RuntimeError, "^Deployment command failed$"):
            self.cli("--skip-packages", "--progress", fail=True)
        self.assertEqual(self.events[-1], ("network", "failed"))
        self.assertFalse({"packages", "docker", "firewall", "youtube"} & {s for s, _ in self.events})

    def test_live_delivery_and_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            signal = Path(tmp) / "signal"
            def report(step, status):
                self.report(step, status)
                signal.touch()

            child = """
import sys, time, pathlib
for line in ['private', 'FS1 unknown ok', 'FS1 kernel private', 'FS1 kernel ok extra',
             'x'*256+'FS1 kernel ok', 'FS1 kernel running']:
    print(line, file=sys.stderr, flush=True)
while not pathlib.Path(sys.argv[1]).exists():
    time.sleep(.02)
print('FS1 kernel ok', file=sys.stderr, flush=True)
print('result')
"""
            result = stream_command([sys.executable, "-c", child, str(signal)], report, 10)
            self.assertEqual(result.strip(), b"result")
            self.assertEqual(self.events, [("kernel", "running"), ("kernel", "ok")])

    def test_timeout(self):
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            stream_command([sys.executable, "-c", "import time;time.sleep(5)"], self.report, .25)
