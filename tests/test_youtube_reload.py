import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from betternode.youtube_reload import apply_overlay, RULE
from betternode.youtube_routing import render_youtube_xray_routing, ROUTE_MODE_DETOUR, ROUTE_MODE_LOCAL


class TestReload(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.overlay=Path(tmp.name)/'overlay.json'
        self.config=Path(tmp.name)/'config.json'
        self.base={"log":{"loglevel":"warning"},"outbounds":[
            {"tag":"direct","protocol":"freedom"},{"tag":ROUTE_MODE_DETOUR,"protocol":"blackhole"}],
            "routing":{"rules":[{"ruleTag":RULE,"type":"field","domain":["domain:youtube.com"],
                                "outboundTag":ROUTE_MODE_DETOUR}]}}
        self.config.write_text(json.dumps(self.base))
        self.overlay.write_text(render_youtube_xray_routing(ROUTE_MODE_LOCAL,"127.0.0.1"))

    def test_validate_revert_and_preserve_unmanaged_rules(self):
        old=self.config.read_bytes()
        calls=[]
        def fail_once():
            calls.append(1)
            if len(calls)==1:
                raise RuntimeError("test")
        with self.assertRaises(RuntimeError):
            apply_overlay(self.overlay,self.config,validate=lambda _:None,activate=fail_once)
        self.assertEqual(self.config.read_bytes(),old)
        self.assertEqual(len(calls),2)
        data=json.loads(self.overlay.read_text())
        data['routing_rule']['domain']=['domain:example.org']
        self.overlay.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            apply_overlay(self.overlay,self.config,validate=lambda _:None,activate=fail_once)
        self.assertEqual(self.config.read_bytes(),old)

    @unittest.skipUnless(shutil.which("xray"),"requires local Xray with geosite")
    def test_real_xray_validation(self):
        calls=[]
        def check(p):
            subprocess.run(['xray','run','-test','-config',str(p)],check=True,timeout=10)
        def apply():
            return apply_overlay(self.overlay,self.config,validate=check,activate=lambda:calls.append(1))
        self.assertTrue(apply())
        self.assertFalse(apply())
        self.overlay.write_text(render_youtube_xray_routing(ROUTE_MODE_DETOUR))
        self.assertTrue(apply())
        self.assertEqual(len(calls),2)
        self.assertEqual(json.loads(self.config.read_text())['outbounds'],self.base['outbounds'])
