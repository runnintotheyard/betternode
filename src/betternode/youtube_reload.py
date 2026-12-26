"""Opt-in hook for a file-managed Xray instance with an explicit YouTube rule slot."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Callable

from betternode.youtube_routing import (
    DEFAULT_XRAY_ROUTING_OVERLAY_PATH, ROUTE_MODE_DETOUR,
    render_youtube_xray_routing, validate_youtube_xray_routing,
)

RULE = "betternode-youtube"


def apply_overlay(overlay: Path, config: Path, *, validate: Callable[[Path], None],
                  activate: Callable[[], None]) -> bool:
    if config.is_symlink() or not config.is_file():
        raise ValueError("A regular file-managed Xray configuration is required")
    old = config.read_bytes()
    permissions = config.stat()
    doc = json.loads(old)
    raw = overlay.read_text(encoding="utf-8")
    checked = validate_youtube_xray_routing(raw, xray_config_path=config)
    expected = render_youtube_xray_routing(checked["route_mode"], checked.get("selected_ip"),
                                           checked.get("selected_address_id"))
    if checked != json.loads(expected):
        raise ValueError("Unexpected fields or domains in overlay")
    rules = doc["routing"]["rules"]
    slots = [i for i, rule in enumerate(rules) if rule.get("ruleTag") == RULE]
    if len(slots) != 1:
        raise ValueError("Expected exactly one managed rule slot")
    idx = slots[0]
    prior = rules[idx].get("outboundTag")
    if prior not in (ROUTE_MODE_DETOUR, "youtube-local"):
        raise ValueError("Unexpected managed outbound")
    local = [o for o in doc["outbounds"] if o.get("tag") == "youtube-local"]
    if len(local) != int(prior == "youtube-local") or any(
        o.get("protocol") != "freedom" for o in local
    ) or any(r.get("outboundTag") == "youtube-local" and i != idx for i, r in enumerate(rules)):
        raise ValueError("Shared or conflicting outbound")
    rules[idx] = dict(checked["routing_rule"], ruleTag=RULE)
    doc["outbounds"] = [o for o in doc["outbounds"] if o.get("tag") != "youtube-local"]
    if checked.get("outbound"):
        doc["outbounds"].append(checked["outbound"])
    if doc == json.loads(old):
        return False

    def stage(data: bytes, check: bool) -> None:
        with tempfile.NamedTemporaryFile(dir=config.parent, suffix=".json", delete=False) as out:
            tmp = Path(out.name)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        try:
            if check:
                validate(tmp)
                if config.read_bytes() != old:
                    raise RuntimeError("Configuration changed")
            if hasattr(os, "chown"):
                os.chown(tmp, permissions.st_uid, permissions.st_gid)
            os.chmod(tmp, stat.S_IMODE(permissions.st_mode))
            os.replace(tmp, config)
        finally:
            tmp.unlink(missing_ok=True)

    candidate = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode()
    stage(candidate, True)
    try:
        activate()
    except Exception:
        if config.read_bytes() == candidate:
            stage(old, False)
            activate()
        raise
    return True


def main() -> None:
    if sys.argv[1:] != [str(DEFAULT_XRAY_ROUTING_OVERLAY_PATH)]:
        raise SystemExit("Unexpected overlay path")
    config = Path("/usr/local/etc/xray/config.json")
    def validate(path: Path) -> None:
        subprocess.run(["/usr/local/bin/xray", "run", "-test", "-config", str(path)],
                       check=True, timeout=5, capture_output=True)
    def activate() -> None:
        subprocess.run(["/usr/bin/systemctl", "restart", "xray.service"], check=True, timeout=9)
    apply_overlay(DEFAULT_XRAY_ROUTING_OVERLAY_PATH, config, validate=validate, activate=activate)


if __name__ == "__main__":
    main()
