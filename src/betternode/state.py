"""Atomic state storage, locking, revisions, rollback, and operator pause mode."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Iterator

from betternode.models import RebootState, StateError

try:
    import fcntl
except ImportError:  # Windows test hosts
    fcntl = None  # type: ignore[assignment]


DEFAULT_STATE_DIR = Path("/var/lib/betternode")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def atomic_write_text(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", mode=mode)


class StateStore:
    """Manages persistent BetterNode state under /var/lib/betternode."""

    def __init__(self, root: Path | str = DEFAULT_STATE_DIR) -> None:
        self.root = Path(root)
        self.revisions_dir = self.root / "revisions"
        self.pause_file = self.root / "pause.json"
        self.reboot_file = self.root / "reboot.json"
        self.current_file = self.root / "current.json"
        self.repair_file = self.root / "repair.json"
        self.lock_file = self.root / ".lock"

    def ensure_dirs(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.revisions_dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def lock(self) -> Iterator[None]:
        self.ensure_dirs()
        with open(self.lock_file, "a+", encoding="utf-8") as handle:
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise StateError(
                        "Another BetterNode operation is currently in progress.",
                        hint="Wait a few seconds or check running 'betternode' processes.",
                    ) from exc
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    # --- Operator pause (manual debug mode) ---

    def pause(self, reason: str = "manual debugging", *, source: str = "local") -> dict[str, Any]:
        self.ensure_dirs()
        payload = {"paused": True, "source": source, "reason": reason.strip() or "manual debugging", "since": utc_now_iso()}
        atomic_write_json(self.pause_file, payload, mode=0o644)
        return payload

    def resume(self) -> bool:
        if self.pause_file.exists():
            self.pause_file.unlink()
            return True
        return False

    def pause_info(self) -> dict[str, Any] | None:
        if not self.pause_file.is_file():
            return None
        try:
            data = json.loads(self.pause_file.read_text(encoding="utf-8"))
        except Exception:
            return {"paused": True, "reason": "corrupted pause marker", "since": None}
        return data if data.get("paused") else None

    def is_paused(self) -> bool:
        return self.pause_info() is not None

    # --- XanMod / kernel reboot state-machine ---

    def get_reboot_state(self) -> dict[str, Any]:
        if not self.reboot_file.is_file():
            return {"state": RebootState.IDLE.value, "updated_at": None, "details": {}}
        return json.loads(self.reboot_file.read_text(encoding="utf-8"))

    def set_reboot_state(self, state: RebootState, **details: Any) -> dict[str, Any]:
        self.ensure_dirs()
        payload = {"state": state.value, "updated_at": utc_now_iso(), "details": details}
        atomic_write_json(self.reboot_file, payload, mode=0o600)
        return payload

    # --- Revisions & rollback ---

    def save_revision(self, config_toml: str, metadata: dict[str, Any] | None = None) -> str:
        self.ensure_dirs()
        digest = hashlib.sha256(config_toml.encode("utf-8")).hexdigest()[:12]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        rev_id = f"{stamp}-{digest}"
        rev_dir = self.revisions_dir / rev_id
        rev_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(rev_dir / "node.toml", config_toml, mode=0o600)
        meta = {
            "revision": rev_id,
            "sha256": hashlib.sha256(config_toml.encode("utf-8")).hexdigest(),
            "created_at": utc_now_iso(),
            **(metadata or {}),
        }
        atomic_write_json(rev_dir / "meta.json", meta, mode=0o600)
        prev = self.current_revision()
        current = {"revision": rev_id, "previous": prev, "updated_at": utc_now_iso()}
        atomic_write_json(self.current_file, current, mode=0o600)
        return rev_id

    def list_revisions(self) -> list[str]:
        if not self.revisions_dir.is_dir():
            return []
        return sorted(p.name for p in self.revisions_dir.iterdir() if p.is_dir() and (p / "node.toml").is_file())

    def current_revision(self) -> str | None:
        if not self.current_file.is_file():
            return None
        try:
            return json.loads(self.current_file.read_text(encoding="utf-8")).get("revision")
        except Exception:
            return None

    def previous_revision(self) -> str | None:
        if self.current_file.is_file():
            try:
                prev = json.loads(self.current_file.read_text(encoding="utf-8")).get("previous")
                if prev and (self.revisions_dir / prev / "node.toml").is_file():
                    return prev
            except Exception:
                pass
        revs = self.list_revisions()
        cur = self.current_revision()
        others = [r for r in revs if r != cur]
        return others[-1] if others else None

    def load_revision_toml(self, rev_id: str) -> str:
        target = self.revisions_dir / rev_id / "node.toml"
        if not target.is_file():
            raise StateError(
                f"Revision not found: {rev_id}",
                hint="List available revisions via /var/lib/betternode/revisions.",
            )
        return target.read_text(encoding="utf-8")

    # --- Auto-repair backoff tracker ---

    def get_repair_state(self) -> dict[str, Any]:
        if not self.repair_file.is_file():
            return {"consecutive_failures": 0, "last_attempt": None, "degraded": False}
        return json.loads(self.repair_file.read_text(encoding="utf-8"))

    def record_repair_attempt(self, *, ok: bool, summary: str) -> dict[str, Any]:
        self.ensure_dirs()
        cur = self.get_repair_state()
        failures = 0 if ok else int(cur.get("consecutive_failures", 0)) + 1
        payload = {
            "consecutive_failures": failures,
            "last_attempt": utc_now_iso(),
            "last_ok": ok,
            "last_summary": summary,
            "degraded": failures >= 3,
        }
        atomic_write_json(self.repair_file, payload, mode=0o600)
        return payload
