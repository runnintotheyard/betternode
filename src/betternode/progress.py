"""Opt-in deployment events. No arguments, command output or credentials on this channel."""
from __future__ import annotations

import subprocess
import sys
import threading
from contextlib import contextmanager
from typing import Callable, Sequence

Progress = Callable[[str, str], None]
STEPS = frozenset("interface locale packages docker sysctl kernel ssh network firewall nginx certificate ech warp remnanode services revision youtube unpack checksums version configure activate".split())
STATES = frozenset(("running", "ok", "warning", "failed"))


def emit(step: str, status: str) -> None:
    if step not in STEPS or status not in STATES:
        raise ValueError("Invalid progress event")
    print("FS1", step, status, file=sys.stderr, flush=True)


@contextmanager
def phase(report: Progress | None, step: str, *, optional: bool = False):
    if report:
        report(step, "running")
    result = {"warning": False}
    try:
        yield result
    except Exception:
        if report:
            report(step, "warning" if optional else "failed")
        raise
    else:
        if report:
            report(step, "warning" if result["warning"] else "ok")


def stream_command(argv: Sequence[str], report: Progress, timeout: float,
                   payload: bytes | None = None, allowed=STEPS) -> bytes:
    """Drain stderr concurrently with stdin/stdout. Only forward exact protocol frames."""
    with subprocess.Popen(argv, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        assert process.stderr
        pipe = process.stderr
        failures = []

        def drain():
            while line := pipe.readline(256):
                if not line.endswith(b"\n"):
                    while line and not line.endswith(b"\n"):
                        line = pipe.readline(256)
                    continue
                parts = line.rstrip(b"\r\n").split(b" ")
                if len(parts) != 3 or parts[0] != b"FS1":
                    continue
                step, status = (part.decode("ascii", "replace") for part in parts[1:])
                if step in allowed and status in STATES and not failures:
                    try:
                        report(step, status)
                    except Exception:
                        failures.append(True)

        reader = threading.Thread(target=drain, daemon=True)
        # communicate owns stdin and stdout only. The reader owns the stderr pipe.
        process.stderr = None
        reader.start()
        try:
            stdout, _ = process.communicate(payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise RuntimeError("Deployment timed out") from None
        finally:
            reader.join()
            pipe.close()
        if process.returncode or failures:
            raise RuntimeError("Deployment command failed")
        return stdout
