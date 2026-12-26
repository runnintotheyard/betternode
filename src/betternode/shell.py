"""Explicit, testable subprocess runner with zero silent failures."""

from __future__ import annotations

from dataclasses import dataclass
import subprocess
from typing import Protocol, Sequence

from betternode.models import CommandError
from betternode.progress import Progress, stream_command


@dataclass(slots=True, frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner(Protocol):
    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = True,
        timeout: float = 60.0,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> CommandResult: ...


class SubprocessRunner:
    """Real OS subprocess executor."""

    def run_progress(self, argv: Sequence[str], report: Progress, timeout: float) -> str:
        return stream_command(argv, report, timeout).decode("utf-8", errors="replace")

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = True,
        timeout: float = 60.0,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> CommandResult:
        cmd = tuple(str(arg) for arg in argv)
        try:
            completed = subprocess.run(
                cmd,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=env,
                cwd=cwd,
                check=False,
            )
        except FileNotFoundError as exc:
            if not check:
                return CommandResult(list(cmd), 127, "", f"command not found: {cmd[0]}")
            raise CommandError(
                f"Required binary not found: {cmd[0]}",
                hint=f"Ensure '{cmd[0]}' is installed or run 'betternode apply'.",
                details={"argv": list(cmd)},
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandError(
                f"Command timed out after {timeout}s: {' '.join(cmd)}",
                hint="Inspect system load or network connectivity for this step.",
                details={"argv": list(cmd), "timeout": timeout},
            ) from exc

        result = CommandResult(
            argv=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
        if check and not result.ok:
            stderr_preview = (result.stderr or result.stdout).strip()[:800]
            raise CommandError(
                f"Command failed (rc={result.returncode}): {' '.join(cmd)}",
                hint=stderr_preview or "Inspect journalctl or run 'betternode doctor'.",
                details={
                    "argv": list(cmd),
                    "returncode": result.returncode,
                    "stdout": result.stdout[:1000],
                    "stderr": result.stderr[:1000],
                },
            )
        return result
