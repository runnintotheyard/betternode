"""Typed models, statuses, and explicit non-silent exceptions."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    OK = "ok"
    WARN = "warn"
    ERROR = "error"
    INFO = "info"
    SKIPPED = "skipped"


class HealthState(str, Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    GEO_MISMATCH = "GEO_MISMATCH"
    ROUTE_MISMATCH = "ROUTE_MISMATCH"
    SERVICE_RESTRICTED = "SERVICE_RESTRICTED"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"
    DISABLED = "DISABLED"


class RebootState(str, Enum):
    IDLE = "idle"
    PRE_REBOOT = "pre_reboot"
    REBOOT_REQUIRED = "reboot_required"
    POST_REBOOT_VERIFY = "post_reboot_verify"
    READY = "ready"
    FALLBACK_DEFAULT = "fallback_default"


class BetterNodeError(Exception):
    """Base error with explicit machine code and human remediation hint."""

    code: str = "FLAGSHIPPING_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        hint: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        self.message = message
        self.hint = hint
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
            "details": self.details,
        }


class ConfigError(BetterNodeError):
    code = "CONFIG_ERROR"


class ValidationError(BetterNodeError):
    code = "VALIDATION_ERROR"


class CommandError(BetterNodeError):
    code = "COMMAND_ERROR"


class StateError(BetterNodeError):
    code = "STATE_ERROR"


class SecurityError(BetterNodeError):
    code = "SECURITY_ERROR"


@dataclass(slots=True)
class CheckResult:
    name: str
    category: str
    severity: Severity
    summary: str
    hint: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class PlanStep:
    component: str
    action: str
    description: str
    changed: bool = True
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ApplyResult:
    ok: bool
    revision: str | None
    steps: list[PlanStep] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    reboot_required: bool = False
    rolled_back: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "revision": self.revision,
            "steps": [s.to_dict() for s in self.steps],
            "warnings": self.warnings,
            "errors": self.errors,
            "reboot_required": self.reboot_required,
            "rolled_back": self.rolled_back,
        }
