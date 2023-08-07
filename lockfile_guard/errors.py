"""Typed error hierarchy with stable process exit codes.

The CLI maps each error class to a documented exit code so CI pipelines can
distinguish "policy violation" from "the tool could not do its job".
"""

from __future__ import annotations

from typing import Any


class LockfileGuardError(Exception):
    """Base class for every error raised deliberately by lockfile-guard."""

    exit_code: int = 2
    kind: str = "error"

    def __init__(
        self,
        message: str,
        *,
        hint: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.context = dict(context or {})

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation suitable for reports."""

        payload: dict[str, Any] = {
            "kind": self.kind,
            "message": self.message,
            "exit_code": self.exit_code,
        }
        if self.hint:
            payload["hint"] = self.hint
        if self.context:
            payload["context"] = self.context
        return payload

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message} ({self.hint})"
        return self.message


class LockfileParseError(LockfileGuardError):
    """A lockfile could not be parsed or is structurally inconsistent."""

    exit_code = 2
    kind = "lockfile_error"


class UnsupportedLockfileError(LockfileParseError):
    """The lockfile format or version is recognised but not supported."""

    kind = "unsupported_lockfile"


class ConfigError(LockfileGuardError):
    """The policy file exists but is invalid."""

    exit_code = 3
    kind = "config_error"


class OsvTransportError(LockfileGuardError):
    """The OSV API could not be reached after all retries were exhausted."""

    exit_code = 4
    kind = "network_error"
