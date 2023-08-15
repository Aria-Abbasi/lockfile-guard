"""Environment-backed runtime settings.

Precedence for every knob is: explicit CLI flag > environment variable >
built-in default. The policy file (`.lockfile-guard.toml`) is a separate
layer that only owns scanning policy, not transport or cache settings.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Mapping

from .errors import ConfigError

DEFAULT_OSV_URL = "https://api.osv.dev/v1/querybatch"

_TRUE = {"1", "true", "yes", "on", "y", "t"}
_FALSE = {"0", "false", "no", "off", "n", "f", ""}
_VALID_FAIL_ON = ("none", "unknown", "low", "moderate", "high", "critical")
_VALID_FORMATS = ("table", "json", "sarif")
_VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "lockfile-guard" / "osv"


def _default_state_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME")
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "lockfile-guard"


def _parse_bool(name: str, raw: str) -> bool:
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(
        f"environment variable {name}={raw!r} is not a boolean",
        hint="use 1/0 or true/false",
    )


def _parse_int(name: str, raw: str, *, minimum: int, maximum: int | None = None) -> int:
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"environment variable {name}={raw!r} is not an integer") from exc
    if value < minimum:
        raise ConfigError(f"environment variable {name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"environment variable {name} must be <= {maximum}")
    return value


def _parse_float(name: str, raw: str, *, minimum: float) -> float:
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"environment variable {name}={raw!r} is not a number") from exc
    if value < minimum:
        raise ConfigError(f"environment variable {name} must be >= {minimum:g}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    """Resolved settings for one CLI invocation."""

    config_path: Path | None = None
    cache_dir: Path = field(default_factory=_default_cache_dir)
    cache_ttl: float = 86_400.0
    cache_enabled: bool = True
    osv_url: str = DEFAULT_OSV_URL
    chunk_size: int = 250
    max_retries: int = 4
    timeout: float = 20.0
    fail_on: str = "high"
    format: str = "table"
    history_db: Path = field(default_factory=lambda: _default_state_dir() / "history.db")
    log_level: str = "WARNING"
    offline: bool = False

    def __post_init__(self) -> None:
        if self.fail_on not in _VALID_FAIL_ON:
            raise ConfigError(
                f"fail_on must be one of {', '.join(_VALID_FAIL_ON)}",
                context={"value": self.fail_on},
            )
        if self.format not in _VALID_FORMATS:
            raise ConfigError(
                f"format must be one of {', '.join(_VALID_FORMATS)}",
                context={"value": self.format},
            )
        if self.log_level.upper() not in _VALID_LOG_LEVELS:
            raise ConfigError(
                f"log level must be one of {', '.join(_VALID_LOG_LEVELS)}",
                context={"value": self.log_level},
            )
        if not 1 <= self.chunk_size <= 1000:
            raise ConfigError("chunk_size must be between 1 and 1000")
        if self.max_retries < 0:
            raise ConfigError("max_retries must be non-negative")
        if self.timeout <= 0:
            raise ConfigError("timeout must be positive")
        if self.cache_ttl < 0:
            raise ConfigError("cache_ttl must be non-negative")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ
        config_raw = env.get("LOCKFILE_GUARD_CONFIG", "").strip()
        osv_url = env.get("LOCKFILE_GUARD_OSV_URL", "").strip() or DEFAULT_OSV_URL
        cache_raw = env.get("LOCKFILE_GUARD_CACHE_DIR", "").strip()
        cache_dir = Path(cache_raw).expanduser() if cache_raw else _default_cache_dir()
        history_raw = env.get("LOCKFILE_GUARD_HISTORY_DB", "").strip()
        history_db = Path(history_raw).expanduser() if history_raw else _default_state_dir() / "history.db"
        settings = cls(
            config_path=Path(config_raw).expanduser() if config_raw else None,
            cache_dir=cache_dir,
            cache_ttl=(
                _parse_float("LOCKFILE_GUARD_CACHE_TTL", env["LOCKFILE_GUARD_CACHE_TTL"], minimum=0)
                if env.get("LOCKFILE_GUARD_CACHE_TTL", "").strip()
                else 86_400.0
            ),
            cache_enabled=(
                _parse_bool("LOCKFILE_GUARD_CACHE_ENABLED", env["LOCKFILE_GUARD_CACHE_ENABLED"])
                if env.get("LOCKFILE_GUARD_CACHE_ENABLED", "").strip()
                else True
            ),
            osv_url=osv_url,
            chunk_size=(
                _parse_int("LOCKFILE_GUARD_CHUNK_SIZE", env["LOCKFILE_GUARD_CHUNK_SIZE"], minimum=1, maximum=1000)
                if env.get("LOCKFILE_GUARD_CHUNK_SIZE", "").strip()
                else 250
            ),
            max_retries=(
                _parse_int("LOCKFILE_GUARD_MAX_RETRIES", env["LOCKFILE_GUARD_MAX_RETRIES"], minimum=0, maximum=20)
                if env.get("LOCKFILE_GUARD_MAX_RETRIES", "").strip()
                else 4
            ),
            timeout=(
                _parse_float("LOCKFILE_GUARD_TIMEOUT", env["LOCKFILE_GUARD_TIMEOUT"], minimum=0.1)
                if env.get("LOCKFILE_GUARD_TIMEOUT", "").strip()
                else 20.0
            ),
            fail_on=env.get("LOCKFILE_GUARD_FAIL_ON", "").strip().lower() or "high",
            format=env.get("LOCKFILE_GUARD_FORMAT", "").strip().lower() or "table",
            history_db=history_db,
            log_level=(env.get("LOCKFILE_GUARD_LOG_LEVEL", "").strip().upper() or "WARNING"),
            offline=(
                _parse_bool("LOCKFILE_GUARD_OFFLINE", env["LOCKFILE_GUARD_OFFLINE"])
                if env.get("LOCKFILE_GUARD_OFFLINE", "").strip()
                else False
            ),
        )
        return settings

    def with_overrides(self, **overrides: object) -> "Settings":
        """Return a copy with non-`None` overrides applied."""

        clean = {key: value for key, value in overrides.items() if value is not None}
        return replace(self, **clean)  # type: ignore[arg-type]
