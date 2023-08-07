"""Policy file loading and validation.

The policy file is TOML, strict by design: unknown keys and invalid values are
rejected with the offending key path so a typo never silently disables a rule.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .errors import ConfigError
from .models import Ecosystem
from .scanners import spdx

CONFIG_FILENAME = ".lockfile-guard.toml"
CONFIG_VERSION = 1

DEFAULT_ALLOW: tuple[str, ...] = (
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "ISC",
    "MIT",
    "MIT-0",
    "PSF-2.0",
    "Python-2.0",
    "Unlicense",
    "Zlib",
)
DEFAULT_DENY: tuple[str, ...] = (
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "SSPL-1.0",
)
DEFAULT_WARN: tuple[str, ...] = (
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MPL-2.0",
    "EPL-2.0",
)
UNKNOWN_ACTIONS = ("allow", "flag", "deny")
FAIL_ON_VALUES = ("none", "unknown", "low", "moderate", "high", "critical")

_SCAN_KEYS = {"fail_on", "cache"}
_CACHE_KEYS = {"dir", "ttl_seconds", "enabled"}
_TYPOSQUAT_KEYS = {"enabled", "max_distance", "min_similarity", "min_name_length"}
_LICENSE_KEYS = {"unknown", "allow", "deny", "warn", "exceptions"}
_EXCEPTION_KEYS = {"package", "ecosystem", "version", "license", "reason"}
_IGNORE_KEYS = {"rule_id", "reason"}
_TOP_LEVEL_KEYS = {"version", "scan", "typosquat", "license", "ignore"}


@dataclass(frozen=True, slots=True)
class CacheConfig:
    """Cache location and lifetime override from the policy file."""

    dir: str | None = None
    ttl_seconds: float | None = None
    enabled: bool | None = None


@dataclass(frozen=True, slots=True)
class TyposquatConfig:
    """Sensitivity knobs for the typosquat scanner."""

    enabled: bool = True
    max_distance: int = 2
    min_similarity: float = 0.8
    min_name_length: int = 4


@dataclass(frozen=True, slots=True)
class LicenseException:
    """A documented, per-package waiver of the license policy."""

    package: str
    reason: str
    ecosystem: Ecosystem | None = None
    version: str | None = None
    license: str | None = None

    def matches(self, ecosystem: Ecosystem, name: str, version: str, license_text: str | None) -> bool:
        if self.ecosystem is not None and self.ecosystem is not ecosystem:
            return False
        if ecosystem.normalize(self.package) != ecosystem.normalize(name):
            return False
        if self.version not in (None, "*") and self.version != version:
            return False
        if self.license is not None:
            declared = spdx.canonical_license_id(license_text or "") or (license_text or "").strip()
            if declared != self.license:
                return False
        return True


@dataclass(frozen=True, slots=True)
class LicensePolicyConfig:
    """Allow/deny/warn sets plus per-package exceptions."""

    allow: frozenset[str] = frozenset(DEFAULT_ALLOW)
    deny: frozenset[str] = frozenset(DEFAULT_DENY)
    warn: frozenset[str] = frozenset(DEFAULT_WARN)
    unknown: str = "flag"
    exceptions: tuple[LicenseException, ...] = ()

    def find_exception(
        self, ecosystem: Ecosystem, name: str, version: str, license_text: str | None
    ) -> LicenseException | None:
        for exception in self.exceptions:
            if exception.matches(ecosystem, name, version, license_text):
                return exception
        return None


@dataclass(frozen=True, slots=True)
class IgnoreEntry:
    """A vulnerability identifier suppressed with an explicit reason."""

    rule_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """The fully resolved policy used by one scan."""

    fail_on: str = "high"
    cache: CacheConfig = field(default_factory=CacheConfig)
    typosquat: TyposquatConfig = field(default_factory=TyposquatConfig)
    license: LicensePolicyConfig = field(default_factory=LicensePolicyConfig)
    ignore: tuple[IgnoreEntry, ...] = ()
    source: Path | None = None

    def ignored_rule_ids(self) -> frozenset[str]:
        return frozenset(entry.rule_id for entry in self.ignore)


def default_config() -> ScanConfig:
    """Return the built-in policy used when no policy file exists."""

    return ScanConfig()


def _require_table(value: Any, path: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path} must be a table", context={"key": path})
    return value


def _reject_unknown(table: Mapping[str, Any], allowed: set[str], path: str) -> None:
    for key in table:
        if key not in allowed:
            raise ConfigError(
                f"unknown key {path}{key!r}",
                hint=f"supported keys: {', '.join(sorted(allowed))}",
                context={"key": f"{path}{key}"},
            )


def _as_bool(value: Any, path: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{path} must be a boolean", context={"key": path})


def _as_int(value: Any, path: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{path} must be an integer", context={"key": path})
    if not minimum <= value <= maximum:
        raise ConfigError(
            f"{path} must be between {minimum} and {maximum}", context={"key": path}
        )
    return value


def _as_float(value: Any, path: str, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{path} must be a number", context={"key": path})
    number = float(value)
    if not minimum <= number <= maximum:
        raise ConfigError(
            f"{path} must be between {minimum:g} and {maximum:g}", context={"key": path}
        )
    return number


def _as_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{path} must be a non-empty string", context={"key": path})
    return value.strip()


def _as_str_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list):
        raise ConfigError(f"{path} must be an array of strings", context={"key": path})
    result: list[str] = []
    for index, item in enumerate(value):
        result.append(_as_str(item, f"{path}[{index}]"))
    return result


def _canonical_set(values: list[str], path: str) -> frozenset[str]:
    canonical: set[str] = set()
    for index, raw in enumerate(values):
        identifier = spdx.canonical_license_id(raw)
        if identifier is None:
            suggestions = spdx.suggest_license_id(raw)
            hint = f"did you mean {', '.join(suggestions)}?" if suggestions else None
            raise ConfigError(
                f"{path}[{index}] is not a known SPDX license: {raw!r}",
                hint=hint,
                context={"key": f"{path}[{index}]", "value": raw},
            )
        canonical.add(identifier)
    return frozenset(canonical)


def _parse_cache(raw: Any) -> CacheConfig:
    table = _require_table(raw, "scan.cache.")
    _reject_unknown(table, _CACHE_KEYS, "scan.cache.")
    directory = table.get("dir")
    if directory is not None:
        directory = _as_str(directory, "scan.cache.dir")
    ttl = table.get("ttl_seconds")
    if ttl is not None:
        ttl = _as_float(ttl, "scan.cache.ttl_seconds", minimum=0.0, maximum=31_536_000.0)
    enabled = table.get("enabled")
    if enabled is not None:
        enabled = _as_bool(enabled, "scan.cache.enabled")
    return CacheConfig(dir=directory, ttl_seconds=ttl, enabled=enabled)


def _parse_typosquat(raw: Any) -> TyposquatConfig:
    table = _require_table(raw, "typosquat.")
    _reject_unknown(table, _TYPOSQUAT_KEYS, "typosquat.")
    defaults = TyposquatConfig()
    return TyposquatConfig(
        enabled=(
            _as_bool(table["enabled"], "typosquat.enabled")
            if "enabled" in table
            else defaults.enabled
        ),
        max_distance=(
            _as_int(table["max_distance"], "typosquat.max_distance", minimum=0, maximum=4)
            if "max_distance" in table
            else defaults.max_distance
        ),
        min_similarity=(
            _as_float(table["min_similarity"], "typosquat.min_similarity", minimum=0.0, maximum=1.0)
            if "min_similarity" in table
            else defaults.min_similarity
        ),
        min_name_length=(
            _as_int(table["min_name_length"], "typosquat.min_name_length", minimum=2, maximum=12)
            if "min_name_length" in table
            else defaults.min_name_length
        ),
    )


def _parse_exception(raw: Any, index: int) -> LicenseException:
    path = f"license.exceptions[{index}]."
    table = _require_table(raw, path)
    _reject_unknown(table, _EXCEPTION_KEYS, path)
    package = _as_str(table.get("package"), f"{path}package")
    reason = _as_str(table.get("reason"), f"{path}reason")
    ecosystem: Ecosystem | None = None
    if "ecosystem" in table:
        raw_ecosystem = _as_str(table["ecosystem"], f"{path}ecosystem")
        try:
            ecosystem = Ecosystem.from_slug(raw_ecosystem)
        except ValueError as exc:
            raise ConfigError(
                f"{path}ecosystem must be one of pypi, npm",
                context={"key": f"{path}ecosystem", "value": raw_ecosystem},
            ) from exc
    version = _as_str(table["version"], f"{path}version") if "version" in table else None
    license_raw = table.get("license")
    license_id: str | None = None
    if license_raw is not None:
        license_text = _as_str(license_raw, f"{path}license")
        license_id = spdx.canonical_license_id(license_text) or license_text
    return LicenseException(
        package=package,
        reason=reason,
        ecosystem=ecosystem,
        version=version,
        license=license_id,
    )


def _parse_license(raw: Any) -> LicensePolicyConfig:
    table = _require_table(raw, "license.")
    _reject_unknown(table, _LICENSE_KEYS, "license.")
    defaults = LicensePolicyConfig()
    allow = (
        _canonical_set(_as_str_list(table["allow"], "license.allow"), "license.allow")
        if "allow" in table
        else defaults.allow
    )
    deny = (
        _canonical_set(_as_str_list(table["deny"], "license.deny"), "license.deny")
        if "deny" in table
        else defaults.deny
    )
    warn = (
        _canonical_set(_as_str_list(table["warn"], "license.warn"), "license.warn")
        if "warn" in table
        else defaults.warn
    )
    overlap = allow & deny
    if overlap:
        raise ConfigError(
            f"license {', '.join(sorted(overlap))} appears in both allow and deny",
            context={"licenses": sorted(overlap)},
        )
    unknown = defaults.unknown
    if "unknown" in table:
        unknown = _as_str(table["unknown"], "license.unknown").lower()
        if unknown not in UNKNOWN_ACTIONS:
            raise ConfigError(
                "license.unknown must be one of allow, flag, deny",
                context={"value": unknown},
            )
    exceptions_raw = table.get("exceptions", [])
    if not isinstance(exceptions_raw, list):
        raise ConfigError("license.exceptions must be an array of tables")
    exceptions = tuple(
        _parse_exception(item, index) for index, item in enumerate(exceptions_raw)
    )
    return LicensePolicyConfig(
        allow=allow, deny=deny, warn=warn, unknown=unknown, exceptions=exceptions
    )


def _parse_ignore(raw: Any) -> tuple[IgnoreEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError("ignore must be an array of tables")
    entries: list[IgnoreEntry] = []
    for index, item in enumerate(raw):
        path = f"ignore[{index}]."
        table = _require_table(item, path)
        _reject_unknown(table, _IGNORE_KEYS, path)
        entries.append(
            IgnoreEntry(
                rule_id=_as_str(table.get("rule_id"), f"{path}rule_id"),
                reason=_as_str(table.get("reason"), f"{path}reason"),
            )
        )
    return tuple(entries)


def parse_config(data: Mapping[str, Any], *, source: Path | None = None) -> ScanConfig:
    """Validate an already-parsed TOML mapping into a :class:`ScanConfig`."""

    _reject_unknown(data, _TOP_LEVEL_KEYS, "")
    version = data.get("version", CONFIG_VERSION)
    if version != CONFIG_VERSION:
        raise ConfigError(
            f"unsupported config version {version!r}",
            hint=f"this build understands version {CONFIG_VERSION}",
            context={"version": version},
        )
    scan_table = _require_table(data.get("scan"), "scan.")
    _reject_unknown(scan_table, _SCAN_KEYS, "scan.")
    fail_on = "high"
    if "fail_on" in scan_table:
        fail_on = _as_str(scan_table["fail_on"], "scan.fail_on").lower()
        if fail_on not in FAIL_ON_VALUES:
            raise ConfigError(
                "scan.fail_on must be one of " + ", ".join(FAIL_ON_VALUES),
                context={"value": fail_on},
            )
    return ScanConfig(
        fail_on=fail_on,
        cache=_parse_cache(scan_table.get("cache")),
        typosquat=_parse_typosquat(data.get("typosquat")),
        license=_parse_license(data.get("license")),
        ignore=_parse_ignore(data.get("ignore")),
        source=source,
    )


def discover_config(explicit: str | Path | None, environ: Mapping[str, str] | None = None) -> Path | None:
    """Resolve the policy file path honouring CLI flag, env var, and default."""

    env = os.environ if environ is None else environ
    if explicit is not None:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigError(
                f"config file not found: {path}",
                hint="run 'lockfile-guard init' to create one",
                context={"path": str(path)},
            )
        return path
    env_value = env.get("LOCKFILE_GUARD_CONFIG", "").strip()
    if env_value:
        path = Path(env_value).expanduser()
        if not path.is_file():
            raise ConfigError(
                f"config file from LOCKFILE_GUARD_CONFIG not found: {path}",
                context={"path": str(path)},
            )
        return path
    default = Path(CONFIG_FILENAME)
    return default if default.is_file() else None


def load_config(
    path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> ScanConfig:
    """Load and validate the policy file, falling back to built-in defaults."""

    resolved = discover_config(path, environ)
    if resolved is None:
        return default_config()
    try:
        raw = resolved.read_bytes()
    except OSError as exc:
        raise ConfigError(
            f"cannot read config file: {resolved}",
            context={"path": str(resolved), "reason": str(exc)},
        ) from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(
            f"config file is not valid UTF-8: {resolved}", context={"path": str(resolved)}
        ) from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(
            f"invalid TOML in {resolved}: {exc}",
            context={"path": str(resolved)},
        ) from exc
    return parse_config(data, source=resolved)


DEFAULT_CONFIG_TEMPLATE = '''# lockfile-guard policy file.
# Every key is optional; omitted keys fall back to the built-in defaults shown here.
version = 1

[scan]
# Minimum finding severity that makes the process exit non-zero.
# none | unknown | low | moderate | high | critical
fail_on = "high"

[scan.cache]
# OSV responses are cached until ttl_seconds elapses. Cache entries are written
# atomically (temp file plus rename) and keyed by ecosystem:name@version.
dir = "~/.cache/lockfile-guard/osv"
ttl_seconds = 86400
enabled = true

[typosquat]
# Damerau-Levenshtein distance ceiling and normalised similarity floor.
enabled = true
max_distance = 2
min_similarity = 0.8
min_name_length = 4

[license]
# What to do when a package declares no license, or one outside the SPDX list:
# allow | flag | deny
unknown = "flag"
allow = [
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "ISC",
    "MIT", "MIT-0", "PSF-2.0", "Python-2.0", "Unlicense", "Zlib",
]
deny = ["AGPL-3.0-only", "AGPL-3.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "SSPL-1.0"]
warn = [
    "GPL-2.0-only", "GPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-2.0", "EPL-2.0",
]

# To waive the policy for one package, add a table like this (the reason is
# required and is echoed in every report so the waiver stays reviewable):
#
#   [[license.exceptions]]
#   package = "some-package"
#   ecosystem = "pypi"         # optional: pypi | npm
#   version = "*"              # optional: exact version or "*"
#   license = "LGPL-2.1-only"  # optional: require this declared license
#   reason = "Link-only dependency; never redistributed."
#
# To suppress one advisory by identifier:
#
#   [[ignore]]
#   rule_id = "GHSA-xxxx-xxxx-xxxx"
#   reason = "Not reachable from any request handler; tracked in SEC-142."
'''


def render_default_config() -> str:
    """Return the template written by `lockfile-guard init`."""

    return DEFAULT_CONFIG_TEMPLATE
