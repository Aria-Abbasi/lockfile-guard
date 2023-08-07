"""Shared lockfile parsing primitives and format detection.

Detection is filename-first (the three supported names are canonical) and
falls back to content sniffing so `--lockfile path/to/renamed.lock` still
works. Every parser returns a :class:`ParsedLockfile` with packages sorted by
normalised name, version, and install path, which keeps reports byte-stable.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from ..errors import LockfileParseError, UnsupportedLockfileError
from ..models import Package

MAX_LOCKFILE_BYTES = 64 * 1024 * 1024


class LockfileFormat(str, enum.Enum):
    """Supported lockfile formats."""

    NPM = "package-lock.json"
    POETRY = "poetry.lock"
    UV = "uv.lock"

    @property
    def label(self) -> str:
        return {
            LockfileFormat.NPM: "npm",
            LockfileFormat.POETRY: "poetry",
            LockfileFormat.UV: "uv",
        }[self]


@dataclass(frozen=True, slots=True)
class ParsedLockfile:
    """The normalised contents of one lockfile."""

    path: Path
    format: LockfileFormat
    packages: tuple[Package, ...]
    warnings: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def direct_count(self) -> int:
        from ..models import PackageKind

        return sum(1 for package in self.packages if package.kind is PackageKind.DIRECT)

    @property
    def transitive_count(self) -> int:
        return len(self.packages) - self.direct_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "format": self.format.label,
            "packages": len(self.packages),
            "direct": self.direct_count,
            "transitive": self.transitive_count,
            "warnings": list(self.warnings),
            "metadata": dict(self.metadata),
        }


@runtime_checkable
class LockfileParser(Protocol):
    """Structural protocol implemented by every lockfile parser."""

    format: LockfileFormat

    def parse(self, path: Path) -> ParsedLockfile: ...

    def parse_text(self, text: str, path: Path) -> ParsedLockfile: ...


def read_lockfile_text(path: str | Path) -> str:
    """Read a lockfile as UTF-8 text with clear errors for missing files."""

    target = Path(path)
    try:
        size = target.stat().st_size
    except FileNotFoundError as exc:
        raise LockfileParseError(
            f"lockfile not found: {target}",
            hint="pass --lockfile with an existing path",
            context={"path": str(target)},
        ) from exc
    except OSError as exc:
        raise LockfileParseError(
            f"cannot stat lockfile: {target}", context={"path": str(target), "reason": str(exc)}
        ) from exc
    if size > MAX_LOCKFILE_BYTES:
        raise LockfileParseError(
            f"lockfile is too large to scan: {target}",
            hint=f"limit is {MAX_LOCKFILE_BYTES // (1024 * 1024)} MiB",
            context={"path": str(target), "bytes": size},
        )
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise LockfileParseError(
            f"cannot read lockfile: {target}", context={"path": str(target), "reason": str(exc)}
        ) from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LockfileParseError(
            f"lockfile is not valid UTF-8: {target}",
            context={"path": str(target), "offset": exc.start},
        ) from exc


def detect_format(path: str | Path, text: str | None = None) -> LockfileFormat:
    """Determine the lockfile format from its name, then from its contents."""

    target = Path(path)
    name = target.name.lower()
    if name in {"package-lock.json", "npm-shrinkwrap.json"}:
        return LockfileFormat.NPM
    if name == "poetry.lock":
        return LockfileFormat.POETRY
    if name == "uv.lock":
        return LockfileFormat.UV
    content = text if text is not None else read_lockfile_text(target)
    stripped = content.lstrip()
    if stripped.startswith("{"):
        if '"lockfileVersion"' in content:
            return LockfileFormat.NPM
        raise UnsupportedLockfileError(
            f"unrecognised JSON lockfile: {target}",
            hint="supported JSON lockfiles: package-lock.json and npm-shrinkwrap.json",
            context={"path": str(target)},
        )
    if "[[package]]" in content:
        if "[metadata]" in content and "lock-version" in content:
            return LockfileFormat.POETRY
        if "requires-python" in content or 'source = { registry' in content:
            return LockfileFormat.UV
        raise UnsupportedLockfileError(
            f"unrecognised TOML lockfile: {target}",
            hint="expected poetry.lock ([metadata].lock-version) or uv.lock (version = 1)",
            context={"path": str(target)},
        )
    raise UnsupportedLockfileError(
        f"unsupported lockfile: {target}",
        hint="supported formats: package-lock.json (v2/v3), poetry.lock (1.x/2.x), uv.lock (v1)",
        context={"path": str(target)},
    )


_PARSERS: dict[LockfileFormat, LockfileParser] = {}


def register_parser(parser: LockfileParser) -> None:
    _PARSERS[parser.format] = parser


def parse_lockfile(
    path: str | Path,
    *,
    format: LockfileFormat | None = None,
    text: str | None = None,
) -> ParsedLockfile:
    """Parse one lockfile, auto-detecting the format when not supplied."""

    target = Path(path)
    content = text if text is not None else read_lockfile_text(target)
    resolved = format if format is not None else detect_format(target, content)
    parser = _PARSERS.get(resolved)
    if parser is None:
        raise UnsupportedLockfileError(
            f"no parser registered for {resolved.value}",
            context={"format": resolved.value},
        )
    return parser.parse_text(content, target)


def sort_packages(packages: list[Package]) -> tuple[Package, ...]:
    """Deterministic package ordering used by every parser."""

    return tuple(
        sorted(
            packages,
            key=lambda package: (
                package.normalized_name,
                package.version,
                package.install_path or "",
            ),
        )
    )
