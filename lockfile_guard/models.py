"""Domain models shared by parsers, scanners, and reporters.

Every model is immutable and hashable so results can be sorted, deduplicated,
and cached without defensive copying.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import re
from dataclasses import dataclass, field
from typing import Any

_PYPI_SEPARATORS = re.compile(r"[-_.]+")


def normalize_pypi_name(name: str) -> str:
    """Apply PEP 503 normalisation to a Python distribution name."""

    return _PYPI_SEPARATORS.sub("-", name.strip()).lower()


def normalize_npm_name(name: str) -> str:
    """Normalise an npm package name, preserving the scope prefix."""

    return name.strip().lower()


class Ecosystem(str, enum.Enum):
    """Package ecosystems understood by the parsers and the OSV client."""

    PYPI = "PyPI"
    NPM = "npm"

    @property
    def slug(self) -> str:
        return "pypi" if self is Ecosystem.PYPI else "npm"

    @classmethod
    def from_slug(cls, value: str) -> "Ecosystem":
        raw = value.strip().lower()
        if raw in {"pypi", "python", "pip", "poetry", "uv"}:
            return cls.PYPI
        if raw in {"npm", "node", "nodejs", "javascript"}:
            return cls.NPM
        raise ValueError(f"unknown ecosystem: {value!r}")

    def normalize(self, name: str) -> str:
        if self is Ecosystem.PYPI:
            return normalize_pypi_name(name)
        return normalize_npm_name(name)


@functools.total_ordering
class Severity(str, enum.Enum):
    """Finding severity with a total order independent of the string value."""

    UNKNOWN = "unknown"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    @classmethod
    def from_rank(cls, rank: int) -> "Severity":
        for severity, value in _SEVERITY_RANK.items():
            if value == rank:
                return severity
        raise ValueError(f"no severity with rank {rank}")

    @classmethod
    def parse(cls, value: str) -> "Severity":
        raw = value.strip().lower()
        aliases = {
            "none": cls.UNKNOWN,
            "info": cls.LOW,
            "informational": cls.LOW,
            "medium": cls.MODERATE,
            "moderate": cls.MODERATE,
            "important": cls.HIGH,
            "error": cls.HIGH,
        }
        if raw in aliases:
            return aliases[raw]
        try:
            return cls(raw)
        except ValueError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.UNKNOWN: 0,
    Severity.LOW: 1,
    Severity.MODERATE: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class PackageKind(str, enum.Enum):
    """Whether a package is declared directly by the project or pulled in."""

    DIRECT = "direct"
    TRANSITIVE = "transitive"


@dataclass(frozen=True, slots=True)
class Package:
    """A single resolved package occurrence in a lockfile."""

    ecosystem: Ecosystem
    name: str
    version: str
    kind: PackageKind = PackageKind.TRANSITIVE
    license: str | None = None
    integrity: str | None = None
    group: str | None = None
    extras: tuple[str, ...] = ()
    install_path: str | None = None
    source: str | None = None
    dependencies: tuple[str, ...] = ()
    occurrences: int = 1

    @property
    def normalized_name(self) -> str:
        return self.ecosystem.normalize(self.name)

    @property
    def key(self) -> str:
        """Stable identity used for caches, deduplication, and OSV queries."""

        return f"{self.ecosystem.slug}:{self.normalized_name}@{self.version}"

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"

    def with_license(self, license_text: str | None) -> "Package":
        """Return a copy carrying a resolved license string."""

        return dataclasses.replace(self, license=license_text)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ecosystem": self.ecosystem.slug,
            "name": self.name,
            "version": self.version,
            "kind": self.kind.value,
            "license": self.license,
            "integrity": self.integrity,
            "group": self.group,
            "extras": list(self.extras),
            "install_path": self.install_path,
            "source": self.source,
            "dependencies": list(self.dependencies),
            "occurrences": self.occurrences,
        }
        return payload


class FindingKind(str, enum.Enum):
    """The three classes of issue the scanner reports."""

    VULNERABILITY = "vulnerability"
    TYPOSQUAT = "typosquat"
    LICENSE = "license"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single actionable result attached to a package."""

    kind: FindingKind
    rule_id: str
    severity: Severity
    package: Package
    title: str
    message: str
    remediation: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def sort_key(self) -> tuple[Any, ...]:
        return (
            -self.severity.rank,
            self.kind.value,
            self.package.ecosystem.slug,
            self.package.normalized_name,
            self.package.version,
            self.rule_id,
        )

    @property
    def location_path(self) -> str:
        """Best-effort source location of the package declaration."""

        return self.package.install_path or self.package.name

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "kind": self.kind.value,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
            "package": self.package.to_dict(),
            "location": self.location_path,
            "details": _jsonable(self.details),
        }
        return payload


def _jsonable(value: Any) -> Any:
    """Recursively coerce mapping keys and values to JSON-safe primitives."""

    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(item) for item in value]
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Return findings in a deterministic, severity-first order."""

    return sorted(findings, key=lambda finding: finding.sort_key)
