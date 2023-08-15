"""Scan orchestration: parse lockfiles, run scanners, aggregate findings.

`run_scan` is the single entry point used by the CLI and by integration tests.
It is deliberately free of presentation logic: it returns a :class:`ScanReport`
that reporters can render as a table, JSON, or SARIF.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .cache import DiskCache
from .config import ScanConfig
from .errors import LockfileGuardError
from .models import Finding, FindingKind, Package, PackageKind, Severity, sort_findings
from .parsers import ParsedLockfile, parse_lockfile
from .scanners import corpus as corpus_module
from .scanners import license_policy, osv_client, typosquat

LOGGER = logging.getLogger("lockfile_guard.scan")

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_DEGRADED = 4

FAIL_ON_VALUES = ("none", "unknown", "low", "moderate", "high", "critical")
FAIL_ON_THRESHOLD: dict[str, int] = {
    "unknown": Severity.UNKNOWN.rank,
    "low": Severity.LOW.rank,
    "moderate": Severity.MODERATE.rank,
    "high": Severity.HIGH.rank,
    "critical": Severity.CRITICAL.rank,
}
_VERSION_SPLIT = re.compile(r"[._+-]")


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Everything the scan engine needs, already resolved from CLI and env."""

    lockfiles: tuple[Path, ...]
    config: ScanConfig = field(default_factory=ScanConfig)
    cache_dir: Path | None = None
    cache_ttl: float = 86_400.0
    cache_enabled: bool = True
    osv_url: str = osv_client.DEFAULT_OSV_URL
    chunk_size: int = 250
    max_retries: int = 4
    timeout: float = 20.0
    concurrency: int = 4
    fail_on: str = "high"
    min_severity: Severity | None = None
    skip_vulns: bool = False
    skip_typosquat: bool = False
    skip_license: bool = False
    offline: bool = False
    license_inventory: Path | None = None


@dataclass(slots=True)
class ScanReport:
    """The complete result of one scan."""

    generated_at: datetime
    lockfiles: tuple[ParsedLockfile, ...]
    packages: tuple[Package, ...]
    findings: tuple[Finding, ...]
    warnings: tuple[str, ...] = ()
    degraded: bool = False
    degraded_errors: tuple[str, ...] = ()
    osv: osv_client.OsvQueryResult | None = None
    license_evaluations: tuple[license_policy.LicenseEvaluation, ...] = ()
    suppressed: tuple[dict[str, str], ...] = ()
    fail_on: str = "high"
    tool_version: str = __version__

    def counts(self) -> dict[str, int]:
        counts = {
            "critical": 0,
            "high": 0,
            "moderate": 0,
            "low": 0,
            "unknown": 0,
            "vulnerability": 0,
            "typosquat": 0,
            "license": 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] += 1
            counts[finding.kind.value] += 1
        counts["total"] = len(self.findings)
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(finding.severity for finding in self.findings)

    @property
    def policy_violations(self) -> int:
        return len(self.findings)

    def exit_code(self) -> int:
        if self.degraded:
            return EXIT_DEGRADED
        threshold = FAIL_ON_THRESHOLD.get(self.fail_on)
        if threshold is None:
            return EXIT_OK
        for finding in self.findings:
            if finding.severity.rank >= threshold:
                return EXIT_FINDINGS
        return EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "tool": {"name": "lockfile-guard", "version": self.tool_version},
            "generated_at": self.generated_at.isoformat().replace("+00:00", "Z"),
            "fail_on": self.fail_on,
            "exit_code": self.exit_code(),
            "degraded": self.degraded,
            "degraded_errors": list(self.degraded_errors),
            "warnings": list(self.warnings),
            "summary": self.counts(),
            "lockfiles": [lockfile.to_dict() for lockfile in self.lockfiles],
            "packages": [package.to_dict() for package in self.packages],
            "findings": [finding.to_dict() for finding in self.findings],
            "license_evaluations": [
                evaluation.to_dict() for evaluation in self.license_evaluations
            ],
            "suppressed": list(self.suppressed),
            "osv": self.osv.to_dict() if self.osv is not None else None,
        }


def _merge_packages(
    lockfiles: Sequence[ParsedLockfile],
) -> list[Package]:
    merged: dict[str, Package] = {}
    for lockfile in lockfiles:
        for package in lockfile.packages:
            existing = merged.get(package.key)
            if existing is None:
                merged[package.key] = package
                continue
            merged[package.key] = Package(
                ecosystem=existing.ecosystem,
                name=existing.name,
                version=existing.version,
                kind=(
                    PackageKind.DIRECT
                    if PackageKind.DIRECT in {existing.kind, package.kind}
                    else existing.kind
                ),
                license=existing.license or package.license,
                integrity=existing.integrity or package.integrity,
                group=existing.group or package.group,
                extras=tuple(sorted(set(existing.extras) | set(package.extras))),
                install_path=existing.install_path or package.install_path,
                source=existing.source or package.source,
                dependencies=tuple(sorted(set(existing.dependencies) | set(package.dependencies))),
                occurrences=existing.occurrences + package.occurrences,
            )
    return [merged[key] for key in sorted(merged)]


def _version_key(value: str) -> tuple[tuple[int, int, str], ...]:
    parts: list[tuple[int, int, str]] = []
    for part in _VERSION_SPLIT.split(value):
        if not part:
            continue
        if part.isdigit():
            parts.append((0, int(part), ""))
        else:
            parts.append((1, 0, part))
    return tuple(parts)


def _upgrade_hint(package: Package, advisory: osv_client.OsvVulnerability) -> str:
    if not advisory.fixed_versions:
        return (
            "No fixed release is published yet; pin a mitigated version, remove the dependency, "
            "or add a reviewed [[ignore]] entry with a reason."
        )
    current = _version_key(package.version)
    newer = [
        version for version in advisory.fixed_versions if _version_key(version) >= current
    ]
    target = min(newer, key=_version_key) if newer else advisory.fixed_versions[0]
    return f"Upgrade to {target} or later, then regenerate the lockfile."


def _vulnerability_finding(
    package: Package, advisory: osv_client.OsvVulnerability
) -> Finding:
    summary = advisory.summary if len(advisory.summary) <= 160 else advisory.summary[:157] + "..."
    fixed = f" Fixed in: {', '.join(advisory.fixed_versions)}." if advisory.fixed_versions else ""
    return Finding(
        kind=FindingKind.VULNERABILITY,
        rule_id=advisory.rule_id,
        severity=advisory.severity,
        package=package,
        title=f"{advisory.id}: {summary}",
        message=(
            f"{package.name}@{package.version} is affected by {advisory.id} "
            f"({advisory.severity.value}).{fixed}"
        ),
        remediation=_upgrade_hint(package, advisory),
        details=advisory.to_dict(),
    )


async def run_scan(
    options: ScanOptions,
    *,
    transport: osv_client.Transport | None = None,
    cache: DiskCache | None = None,
    clock: Callable[[], datetime] | None = None,
    corpora: Mapping[Any, corpus_module.Corpus] | None = None,
) -> ScanReport:
    """Parse, scan, and aggregate. Network access is opt-in via the OSV client."""

    warnings: list[str] = []
    lockfiles: list[ParsedLockfile] = []
    for path in options.lockfiles:
        parsed = parse_lockfile(path)
        lockfiles.append(parsed)
        for warning in parsed.warnings:
            warnings.append(f"{path.name}: {warning}")
    if not lockfiles:
        raise LockfileGuardError(
            "no lockfiles to scan",
            hint="pass --lockfile PATH or run the command in a project directory",
        )

    packages = _merge_packages(lockfiles)
    findings: list[Finding] = []
    evaluations: tuple[license_policy.LicenseEvaluation, ...] = ()
    suppressed: list[dict[str, str]] = []

    if not options.skip_license:
        if options.license_inventory is not None:
            inventory = license_policy.load_inventory(options.license_inventory)
            packages = license_policy.apply_inventory(packages, inventory)
        engine = license_policy.LicensePolicyEngine(options.config.license)
        evaluations = tuple(engine.evaluate_many(packages))
        findings.extend(
            engine.finding_for(evaluation)
            for evaluation in evaluations
            if not evaluation.allowed
        )

    if not options.skip_typosquat and options.config.typosquat.enabled:
        loaded = dict(corpora) if corpora is not None else corpus_module.load_corpora()
        scanner = typosquat.TyposquatScanner(
            loaded,
            max_distance=options.config.typosquat.max_distance,
            min_similarity=options.config.typosquat.min_similarity,
            min_name_length=options.config.typosquat.min_name_length,
        )
        findings.extend(scanner.scan(packages))

    osv_result: osv_client.OsvQueryResult | None = None
    degraded = False
    degraded_errors: list[str] = []
    if not options.skip_vulns:
        cache_dir = options.cache_dir
        if cache_dir is None and options.config.cache.dir:
            cache_dir = Path(options.config.cache.dir).expanduser()
        ttl = (
            options.config.cache.ttl_seconds
            if options.config.cache.ttl_seconds is not None
            else options.cache_ttl
        )
        cache_enabled = (
            options.config.cache.enabled
            if options.config.cache.enabled is not None
            else options.cache_enabled
        )
        disk_cache = cache
        if disk_cache is None and cache_enabled and cache_dir is not None:
            disk_cache = DiskCache(cache_dir, ttl_seconds=ttl)
        client = osv_client.OsvClient(
            transport=transport,
            cache=disk_cache,
            url=options.osv_url,
            chunk_size=options.chunk_size,
            max_retries=options.max_retries,
            timeout=options.timeout,
            concurrency=options.concurrency,
            offline=options.offline,
        )
        osv_result = await client.scan(packages, min_severity=options.min_severity)
        ignored = {entry.rule_id: entry.reason for entry in options.config.ignore}
        for package in packages:
            for advisory in osv_result.for_package(package):
                identifiers = {advisory.id, *advisory.aliases}
                matched = identifiers & set(ignored)
                if matched:
                    suppressed.append(
                        {
                            "rule_id": sorted(matched)[0],
                            "package": package.label,
                            "reason": ignored[sorted(matched)[0]],
                        }
                    )
                    continue
                findings.append(_vulnerability_finding(package, advisory))
        degraded = osv_result.degraded
        degraded_errors.extend(osv_result.errors)

    ignored_ids = {entry.rule_id: entry.reason for entry in options.config.ignore}
    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id in ignored_ids:
            suppressed.append(
                {
                    "rule_id": finding.rule_id,
                    "package": finding.package.label,
                    "reason": ignored_ids[finding.rule_id],
                }
            )
            continue
        kept.append(finding)
    ordered = tuple(sort_findings(kept))
    generated_at = (clock or (lambda: datetime.now(timezone.utc)))()
    return ScanReport(
        generated_at=generated_at,
        lockfiles=tuple(lockfiles),
        packages=tuple(packages),
        findings=ordered,
        warnings=tuple(warnings),
        degraded=degraded,
        degraded_errors=tuple(degraded_errors),
        osv=osv_result,
        license_evaluations=evaluations,
        suppressed=tuple(suppressed),
        fail_on=options.fail_on,
    )
