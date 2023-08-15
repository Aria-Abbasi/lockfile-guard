"""License policy engine.

A package is allowed when its declared SPDX expression can be satisfied using
only allow-listed licenses. Expressions are evaluated structurally: `MIT OR
GPL-3.0-only` is allowed under a permissive policy because the consumer can
choose MIT, while `MIT AND GPL-3.0-only` is not. When the expression cannot be
satisfied the engine looks for explicitly denied or warned licenses; otherwise
the package is unclassified and the `unknown` action (allow, flag, deny)
decides what happens.

Per-package exceptions are matched by ecosystem, normalised name, optional
version, and optional declared license. Every exception requires a reason.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from ..config import LicenseException, LicensePolicyConfig
from ..errors import ConfigError
from ..models import Ecosystem, Finding, FindingKind, Package, Severity
from . import spdx

LOGGER = logging.getLogger("lockfile_guard.license")

VERDICT_ALLOW = "allow"
VERDICT_DENY = "deny"
VERDICT_WARN = "warn"
VERDICT_UNKNOWN = "unknown"

_RULE_IDS = {
    VERDICT_DENY: "license/denied",
    VERDICT_WARN: "license/warned",
    VERDICT_UNKNOWN: "license/unknown",
}


@dataclass(frozen=True, slots=True)
class LicenseEvaluation:
    """The policy decision for one package."""

    package: Package
    declared: str | None
    verdict: str
    matched: tuple[str, ...]
    reason: str
    exception: LicenseException | None = None
    policy_action: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict == VERDICT_ALLOW

    @property
    def severity(self) -> Severity:
        if self.verdict == VERDICT_DENY:
            return Severity.HIGH
        if self.verdict == VERDICT_WARN:
            return Severity.MODERATE
        if self.verdict == VERDICT_UNKNOWN:
            return Severity.HIGH if self.policy_action == "unknown=deny" else Severity.MODERATE
        return Severity.UNKNOWN

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package.to_dict(),
            "declared": self.declared,
            "verdict": self.verdict,
            "severity": self.severity.value,
            "matched": list(self.matched),
            "reason": self.reason,
            "policy_action": self.policy_action,
            "exception": self.exception.reason if self.exception is not None else None,
        }


class LicensePolicyEngine:
    """Apply an allow/deny/warn policy to parsed packages."""

    def __init__(self, policy: LicensePolicyConfig) -> None:
        self.policy = policy

    def evaluate(self, package: Package) -> LicenseEvaluation:
        declared = (package.license or "").strip() or None
        exception = self.policy.find_exception(
            package.ecosystem, package.name, package.version, declared
        )
        if exception is not None:
            return LicenseEvaluation(
                package=package,
                declared=declared,
                verdict=VERDICT_ALLOW,
                matched=(),
                reason=f"policy exception applied: {exception.reason}",
                exception=exception,
            )
        if declared is None:
            return self._unclassified(package, None, "no license declared in the lockfile")
        try:
            expression = spdx.parse_expression(declared)
        except spdx.LicenseExpressionError:
            return self._unclassified(
                package, declared, "license text is not a parsable SPDX expression"
            )
        if not spdx.is_known_expression(declared):
            return self._unclassified(
                package, declared, "license expression contains unrecognised identifiers"
            )
        matched = tuple(sorted(expression.licenses))
        if expression.satisfies(self.policy.allow):
            return LicenseEvaluation(
                package=package,
                declared=declared,
                verdict=VERDICT_ALLOW,
                matched=matched,
                reason="declared license is on the allowlist",
            )
        denied = tuple(sorted(set(matched) & self.policy.deny))
        if denied:
            return LicenseEvaluation(
                package=package,
                declared=declared,
                verdict=VERDICT_DENY,
                matched=matched,
                reason=f"deny list matches {', '.join(denied)}",
                policy_action="deny",
            )
        warned = tuple(sorted(set(matched) & self.policy.warn))
        if warned:
            return LicenseEvaluation(
                package=package,
                declared=declared,
                verdict=VERDICT_WARN,
                matched=matched,
                reason=f"warning list matches {', '.join(warned)}",
                policy_action="warn",
            )
        return self._unclassified(
            package, declared, "license is not covered by the allow, deny, or warn lists"
        )

    def _unclassified(
        self, package: Package, declared: str | None, reason: str
    ) -> LicenseEvaluation:
        action = self.policy.unknown
        verdict = {
            "allow": VERDICT_ALLOW,
            "flag": VERDICT_UNKNOWN,
            "deny": VERDICT_DENY,
        }[action]
        matched: tuple[str, ...] = ()
        if declared is not None:
            try:
                matched = tuple(sorted(spdx.parse_expression(declared).licenses))
            except spdx.LicenseExpressionError:
                matched = ()
        return LicenseEvaluation(
            package=package,
            declared=declared,
            verdict=verdict,
            matched=matched,
            reason=reason,
            policy_action=f"unknown={action}",
        )

    def evaluate_many(self, packages: Iterable[Package]) -> list[LicenseEvaluation]:
        return [self.evaluate(package) for package in packages]

    def scan(self, packages: Iterable[Package]) -> list[Finding]:
        """Return one finding per package the policy does not allow."""

        evaluations = self.evaluate_many(packages)
        return [
            self.finding_for(evaluation) for evaluation in evaluations if not evaluation.allowed
        ]

    @staticmethod
    def finding_for(evaluation: LicenseEvaluation) -> Finding:
        package = evaluation.package
        declared = evaluation.declared or "no license"
        if evaluation.verdict == VERDICT_DENY:
            title = f"Denied license: {declared}"
            message = (
                f"{package.name}@{package.version} declares {declared}, which the policy denies "
                f"({evaluation.reason})"
            )
            remediation = (
                "Replace the dependency with a permissively licensed alternative, or add a "
                "reviewed [[license.exceptions]] entry to .lockfile-guard.toml."
            )
        elif evaluation.verdict == VERDICT_WARN:
            title = f"License requires review: {declared}"
            message = (
                f"{package.name}@{package.version} declares {declared}, which is on the warning "
                f"list ({evaluation.reason})"
            )
            remediation = (
                "Confirm the license obligations are met (attribution, source disclosure) and "
                "record the decision in the policy file."
            )
        else:
            title = f"Unclassified license: {declared}"
            message = (
                f"{package.name}@{package.version} declares {declared} but the policy cannot "
                f"classify it ({evaluation.reason}); the unclassified action is "
                f"{evaluation.policy_action}"
            )
            remediation = (
                "Declare the license in an inventory file or add it to the policy allow/deny "
                "lists so the decision is explicit."
            )
        details = evaluation.to_dict()
        details.pop("package", None)
        return Finding(
            kind=FindingKind.LICENSE,
            rule_id=_RULE_IDS[evaluation.verdict],
            severity=evaluation.severity,
            package=package,
            title=title,
            message=message,
            remediation=remediation,
            details=details,
        )


@dataclass(frozen=True, slots=True)
class LicenseInventoryEntry:
    """Explicit license data for one package, from a user-supplied inventory."""

    ecosystem: Ecosystem
    name: str
    version: str | None
    license: str


def _inventory_entry(raw: Mapping[str, Any], index: int, source: str) -> LicenseInventoryEntry:
    ecosystem_raw = raw.get("ecosystem")
    if not isinstance(ecosystem_raw, str):
        raise ConfigError(
            f"license inventory entry {index} is missing 'ecosystem'",
            context={"path": source, "index": index},
        )
    try:
        ecosystem = Ecosystem.from_slug(ecosystem_raw)
    except ValueError as exc:
        raise ConfigError(
            f"license inventory entry {index} has unknown ecosystem {ecosystem_raw!r}",
            context={"path": source, "index": index},
        ) from exc
    name = raw.get("name")
    license_text = raw.get("license")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(
            f"license inventory entry {index} is missing 'name'",
            context={"path": source, "index": index},
        )
    if not isinstance(license_text, str) or not license_text.strip():
        raise ConfigError(
            f"license inventory entry {index} is missing 'license'",
            context={"path": source, "index": index},
        )
    version = raw.get("version")
    if version is not None and not isinstance(version, str):
        raise ConfigError(
            f"license inventory entry {index} has a non-string 'version'",
            context={"path": source, "index": index},
        )
    return LicenseInventoryEntry(
        ecosystem=ecosystem,
        name=name.strip(),
        version=version.strip() if isinstance(version, str) and version.strip() else None,
        license=license_text.strip(),
    )


def load_inventory(path: str | Path) -> tuple[LicenseInventoryEntry, ...]:
    """Load a JSON license inventory in either supported shape."""

    target = Path(path).expanduser()
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(
            f"cannot read license inventory: {target}",
            context={"path": str(target), "reason": str(exc)},
        ) from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"license inventory is not valid JSON: {target}: {exc.msg}",
            context={"path": str(target), "line": exc.lineno, "column": exc.colno},
        ) from exc
    if not isinstance(payload, dict):
        raise ConfigError(
            f"license inventory must be a JSON object: {target}", context={"path": str(target)}
        )
    entries: list[LicenseInventoryEntry] = []
    packages = payload.get("packages")
    if packages is not None:
        if not isinstance(packages, list):
            raise ConfigError(
                f"license inventory 'packages' must be an array: {target}",
                context={"path": str(target)},
            )
        for index, item in enumerate(packages):
            if not isinstance(item, dict):
                raise ConfigError(
                    f"license inventory entry {index} must be an object",
                    context={"path": str(target), "index": index},
                )
            entries.append(_inventory_entry(item, index, str(target)))
        return tuple(entries)
    for key, mapping in payload.items():
        try:
            ecosystem = Ecosystem.from_slug(key)
        except ValueError as exc:
            raise ConfigError(
                f"license inventory key {key!r} is not an ecosystem (pypi or npm)",
                context={"path": str(target), "key": key},
            ) from exc
        if not isinstance(mapping, dict):
            raise ConfigError(
                f"license inventory section {key!r} must map package names to licenses",
                context={"path": str(target), "key": key},
            )
        for name, license_text in mapping.items():
            if not isinstance(name, str) or not isinstance(license_text, str):
                raise ConfigError(
                    f"license inventory section {key!r} must map strings to strings",
                    context={"path": str(target), "key": key},
                )
            entries.append(
                LicenseInventoryEntry(
                    ecosystem=ecosystem,
                    name=name,
                    version=None,
                    license=license_text,
                )
            )
    return tuple(entries)


def apply_inventory(
    packages: Sequence[Package], entries: Sequence[LicenseInventoryEntry]
) -> list[Package]:
    """Return packages with inventory licenses applied.

    An entry with an explicit version wins over an entry without one; the
    inventory always wins over a license string found in the lockfile because
    it is a deliberate, reviewable declaration.
    """

    exact: dict[tuple[str, str, str], str] = {}
    generic: dict[tuple[str, str], str] = {}
    for entry in entries:
        key = (
            entry.ecosystem.normalize(entry.name),
            entry.ecosystem.slug,
        )
        if entry.version is None:
            generic[key] = entry.license
        else:
            exact[(key[0], key[1], entry.version)] = entry.license
    result: list[Package] = []
    for package in packages:
        identity = (package.normalized_name, package.ecosystem.slug)
        resolved = exact.get((identity[0], identity[1], package.version)) or generic.get(identity)
        result.append(replace(package, license=resolved) if resolved else package)
    return result
