"""SARIF 2.1.0 output for GitHub code scanning and compatible viewers.

Every distinct rule id becomes one `reportingDescriptor`, and every finding
becomes one `result` whose level follows the severity mapping
critical/high -> error, moderate -> warning, low/unknown -> note. Results carry
a stable partial fingerprint derived from the rule, package, and version so a
viewer can match a finding across runs even when line numbers change.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Mapping

from .. import __version__
from ..models import Finding, FindingKind, Severity
from ..scan import ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/Aria-Abbasi/lockfile-guard"
HELP_URI = f"{INFORMATION_URI}#exit-codes"

LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MODERATE: "warning",
    Severity.LOW: "note",
    Severity.UNKNOWN: "note",
}
VALID_LEVELS = frozenset({"none", "note", "warning", "error"})

_RULE_DESCRIPTIONS = {
    FindingKind.VULNERABILITY: "A dependency version is listed in an OSV advisory.",
    FindingKind.TYPOSQUAT: "A dependency name closely resembles a widely used package.",
    FindingKind.LICENSE: "A dependency license violates the configured policy.",
}
_RULE_TAGS = {
    FindingKind.VULNERABILITY: ["security", "dependency"],
    FindingKind.TYPOSQUAT: ["security", "supply-chain"],
    FindingKind.LICENSE: ["compliance", "license"],
}


def _rule_descriptor(rule_id: str, finding: Finding) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id.replace("/", "-").replace(".", "-"),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": _RULE_DESCRIPTIONS[finding.kind]},
        "defaultConfiguration": {"level": LEVELS[finding.severity]},
        "helpUri": HELP_URI,
        "properties": {
            "kind": finding.kind.value,
            "tags": _RULE_TAGS[finding.kind],
        },
    }


def _package_paths(report: ScanReport) -> dict[str, str]:
    """Map each package key to the lockfile it was parsed from."""

    mapping: dict[str, str] = {}
    for lockfile in report.lockfiles:
        for package in lockfile.packages:
            mapping.setdefault(package.key, lockfile.path.as_posix())
    return mapping


def _fingerprint(finding: Finding) -> str:
    digest = hashlib.sha256(
        f"{finding.rule_id}|{finding.package.key}".encode("utf-8")
    ).hexdigest()
    return digest[:32]


def build_sarif(report: ScanReport) -> dict[str, Any]:
    """Build a SARIF log for a scan report."""

    rules: dict[str, dict[str, Any]] = {}
    rule_index: dict[str, int] = {}
    for finding in report.findings:
        if finding.rule_id in rules:
            continue
        rule_index[finding.rule_id] = len(rules)
        rules[finding.rule_id] = _rule_descriptor(finding.rule_id, finding)

    package_paths = _package_paths(report)
    fallback_uri = report.lockfiles[0].path.as_posix() if report.lockfiles else "lockfile"
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        properties: dict[str, Any] = {
            "kind": finding.kind.value,
            "ecosystem": finding.package.ecosystem.slug,
            "package": finding.package.name,
            "version": finding.package.version,
            "severity": finding.severity.value,
        }
        for key in ("fixed_versions", "similar_to", "distance", "declared", "cvss_score"):
            if key in finding.details:
                properties[key] = finding.details[key]
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index[finding.rule_id],
            "level": LEVELS[finding.severity],
            "message": {"text": finding.message},
            "partialFingerprints": {"lockfileGuard/v1": _fingerprint(finding)},
            "properties": properties,
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": package_paths.get(finding.package.key, fallback_uri)
                        },
                        "region": {"startLine": 1, "startColumn": 1},
                    },
                    "logicalLocations": [
                        {
                            "fullyQualifiedName": finding.package.key,
                            "kind": "package",
                        }
                    ],
                }
            ],
        }
        if finding.remediation:
            result["fixes"] = [
                {
                    "description": {"text": finding.remediation},
                }
            ]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockfile-guard",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "semanticVersion": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not report.degraded,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": error}}
                            for error in report.degraded_errors
                        ],
                    }
                ],
                "properties": {
                    "failOn": report.fail_on,
                    "exitCode": report.exit_code(),
                    "packages": len(report.packages),
                    "lockfiles": [lockfile.path.as_posix() for lockfile in report.lockfiles],
                },
            }
        ],
    }


def render_sarif(report: ScanReport, *, indent: int = 2) -> str:
    """Serialise the SARIF log, validating it first."""

    payload = build_sarif(report)
    problems = validate_sarif(payload)
    if problems:
        raise ValueError("generated SARIF is invalid: " + "; ".join(problems))
    return json.dumps(payload, indent=indent, ensure_ascii=False) + "\n"


def validate_sarif(payload: Mapping[str, Any]) -> list[str]:
    """Structurally validate a SARIF log, returning a list of problems."""

    problems: list[str] = []
    if not isinstance(payload, Mapping):
        return ["document must be an object"]
    if payload.get("version") != SARIF_VERSION:
        problems.append(f"version must be {SARIF_VERSION!r}")
    if not isinstance(payload.get("$schema"), str) or not payload["$schema"]:
        problems.append("missing $schema")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        problems.append("runs must be a non-empty array")
        return problems
    for index, run in enumerate(runs):
        if not isinstance(run, Mapping):
            problems.append(f"runs[{index}] must be an object")
            continue
        driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), Mapping) else None
        if not isinstance(driver, Mapping):
            problems.append(f"runs[{index}].tool.driver is required")
            continue
        for field_name in ("name", "version", "informationUri"):
            if not isinstance(driver.get(field_name), str) or not driver[field_name]:
                problems.append(f"runs[{index}].tool.driver.{field_name} is required")
        rules = driver.get("rules")
        if not isinstance(rules, list):
            problems.append(f"runs[{index}].tool.driver.rules must be an array")
            rules = []
        rule_ids = set()
        for rule in rules:
            if not isinstance(rule, Mapping):
                problems.append(f"runs[{index}].tool.driver.rules entries must be objects")
                continue
            rule_id = rule.get("id")
            if not isinstance(rule_id, str) or not rule_id:
                problems.append(f"runs[{index}].tool.driver.rules entry missing id")
                continue
            if rule_id in rule_ids:
                problems.append(f"duplicate rule id {rule_id!r}")
            rule_ids.add(rule_id)
            level = (rule.get("defaultConfiguration") or {}).get("level")
            if level not in VALID_LEVELS:
                problems.append(f"rule {rule_id!r} has invalid default level {level!r}")
        results = run.get("results")
        if not isinstance(results, list):
            problems.append(f"runs[{index}].results must be an array")
            continue
        for position, result in enumerate(results):
            if not isinstance(result, Mapping):
                problems.append(f"runs[{index}].results[{position}] must be an object")
                continue
            rule_id = result.get("ruleId")
            if rule_id not in rule_ids:
                problems.append(f"runs[{index}].results[{position}] references unknown rule {rule_id!r}")
            if result.get("level") not in VALID_LEVELS:
                problems.append(f"runs[{index}].results[{position}] has invalid level")
            message = result.get("message")
            if not isinstance(message, Mapping) or not isinstance(message.get("text"), str):
                problems.append(f"runs[{index}].results[{position}] is missing message.text")
            locations = result.get("locations")
            if not isinstance(locations, list) or not locations:
                problems.append(f"runs[{index}].results[{position}] is missing locations")
    return problems


def rule_ids(findings: Iterable[Finding]) -> list[str]:
    """Return the sorted unique rule ids referenced by findings."""

    return sorted({finding.rule_id for finding in findings})
