"""SARIF 2.1.0 export validity and content."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from lockfile_guard.config import default_config
from lockfile_guard.models import Ecosystem, Package, PackageKind
from lockfile_guard.report.sarif import build_sarif, render_sarif, validate_sarif
from lockfile_guard.scan import ScanReport
from lockfile_guard.scanners.license_policy import LicensePolicyEngine


@pytest.fixture
def report() -> ScanReport:
    package = Package(
        ecosystem=Ecosystem.PYPI,
        name="copyleft-lib",
        version="2.0.0",
        kind=PackageKind.DIRECT,
        license="GPL-3.0",
    )
    findings = LicensePolicyEngine(default_config().license).scan([package])
    return ScanReport(
        generated_at=datetime(2023, 8, 1, tzinfo=timezone.utc),
        lockfiles=(),
        packages=(package,),
        findings=tuple(findings),
        fail_on="high",
    )


def test_sarif_passes_internal_validator(report: ScanReport) -> None:
    payload = build_sarif(report)
    assert payload["version"] == "2.1.0"
    assert "sarif-2.1.0" in payload["$schema"]
    assert validate_sarif(payload) == []


def test_sarif_contains_rule_and_result(report: ScanReport) -> None:
    payload = build_sarif(report)
    run = payload["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]
    assert len(rules) == 1
    assert rules[0]["id"] == report.findings[0].rule_id
    assert len(results) == 1
    assert results[0]["ruleId"] == report.findings[0].rule_id
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_output_is_deterministic(report: ScanReport) -> None:
    import json

    first = build_sarif(report)
    second = build_sarif(report)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["runs"][0]["results"][0]["ruleId"] == report.findings[0].rule_id


def test_sarif_render_is_valid_json(report: ScanReport) -> None:
    import json

    text = render_sarif(report)
    parsed = json.loads(text)
    assert parsed["version"] == "2.1.0"
    assert validate_sarif(parsed) == []


def test_empty_report_is_still_valid() -> None:
    report = ScanReport(
        generated_at=datetime(2023, 8, 1, tzinfo=timezone.utc),
        lockfiles=(),
        packages=(),
        findings=(),
        fail_on="high",
    )
    payload = build_sarif(report)
    assert validate_sarif(payload) == []
    assert payload["runs"][0]["results"] == []
