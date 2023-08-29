"""License policy engine: allow, deny, warn, unknown, and exceptions."""

from __future__ import annotations

from dataclasses import replace

import pytest
from lockfile_guard.config import default_config
from lockfile_guard.models import FindingKind, Severity
from lockfile_guard.scanners.license_policy import LicensePolicyEngine


@pytest.fixture(scope="module")
def engine() -> LicensePolicyEngine:
    return LicensePolicyEngine(default_config().license)


def _pkg(make_package, license_text):
    return make_package("example", "1.0.0", license=license_text)


def test_permissive_license_is_allowed(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "MIT"))
    assert evaluation.allowed
    assert evaluation.verdict == "allow"
    assert evaluation.severity is Severity.UNKNOWN
    assert engine.scan([_pkg(make_package, "MIT")]) == []


def test_gpl3_is_denied_with_high_severity(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "GPL-3.0"))
    assert not evaluation.allowed
    assert evaluation.verdict == "deny"
    assert evaluation.severity is Severity.HIGH
    assert "GPL-3.0-only" in evaluation.matched


def test_agpl_is_denied(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "AGPL-3.0-only"))
    assert evaluation.verdict == "deny"
    assert evaluation.policy_action == "deny"


def test_lgpl_is_warned(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "LGPL-3.0-only"))
    assert evaluation.policy_action == "warn"
    assert evaluation.verdict == "warn"
    assert evaluation.severity is Severity.MODERATE


def test_unknown_license_is_flagged(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "WTFPL"))
    assert not evaluation.allowed
    assert evaluation.policy_action == "unknown=flag"
    assert evaluation.severity is Severity.MODERATE


def test_missing_license_is_flagged(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, None))
    assert evaluation.verdict == "unknown"
    assert "no license" in evaluation.reason.lower()


def test_dual_license_is_allowed_if_one_side_is_permissive(engine, make_package) -> None:
    evaluation = engine.evaluate(_pkg(make_package, "Apache-2.0 OR MIT"))
    assert evaluation.allowed
    assert set(evaluation.matched) == {"Apache-2.0", "MIT"}


def test_exception_overrides_deny(make_package) -> None:
    config = default_config()
    from lockfile_guard.config import LicenseException

    exception = LicenseException(package="gplpkg", reason="legal approved")
    policy = replace(config.license, exceptions=(exception,))
    engine = LicensePolicyEngine(policy)
    package = make_package("gplpkg", "1.0.0", license="GPL-3.0")
    evaluation = engine.evaluate(package)
    assert evaluation.allowed
    assert evaluation.exception is exception
    assert engine.scan([package]) == []


def test_scan_emits_license_findings(engine, make_package) -> None:
    findings = engine.scan([_pkg(make_package, "GPL-3.0")])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.kind is FindingKind.LICENSE
    assert finding.severity is Severity.HIGH
    assert finding.rule_id
    assert "GPL" in finding.message
