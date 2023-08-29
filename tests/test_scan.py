"""Scan orchestration: ignore rules and suppression accounting."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path

from lockfile_guard.config import IgnoreEntry, default_config
from lockfile_guard.models import Ecosystem, Package
from lockfile_guard.scan import ScanOptions, run_scan
from lockfile_guard.scanners.license_policy import LicensePolicyEngine


def _gpl_lockfile(tmp_path: Path) -> Path:
    source = Path(__file__).parent / "fixtures" / "npm" / "package-lock.v3.json"
    data = json.loads(source.read_text())
    for path, entry in data.get("packages", {}).items():
        if path and entry.get("license"):
            entry["license"] = "GPL-3.0-only"
    target = tmp_path / "package-lock.json"
    target.write_text(json.dumps(data))
    return target


def test_ignore_suppresses_license_findings(tmp_path: Path) -> None:
    package = Package(ecosystem=Ecosystem.PYPI, name="x", version="1.0", license="GPL-3.0")
    rule_id = LicensePolicyEngine(default_config().license).scan([package])[0].rule_id
    config = replace(
        default_config(),
        ignore=(IgnoreEntry(rule_id=rule_id, reason="approved for this service"),),
    )
    options = ScanOptions(
        lockfiles=(_gpl_lockfile(tmp_path),),
        config=config,
        skip_vulns=True,
        skip_typosquat=True,
    )
    report = asyncio.run(run_scan(options))
    assert report.findings == ()
    assert any(item["rule_id"] == rule_id for item in report.suppressed)
