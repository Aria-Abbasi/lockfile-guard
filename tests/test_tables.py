"""Terminal rendering must survive hostile package and advisory text."""

from __future__ import annotations

from datetime import datetime, timezone
from io import StringIO

from lockfile_guard.models import Ecosystem, Finding, FindingKind, Package, PackageKind, Severity
from lockfile_guard.report.tables import findings_table, packages_table, render_report
from lockfile_guard.scan import ScanReport
from rich.console import Console


def _hostile_report() -> ScanReport:
    package = Package(
        ecosystem=Ecosystem.PYPI,
        name="[/nope]",
        version="1.0.0[red]",
        kind=PackageKind.DIRECT,
        license="MIT[bold]",
        install_path="site-packages/[dim]",
    )
    finding = Finding(
        kind=FindingKind.LICENSE,
        rule_id="license.deny",
        severity=Severity.HIGH,
        package=package,
        title="denied [red]",
        message="license [red] is denied [/nope]",
        remediation="replace [bold]now[/bold]",
        details={},
    )
    return ScanReport(
        generated_at=datetime(2023, 8, 1, tzinfo=timezone.utc),
        lockfiles=(),
        packages=(package,),
        findings=(finding,),
        fail_on="high",
    )


def test_findings_table_escapes_markup() -> None:
    table = findings_table(_hostile_report())
    console = Console(file=StringIO(), width=120)
    console.print(table)
    output = console.file.getvalue()
    assert "[/nope]" in output


def test_packages_table_escapes_markup() -> None:
    table = packages_table(_hostile_report())
    console = Console(file=StringIO(), width=120)
    console.print(table)
    assert "1.0.0[red]" in console.file.getvalue()


def test_render_report_does_not_raise_on_markup_injection() -> None:
    stream = StringIO()
    console = Console(file=stream, width=120)
    render_report(_hostile_report(), console)
    output = stream.getvalue()
    assert "replace" in output
    assert "[/nope]" in output


def test_render_scan_detail_escapes_stored_findings() -> None:
    from lockfile_guard.report.tables import render_scan_detail

    scan = {
        "id": 1,
        "started_at": "2023-08-01T00:00:00Z",
        "packages": 1,
        "findings": [
            {
                "severity": "high",
                "rule_id": "license[/nope]",
                "package": "evil[/nope]",
                "version": "1.0[red]",
                "message": "denied [bold]",
            }
        ],
        "exit_code": 1,
    }
    stream = StringIO()
    render_scan_detail(scan, Console(file=stream, width=120))
    output = stream.getvalue()
    assert "license[/nope]" in output
    assert "denied [bold]" in output


def test_render_report_escapes_warnings_and_degraded_errors() -> None:
    report = _hostile_report()
    report.warnings = ("parser saw [/evil] text",)
    report.degraded = True
    report.degraded_errors = ("network [red] down",)
    stream = StringIO()
    render_report(report, Console(file=stream, width=120))
    output = stream.getvalue()
    assert "[/evil]" in output
    assert "network [red] down" in output
