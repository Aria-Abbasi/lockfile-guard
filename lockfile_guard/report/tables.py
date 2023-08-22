"""Rich terminal rendering for scans, history, and corpus metadata."""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import Ecosystem, Finding, Severity
from ..scan import ScanReport
from ..scanners.corpus import Corpus

SEVERITY_STYLES: dict[str, str] = {
    "critical": "bold white on red",
    "high": "bold red",
    "moderate": "yellow",
    "low": "cyan",
    "unknown": "dim",
}
KIND_LABELS: dict[str, str] = {
    "vulnerability": "vulnerability",
    "typosquat": "typosquat",
    "license": "license",
}


def _severity_cell(severity: Severity) -> Text:
    return Text(severity.value.upper(), style=SEVERITY_STYLES.get(severity.value, ""))


def summary_panel(report: ScanReport) -> Panel:
    """A compact counts panel shown above the findings table."""

    counts = report.counts()
    lines: list[str] = []
    lines.append(
        f"[bold]{counts['total']}[/bold] finding(s) across "
        f"[bold]{len(report.packages)}[/bold] package(s) from "
        f"[bold]{len(report.lockfiles)}[/bold] lockfile(s)"
    )
    severity_line = (
        f"critical {counts['critical']}  high {counts['high']}  "
        f"moderate {counts['moderate']}  low {counts['low']}  unknown {counts['unknown']}"
    )
    lines.append(severity_line)
    if report.findings:
        worst = report.max_severity()
        if worst is not None:
            lines.append(f"worst severity: {worst.value}")
    if report.degraded:
        lines.append("[yellow]vulnerability data incomplete (network degraded)[/yellow]")
    if report.suppressed:
        lines.append(f"{len(report.suppressed)} advisory(ies) suppressed by policy")
    return Panel(
        "\n".join(lines),
        title="lockfile-guard",
        subtitle=f"fail-on: {report.fail_on}",
        border_style="blue",
        expand=False,
    )


def findings_table(report: ScanReport) -> Table:
    """The main findings table."""

    table = Table(
        title=None,
        box=box.SIMPLE_HEAVY,
        header_style="bold",
        expand=False,
        pad_edge=False,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("Package", no_wrap=True)
    table.add_column("Version", no_wrap=True)
    table.add_column("Detail", overflow="fold")
    for finding in report.findings:
        table.add_row(
            _severity_cell(finding.severity),
            KIND_LABELS.get(finding.kind.value, finding.kind.value),
            f"{escape(finding.package.name)} [dim]({escape(finding.package.ecosystem.slug)})[/dim]",
            escape(finding.package.version),
            escape(finding.message),
        )
    return table


def packages_table(report: ScanReport, *, limit: int = 25) -> Table:
    """A small table of parsed packages, used by `--show-packages` style output."""

    table = Table(box=box.SIMPLE, header_style="bold")
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Package", no_wrap=True)
    table.add_column("Version", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("License", no_wrap=True)
    for package in report.packages[:limit]:
        table.add_row(
            escape(package.ecosystem.slug),
            escape(package.name),
            escape(package.version),
            escape(package.kind.value),
            escape(package.license or "-"),
        )
    return table


def render_report(report: ScanReport, console: Console | None = None) -> None:
    """Print the full human-readable report."""

    target = console or Console()
    if report.warnings:
        target.print(f"[yellow]{len(report.warnings)} parser warning(s)[/yellow]")
        for warning in report.warnings:
            target.print(f"  [dim]{escape(warning)}[/dim]")
    target.print(summary_panel(report))
    if report.findings:
        target.print(findings_table(report))
        for finding in report.findings:
            if finding.remediation:
                target.print(
                    f"  [dim]{escape(finding.rule_id)}:[/dim] {escape(finding.remediation)}",
                    highlight=False,
                )
    else:
        target.print("[green]No vulnerabilities, typosquats, or license violations found.[/green]")
    if report.degraded:
        target.print("[yellow]Degraded:[/yellow] vulnerability results are incomplete.")
        for error in report.degraded_errors:
            target.print(f"  [dim]{escape(error)}[/dim]")
    target.print(
        f"[dim]scanned {len(report.packages)} packages from "
        f"{len(report.lockfiles)} lockfile(s); exit code {report.exit_code()}[/dim]"
    )


def history_table(scans: Sequence[Mapping[str, Any]]) -> Table:
    """Recent scans recorded in the history database."""

    table = Table(box=box.SIMPLE_HEAVY, header_style="bold")
    table.add_column("ID", justify="right", no_wrap=True)
    table.add_column("Started", no_wrap=True)
    table.add_column("Packages", justify="right")
    table.add_column("Findings", justify="right")
    table.add_column("Worst", no_wrap=True)
    table.add_column("Exit", justify="right")
    for scan in scans:
        worst = _worst_severity(scan)
        table.add_row(
            str(scan.get("id", "")),
            str(scan.get("started_at", ""))[:19],
            str(scan.get("packages", 0)),
            str(scan.get("findings", 0)),
            worst,
            str(scan.get("exit_code", 0)),
        )
    return table


def _worst_severity(scan: Mapping[str, Any]) -> str:
    for severity in ("critical", "high", "moderate", "low", "unknown"):
        if int(scan.get(severity, 0) or 0) > 0:
            return severity
    return "-"


def render_history(scans: Sequence[Mapping[str, Any]], console: Console | None = None) -> None:
    """Print the scan history table or an empty-state message."""

    target = console or Console()
    if not scans:
        target.print("[dim]No scans recorded yet. Run 'lockfile-guard scan --save-history'.[/dim]")
        return
    target.print(history_table(scans))


def render_scan_detail(scan: Mapping[str, Any], console: Console | None = None) -> None:
    """Print one stored scan and its findings."""

    target = console or Console()
    target.print(
        Panel(
            f"scan {escape(str(scan.get('id')))} at {escape(str(scan.get('started_at')))}\n"
            f"packages: {escape(str(scan.get('packages')))}  "
            f"findings: {escape(str(scan.get('findings')))}  "
            f"exit: {escape(str(scan.get('exit_code')))}",
            title="stored scan",
            border_style="blue",
            expand=False,
        )
    )
    findings = scan.get("findings") or []
    if not findings:
        target.print("[green]This scan recorded no findings.[/green]")
        return
    table = Table(box=box.SIMPLE_HEAVY, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Package", no_wrap=True)
    table.add_column("Message", overflow="fold")
    for finding in findings:
        table.add_row(
            escape(str(finding.get("severity", "")).upper()),
            escape(str(finding.get("rule_id", ""))),
            escape(f"{finding.get('package')}@{finding.get('version')}"),
            escape(str(finding.get("message", ""))),
        )
    target.print(table)


def corpus_table(corpora: Mapping[Ecosystem, Corpus]) -> Table:
    """Corpus provenance and size for `lockfile-guard corpus`."""

    table = Table(box=box.SIMPLE_HEAVY, header_style="bold")
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Entries", justify="right")
    table.add_column("Aliases", justify="right")
    table.add_column("Known scopes", justify="right")
    table.add_column("Curation date", no_wrap=True)
    for ecosystem in (Ecosystem.PYPI, Ecosystem.NPM):
        corpus = corpora.get(ecosystem)
        if corpus is None:
            continue
        table.add_row(
            corpus.ecosystem.slug,
            str(corpus.count),
            str(len(corpus.aliases)),
            str(len(corpus.known_scopes)),
            corpus.generated or "-",
        )
    return table


def render_corpus(corpora: Mapping[Ecosystem, Corpus], console: Console | None = None) -> None:
    """Print corpus statistics followed by each provenance note."""

    target = console or Console()
    target.print(corpus_table(corpora))
    for ecosystem in (Ecosystem.PYPI, Ecosystem.NPM):
        corpus = corpora.get(ecosystem)
        if corpus is None:
            continue
        target.print(f"[bold]{escape(corpus.ecosystem.slug)}[/bold] [{corpus.count} entries]")
        target.print(f"  provenance: {escape(corpus.provenance)}")
        if corpus.path:
            target.print(f"  file: {escape(corpus.path)}")


def finding_rows(findings: Iterable[Finding]) -> list[tuple[str, str, str, str]]:
    """Flatten findings for tests that assert on table content."""

    return [
        (finding.severity.value, finding.kind.value, finding.package.name, finding.rule_id)
        for finding in findings
    ]
