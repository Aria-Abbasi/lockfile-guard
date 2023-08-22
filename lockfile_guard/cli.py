"""Typer command line application.

Exit codes are part of the public interface:

* `0` - no finding at or above the `--fail-on` threshold
* `1` - at least one finding at or above the threshold
* `2` - usage error, unsupported or malformed lockfile, refused overwrite
* `3` - invalid policy file
* `4` - vulnerability data degraded (OSV unreachable or cache-only miss)
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape

from . import __version__
from .config import CONFIG_FILENAME, ScanConfig, load_config, render_default_config
from .errors import ConfigError, LockfileGuardError
from .logging_config import configure_logging
from .models import Ecosystem, Severity
from .report import json_report, sarif, tables
from .scan import FAIL_ON_VALUES, ScanOptions, run_scan
from .scanners import corpus as corpus_module
from .settings import Settings
from .store import ScanStore

DISCOVERY_NAMES = ("package-lock.json", "poetry.lock", "uv.lock")
DISCOVERY_EXCLUDED = {
    ".git",
    ".hg",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".tox",
}
FORMAT_VALUES = ("table", "json", "sarif")

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "Static lockfile scanner for known vulnerabilities (OSV), license policy, "
        "and typosquatting. Supports package-lock.json v2/v3, poetry.lock, and uv.lock."
    ),
)


def _console() -> Console:
    return Console()


def _error_console() -> Console:
    return Console(stderr=True)


def _fail(message: str, *, code: int, hint: str | None = None) -> None:
    console = _error_console()
    console.print(f"[bold red]error:[/bold red] {escape(message)}")
    if hint:
        console.print(f"[dim]hint: {escape(hint)}[/dim]")
    raise typer.Exit(code)


@app.callback(invoke_without_command=True)
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Print the version and exit.",
        is_eager=True,
    ),
) -> None:
    """Global options."""

    if version:
        typer.echo(f"lockfile-guard {__version__}")
        raise typer.Exit(0)


def discover_lockfiles(root: Path) -> list[Path]:
    """Find canonical lockfile names at the root and one level below."""

    found: dict[Path, None] = {}
    for name in DISCOVERY_NAMES:
        candidate = root / name
        if candidate.is_file():
            found[candidate.resolve()] = None
    try:
        children = sorted(root.iterdir())
    except OSError:
        children = []
    for child in children:
        if not child.is_dir() or child.name.startswith(".") or child.name in DISCOVERY_EXCLUDED:
            continue
        for name in DISCOVERY_NAMES:
            candidate = child / name
            if candidate.is_file():
                found[candidate.resolve()] = None
    return sorted(found)


def _resolve_fail_on(cli_value: str | None, config: ScanConfig, settings: Settings) -> str:
    if cli_value is not None:
        return cli_value.strip().lower()
    if config.source is not None:
        return config.fail_on
    return settings.fail_on


@app.command()
def scan(
    lockfile: Optional[List[Path]] = typer.Option(
        None,
        "--lockfile",
        "-l",
        help="Lockfile to scan. Repeatable; defaults to discovery in the working directory.",
    ),
    output_format: Optional[str] = typer.Option(
        None, "--format", "-f", help="Output format: table, json, or sarif."
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write the report to a file instead of stdout."
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Minimum severity that exits non-zero: none, unknown, low, moderate, high, critical.",
    ),
    config_path: Optional[Path] = typer.Option(
        None, "--config", "-c", help="Policy file to use instead of ./.lockfile-guard.toml."
    ),
    min_severity: Optional[str] = typer.Option(
        None, "--min-severity", help="Drop advisories below this severity."
    ),
    licenses: Optional[Path] = typer.Option(
        None, "--licenses", help="JSON license inventory merged into the policy input."
    ),
    no_vulns: bool = typer.Option(False, "--no-vulns", help="Skip the OSV vulnerability scan."),
    no_typosquat: bool = typer.Option(
        False, "--no-typosquat", help="Skip the typosquat scan."
    ),
    no_license: bool = typer.Option(False, "--no-license", help="Skip the license policy."),
    offline: bool = typer.Option(
        False, "--offline", help="Use only the on-disk OSV cache; never touch the network."
    ),
    cache_dir: Optional[Path] = typer.Option(
        None, "--cache-dir", help="Override the OSV cache directory."
    ),
    cache_ttl: Optional[float] = typer.Option(
        None, "--cache-ttl", help="Cache lifetime in seconds for this run."
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Disable the OSV disk cache."),
    save_history: bool = typer.Option(
        False, "--save-history", help="Record this scan in the SQLite history database."
    ),
    history_db: Optional[Path] = typer.Option(
        None, "--history-db", help="History database path for --save-history."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress human-readable output."),
) -> None:
    """Scan lockfiles for vulnerabilities, license violations, and typosquats."""

    settings = Settings.from_env()
    configure_logging(settings.log_level)
    try:
        config = load_config(config_path, environ=os.environ)
    except ConfigError as exc:
        _fail(exc.message, code=exc.exit_code, hint=exc.hint)

    resolved_format = (output_format or settings.format).strip().lower()
    if resolved_format not in FORMAT_VALUES:
        _fail(
            f"unknown format {resolved_format!r}",
            code=2,
            hint="choose one of: table, json, sarif",
        )
    resolved_fail_on = _resolve_fail_on(fail_on, config, settings)
    if resolved_fail_on not in FAIL_ON_VALUES:
        _fail(
            f"unknown --fail-on value {resolved_fail_on!r}",
            code=2,
            hint="choose one of: " + ", ".join(FAIL_ON_VALUES),
        )
    threshold: Severity | None = None
    if min_severity is not None:
        try:
            threshold = Severity.parse(min_severity)
        except ValueError:
            _fail(
                f"unknown --min-severity value {min_severity!r}",
                code=2,
                hint="choose one of: unknown, low, moderate, high, critical",
            )

    paths = [Path(path).expanduser() for path in (lockfile or [])]
    if not paths:
        paths = discover_lockfiles(Path.cwd())
    if not paths:
        _fail(
            "no lockfiles found in the working directory",
            code=2,
            hint="pass --lockfile PATH (supported: package-lock.json, poetry.lock, uv.lock)",
        )

    if cache_ttl is not None and cache_ttl < 0:
        _fail("--cache-ttl must be zero or positive", code=2)
    options = ScanOptions(
        lockfiles=tuple(paths),
        config=config,
        cache_dir=Path(cache_dir).expanduser() if cache_dir else settings.cache_dir,
        cache_ttl=cache_ttl if cache_ttl is not None else settings.cache_ttl,
        cache_enabled=not no_cache,
        osv_url=settings.osv_url,
        chunk_size=settings.chunk_size,
        max_retries=settings.max_retries,
        timeout=settings.timeout,
        fail_on=resolved_fail_on,
        min_severity=threshold,
        skip_vulns=no_vulns,
        skip_typosquat=no_typosquat,
        skip_license=no_license,
        offline=offline or settings.offline,
        license_inventory=Path(licenses).expanduser() if licenses else None,
    )
    try:
        report = asyncio.run(run_scan(options))
    except LockfileGuardError as exc:
        _fail(exc.message, code=exc.exit_code, hint=exc.hint)

    if resolved_format == "json":
        text = json_report.render_json(report)
    elif resolved_format == "sarif":
        try:
            text = sarif.render_sarif(report)
        except ValueError as exc:
            _fail(str(exc), code=2)
    else:
        text = None

    if text is not None:
        if output is not None:
            target = Path(output).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            if not quiet:
                _console().print(f"wrote {resolved_format} report to [bold]{escape(str(target))}[/bold]")
        else:
            typer.echo(text, nl=False)
    elif not quiet:
        tables.render_report(report, _console())

    if save_history:
        store_path = (
            Path(history_db).expanduser() if history_db is not None else settings.history_db
        )
        try:
            with ScanStore(store_path) as store:
                scan_id = store.record(report)
        except LockfileGuardError as exc:
            _fail(exc.message, code=exc.exit_code, hint=exc.hint)
        if not quiet:
            _error_console().print(
                f"recorded scan {scan_id} in [bold]{escape(str(store_path))}[/bold]"
            )

    raise typer.Exit(report.exit_code())


@app.command()
def init(
    path: Path = typer.Option(
        Path(CONFIG_FILENAME), "--path", "-p", help="Where to write the policy file."
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing policy file."),
    print_only: bool = typer.Option(
        False, "--print", help="Print the policy template instead of writing it."
    ),
) -> None:
    """Write a documented .lockfile-guard.toml policy file."""

    template = render_default_config()
    if print_only:
        typer.echo(template, nl=False)
        return
    target = Path(path).expanduser()
    if target.exists() and not force:
        _fail(
            f"refusing to overwrite existing policy file: {target}",
            code=2,
            hint="pass --force to replace it",
        )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(template, encoding="utf-8")
        load_config(target)
    except OSError as exc:
        _fail(f"cannot write {target}: {exc}", code=2)
    except ConfigError as exc:
        _fail(
            f"generated policy file failed validation: {exc.message}",
            code=exc.exit_code,
        )
    _console().print(f"wrote [bold]{target}[/bold]")
    _console().print(
        "[dim]Next: run 'lockfile-guard scan', or 'lockfile-guard init --print' to inspect "
        "the defaults.[/dim]"
    )


@app.command()
def corpus(
    ecosystem: Optional[str] = typer.Option(
        None, "--ecosystem", "-e", help="Limit output to one ecosystem: pypi or npm."
    ),
    output_format: str = typer.Option(
        "table", "--format", "-f", help="Output format: table or json."
    ),
    sample: int = typer.Option(0, "--sample", help="Print this many example entries per corpus."),
) -> None:
    """Show the committed typosquat corpora, their size, and their provenance."""

    if output_format not in ("table", "json"):
        _fail(f"unknown format {output_format!r}", code=2, hint="choose table or json")
    if sample < 0:
        _fail("--sample must be non-negative", code=2)
    try:
        corpora = corpus_module.load_corpora()
    except LockfileGuardError as exc:
        _fail(exc.message, code=exc.exit_code, hint=exc.hint)
    if ecosystem is not None:
        try:
            selected = Ecosystem.from_slug(ecosystem)
        except ValueError:
            _fail(f"unknown ecosystem {ecosystem!r}", code=2, hint="choose pypi or npm")
        corpora = {selected: corpora[selected]}
    if output_format == "json":
        payload = [summary for summary in corpus_module.corpus_summary(corpora)]
        typer.echo(json.dumps(payload, indent=2))
        return
    tables.render_corpus(corpora, _console())
    if sample:
        console = _console()
        for key, value in corpora.items():
            names = sorted(value.names)[:sample]
            console.print(f"[bold]{key.slug}[/bold] sample: " + ", ".join(names))


@app.command()
def history(
    db: Optional[Path] = typer.Option(
        None, "--db", help="History database path (default: XDG data directory)."
    ),
    limit: int = typer.Option(20, "--limit", "-n", min=1, max=200, help="Rows to show."),
    scan_id: Optional[int] = typer.Option(
        None, "--scan-id", help="Show one stored scan and its findings."
    ),
    output_format: str = typer.Option(
        "table", "--format", "-f", help="Output format: table or json."
    ),
) -> None:
    """Show previously recorded scans from the SQLite history database."""

    if output_format not in ("table", "json"):
        _fail(f"unknown format {output_format!r}", code=2, hint="choose table or json")
    settings = Settings.from_env()
    store_path = Path(db).expanduser() if db is not None else settings.history_db
    try:
        with ScanStore(store_path) as store:
            if scan_id is not None:
                record = store.get(scan_id)
                if record is None:
                    _fail(f"no scan recorded with id {scan_id}", code=2)
                if output_format == "json":
                    typer.echo(json.dumps(record, indent=2, default=str))
                else:
                    tables.render_scan_detail(record, _console())
                return
            scans = store.recent(limit)
    except LockfileGuardError as exc:
        _fail(exc.message, code=exc.exit_code, hint=exc.hint)
    if output_format == "json":
        typer.echo(json.dumps(scans, indent=2, default=str))
        return
    tables.render_history(scans, _console())


def main() -> None:
    """Console-script entry point."""

    try:
        app()
    except LockfileGuardError as exc:
        _fail(exc.message, code=exc.exit_code, hint=exc.hint)


if __name__ == "__main__":
    main()
