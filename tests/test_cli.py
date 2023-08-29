"""End-to-end CLI behaviour: formats, exit codes, and policy wiring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from lockfile_guard.cli import app
from typer.testing import CliRunner

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(__import__("os").environ):
        if key.startswith("LOCKFILE_GUARD_"):
            monkeypatch.delenv(key, raising=False)


def _invoke(*args: str):
    return runner.invoke(app, list(args))


def test_scan_json_succeeds_without_findings(tmp_path: Path) -> None:
    result = _invoke(
        "scan",
        "--lockfile", str(FIXTURES / "npm" / "package-lock.v3.json"),
        "--no-vulns", "--no-typosquat", "--no-license",
        "--no-cache", "--format", "json",
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == 1
    assert payload["summary"]["total"] == 0
    assert payload["lockfiles"][0]["format"] == "npm"
    assert payload["exit_code"] == 0


def test_scan_sarif_output_is_valid(tmp_path: Path) -> None:
    result = _invoke(
        "scan",
        "--lockfile", str(FIXTURES / "npm" / "package-lock.v3.json"),
        "--no-vulns", "--no-cache", "--format", "sarif",
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "lockfile-guard"


def _gpl_lockfile(tmp_path: Path) -> Path:
    data = json.loads((FIXTURES / "npm" / "package-lock.v3.json").read_text())
    for path, entry in data.get("packages", {}).items():
        if path and entry.get("license"):
            entry["license"] = "GPL-3.0-only"
    target = tmp_path / "package-lock.json"
    target.write_text(json.dumps(data))
    return target


def test_license_violation_sets_exit_code(tmp_path: Path) -> None:
    target = _gpl_lockfile(tmp_path)
    result = _invoke(
        "scan", "--lockfile", str(target), "--no-vulns", "--no-typosquat",
        "--no-cache", "--format", "json", "--fail-on", "high",
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["summary"]["license"] >= 1
    assert payload["exit_code"] == 1


def test_fail_on_none_keeps_exit_zero(tmp_path: Path) -> None:
    target = _gpl_lockfile(tmp_path)
    result = _invoke(
        "scan", "--lockfile", str(target), "--no-vulns", "--no-typosquat",
        "--no-cache", "--fail-on", "none", "--format", "json",
    )
    assert result.exit_code == 0, result.output


def test_unknown_format_is_rejected() -> None:
    result = _invoke("scan", "--lockfile", str(FIXTURES / "npm" / "package-lock.v3.json"),
                     "--format", "xml")
    assert result.exit_code == 2
    assert "unknown format" in result.output.lower()


def test_missing_lockfile_is_an_error(tmp_path: Path) -> None:
    result = _invoke("scan", "--lockfile", str(tmp_path / "nope.json"), "--no-vulns")
    assert result.exit_code != 0


def test_init_writes_and_refuses_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "policy.toml"
    first = _invoke("init", "--path", str(target))
    assert first.exit_code == 0, first.output
    assert target.is_file()
    assert "[license]" in target.read_text()
    second = _invoke("init", "--path", str(target))
    assert second.exit_code == 2
    assert "refusing" in second.output.lower()


def test_init_print_only_does_not_write(tmp_path: Path) -> None:
    target = tmp_path / "policy.toml"
    result = _invoke("init", "--path", str(target), "--print")
    assert result.exit_code == 0
    assert not target.exists()
    assert "[license]" in result.stdout


def test_corpus_json_reports_provenance() -> None:
    result = _invoke("corpus", "--format", "json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert {item["ecosystem"] for item in payload} == {"pypi", "npm"}
    assert all(item["count"] >= 1000 for item in payload)
    assert all(item["provenance"] for item in payload)


def test_json_with_save_history_keeps_stdout_parseable(tmp_path: Path) -> None:
    history = tmp_path / "history.db"
    result = _invoke(
        "scan", "--lockfile", str(FIXTURES / "npm" / "package-lock.v3.json"),
        "--no-vulns", "--no-typosquat", "--no-license", "--format", "json",
        "--save-history", "--history-db", str(history),
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == 1
    assert history.is_file()


def test_hostile_lockfile_error_is_structured(tmp_path: Path) -> None:
    target = tmp_path / "package-lock.json"
    target.write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"node_modules/[/nope]": "not-an-object"}})
    )
    result = _invoke("scan", "--lockfile", str(target), "--no-vulns")
    assert result.exit_code == 2
    combined = result.output + (result.stderr or "")
    assert "error:" in combined
    assert "MarkupError" not in combined


def test_offline_scan_without_cache_is_degraded(tmp_path: Path) -> None:
    result = _invoke(
        "scan", "--lockfile", str(FIXTURES / "poetry" / "poetry.lock"),
        "--offline", "--no-typosquat", "--no-license", "--no-cache", "--format", "json",
    )
    payload = json.loads(result.stdout)
    assert payload["degraded"] is True
    assert payload["exit_code"] == 4
