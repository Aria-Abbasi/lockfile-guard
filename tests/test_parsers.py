"""Deterministic lockfile parser tests across npm, Poetry, and uv."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from lockfile_guard.errors import LockfileParseError, UnsupportedLockfileError
from lockfile_guard.models import Ecosystem, PackageKind
from lockfile_guard.parsers import LockfileFormat, detect_format, parse_lockfile

FIXTURES = Path(__file__).parent / "fixtures"


def test_npm_v3_normalises_direct_and_transitive() -> None:
    parsed = parse_lockfile(FIXTURES / "npm" / "package-lock.v3.json")
    assert parsed.format is LockfileFormat.NPM
    assert len(parsed.packages) == 9
    assert parsed.direct_count == 4
    assert parsed.transitive_count == 5
    names = {package.normalized_name for package in parsed.packages}
    assert "@scope/logger" in names
    scoped = next(p for p in parsed.packages if p.name == "@scope/logger")
    assert scoped.kind is PackageKind.DIRECT
    assert scoped.integrity and scoped.integrity.startswith("sha512-")
    assert scoped.ecosystem is Ecosystem.NPM


def test_npm_v2_marks_root_dependencies_direct() -> None:
    parsed = parse_lockfile(FIXTURES / "npm" / "package-lock.v2.json")
    assert len(parsed.packages) == 3
    assert parsed.direct_count == 2
    assert {p.name for p in parsed.packages} == {"left-pad", "mocha", "tiny-invariant"}


def test_npm_v2_legacy_layout_is_understood() -> None:
    parsed = parse_lockfile(FIXTURES / "npm" / "package-lock.v2-legacy.json")
    assert len(parsed.packages) == 2
    assert {p.name for p in parsed.packages} == {"is-number", "kind-of"}
    assert all(p.version for p in parsed.packages)


def test_npm_v1_is_rejected_with_actionable_error() -> None:
    with pytest.raises(UnsupportedLockfileError) as excinfo:
        parse_lockfile(FIXTURES / "npm" / "package-lock.v1.json")
    assert "lockfileVersion" in str(excinfo.value).lower() or "v1" in str(excinfo.value).lower()


def test_npm_malformed_json_raises_parse_error() -> None:
    with pytest.raises(LockfileParseError):
        parse_lockfile(FIXTURES / "npm" / "package-lock.malformed.json")


def test_npm_unknown_version_raises_parse_error() -> None:
    with pytest.raises(LockfileParseError):
        parse_lockfile(FIXTURES / "npm" / "package-lock.badversion.json")


def test_poetry_lock_parses_groups_and_markers() -> None:
    parsed = parse_lockfile(FIXTURES / "poetry" / "poetry.lock")
    assert parsed.format is LockfileFormat.POETRY
    assert len(parsed.packages) == 13
    assert parsed.direct_count == 3
    anyio = next(p for p in parsed.packages if p.name == "anyio")
    assert anyio.version == "3.7.1"
    assert anyio.group in {"main", "dev", "default", None}
    assert all(p.ecosystem is Ecosystem.PYPI for p in parsed.packages)


def test_poetry_extras_are_preserved() -> None:
    parsed = parse_lockfile(FIXTURES / "poetry" / "poetry.lock")
    anyio = next(p for p in parsed.packages if p.name == "anyio")
    assert anyio.extras == ("doc", "test")
    rich = next(p for p in parsed.packages if p.name == "rich")
    assert rich.extras == ("jupyter",)


def test_poetry_unsupported_version_is_rejected() -> None:
    with pytest.raises(UnsupportedLockfileError) as excinfo:
        parse_lockfile(FIXTURES / "poetry" / "poetry-bad-version.lock")
    assert "lock-version" in str(excinfo.value)


def test_poetry_v1_lock_is_supported() -> None:
    parsed = parse_lockfile(FIXTURES / "poetry-v1" / "poetry.lock")
    assert parsed.format is LockfileFormat.POETRY
    assert len(parsed.packages) >= 2


def test_uv_lock_parses_and_sorts_deterministically() -> None:
    parsed = parse_lockfile(FIXTURES / "uv" / "uv.lock")
    assert parsed.format is LockfileFormat.UV
    assert len(parsed.packages) == 17
    keys = [(p.normalized_name, p.version) for p in parsed.packages]
    assert keys == sorted(keys)
    assert any(p.name == "certifi" for p in parsed.packages)


def test_uv_keeps_duplicate_transitive_versions() -> None:
    parsed = parse_lockfile(FIXTURES / "uv" / "uv.lock")
    urllib_versions = sorted(p.version for p in parsed.packages if p.name == "urllib3")
    assert urllib_versions == ["1.26.16", "2.0.4"]


def test_uv_future_version_is_rejected_clearly() -> None:
    with pytest.raises(UnsupportedLockfileError) as excinfo:
        parse_lockfile(FIXTURES / "uv" / "uv-v2.lock")
    assert "version 2" in str(excinfo.value)


def test_uv_malformed_lock_raises() -> None:
    with pytest.raises(LockfileParseError):
        parse_lockfile(FIXTURES / "uv" / "uv.malformed.lock")


def test_format_detection_falls_back_to_content(tmp_path: Path) -> None:
    renamed = tmp_path / "renamed.lock"
    shutil.copyfile(FIXTURES / "npm" / "package-lock.v3.json", renamed)
    assert detect_format(renamed, renamed.read_text()) is LockfileFormat.NPM
    parsed = parse_lockfile(renamed)
    assert parsed.format is LockfileFormat.NPM
    assert len(parsed.packages) == 9


def test_text_override_avoids_disk_read(tmp_path: Path) -> None:
    target = tmp_path / "virtual.json"
    payload = (FIXTURES / "npm" / "package-lock.v3.json").read_text()
    parsed = parse_lockfile(target, format=LockfileFormat.NPM, text=payload)
    assert parsed.path == target
    assert len(parsed.packages) == 9


def test_missing_file_raises_parse_error(tmp_path: Path) -> None:
    with pytest.raises(LockfileParseError):
        parse_lockfile(tmp_path / "does-not-exist.json")
