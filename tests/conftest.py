"""Shared fixtures for the lockfile-guard test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from lockfile_guard.models import Ecosystem, Package, PackageKind

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def make_package():
    def _make(
        name: str = "requests",
        version: str = "2.31.0",
        *,
        ecosystem: Ecosystem = Ecosystem.PYPI,
        kind: PackageKind = PackageKind.DIRECT,
        license: str | None = "MIT",
        **kwargs: Any,
    ) -> Package:
        return Package(
            ecosystem=ecosystem,
            name=name,
            version=version,
            kind=kind,
            license=license,
            **kwargs,
        )

    return _make


@pytest.fixture
def write_json(tmp_path: Path):
    def _write(name: str, payload: Any) -> Path:
        target = tmp_path / name
        target.write_text(json.dumps(payload), encoding="utf-8")
        return target

    return _write
