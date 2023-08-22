"""Deterministic JSON document rendering."""

from __future__ import annotations

import json
from pathlib import Path

from ..scan import ScanReport


def render_json(report: ScanReport, *, indent: int = 2) -> str:
    """Serialise a scan report as a stable, pretty-printed JSON document."""

    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"


def write_json(report: ScanReport, path: str | Path, *, indent: int = 2) -> Path:
    """Write the JSON document to `path`, creating parent directories."""

    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_json(report, indent=indent), encoding="utf-8")
    return target
