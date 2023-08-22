"""Output renderers: rich tables, JSON documents, and SARIF 2.1.0."""

from __future__ import annotations

from .json_report import render_json, write_json
from .sarif import build_sarif, render_sarif, validate_sarif
from .tables import render_corpus, render_history, render_report

__all__ = [
    "build_sarif",
    "render_corpus",
    "render_history",
    "render_json",
    "render_report",
    "render_sarif",
    "validate_sarif",
    "write_json",
]
