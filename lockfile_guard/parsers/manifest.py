"""Read the sibling project manifest to tell direct dependencies apart.

poetry.lock and uv.lock describe the resolved graph but, unlike npm lockfiles,
they do not mark which packages the project declares itself. When a
`pyproject.toml` sits next to the lockfile we read it; otherwise every package
is reported as transitive and the parser emits a warning.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from ..errors import ConfigError
from ..models import normalize_pypi_name

_REQUIREMENT_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_IGNORED_POETRY_KEYS = {"python"}


def requirement_name(specifier: str) -> str | None:
    """Extract the normalised project name from a PEP 508 requirement string."""

    match = _REQUIREMENT_RE.match(specifier)
    if match is None:
        return None
    return normalize_pypi_name(match.group(1))


def direct_dependencies(manifest: dict[str, Any]) -> dict[str, str]:
    """Return `{normalized_name: group}` for every declared dependency group."""

    declared: dict[str, str] = {}

    def add(raw_name: str, group: str) -> None:
        name = normalize_pypi_name(raw_name)
        if name:
            declared.setdefault(name, group)

    project = manifest.get("project")
    if isinstance(project, dict):
        for specifier in _string_list(project.get("dependencies")):
            name = requirement_name(specifier)
            if name:
                add(name, "main")
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for extra, specifiers in optional.items():
                for specifier in _string_list(specifiers):
                    name = requirement_name(specifier)
                    if name:
                        add(name, f"optional:{extra}")

    tool = manifest.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        for name in _table_keys(poetry.get("dependencies")):
            if name.lower() not in _IGNORED_POETRY_KEYS:
                add(name, "main")
        for name in _table_keys(poetry.get("dev-dependencies")):
            add(name, "dev")
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, table in groups.items():
                if isinstance(table, dict):
                    for name in _table_keys(table.get("dependencies")):
                        add(name, "dev" if group_name == "dev" else group_name)

    dependency_groups = manifest.get("dependency-groups")
    if isinstance(dependency_groups, dict):
        for group_name, entries in dependency_groups.items():
            for specifier in _string_list(entries):
                name = requirement_name(specifier)
                if name:
                    add(name, "dev" if group_name == "dev" else group_name)

    return declared


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item.strip()]


def _table_keys(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return []
    return [key for key in value if isinstance(key, str) and key.strip()]


def read_manifest(path: Path) -> dict[str, Any] | None:
    """Parse a sibling pyproject.toml, returning `None` when it is unusable.

    A malformed manifest must not abort a lockfile scan, so syntax errors are
    reported to the caller as "no manifest" and surface as a parser warning.
    """

    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def require_manifest(path: Path) -> dict[str, Any]:
    """Parse a manifest that the caller requires to be valid."""

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(
            f"cannot read project manifest: {path}",
            context={"path": str(path), "reason": str(exc)},
        ) from exc
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(
            f"invalid TOML in project manifest: {path}", context={"path": str(path)}
        ) from exc
