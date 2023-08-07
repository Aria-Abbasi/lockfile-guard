"""Parser for npm `package-lock.json` v2 and v3.

Both versions share the `packages` map keyed by install path. Version 2 also
carries the legacy `dependencies` tree, which is only used when `packages` is
absent. Scoped names are resolved from the install path so
`node_modules/@scope/pkg` becomes `@scope/pkg`, and nested
`node_modules/a/node_modules/b` keys are preserved as distinct install paths.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from ..errors import LockfileParseError, UnsupportedLockfileError
from ..models import Ecosystem, Package, PackageKind, normalize_npm_name
from .base import (
    LockfileFormat,
    ParsedLockfile,
    register_parser,
    sort_packages,
)

SUPPORTED_VERSIONS = (2, 3)
_ROOT_DEPENDENCY_FIELDS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)


@dataclass(frozen=True, slots=True)
class _RawEntry:
    """One package entry extracted from a `packages` map or legacy tree."""

    install_path: str
    name: str
    entry: dict[str, Any]
    depth: int


class NpmLockParser:
    """Parse npm lockfiles into normalised :class:`Package` records."""

    format = LockfileFormat.NPM

    def parse(self, path: Path) -> ParsedLockfile:
        from .base import read_lockfile_text

        return self.parse_text(read_lockfile_text(path), path)

    def parse_text(self, text: str, path: Path) -> ParsedLockfile:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LockfileParseError(
                f"{path.name}: invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}",
                hint="the lockfile is truncated or not npm-generated JSON",
                context={"path": str(path), "line": exc.lineno, "column": exc.colno},
            ) from exc
        if not isinstance(data, dict):
            raise LockfileParseError(
                f"{path.name}: top-level JSON value must be an object",
                context={"path": str(path)},
            )
        version = data.get("lockfileVersion")
        if version is None:
            raise LockfileParseError(
                f"{path.name}: missing 'lockfileVersion'",
                hint="regenerate with npm install --package-lock-only",
                context={"path": str(path)},
            )
        if isinstance(version, bool) or not isinstance(version, int):
            raise LockfileParseError(
                f"{path.name}: 'lockfileVersion' must be an integer",
                context={"path": str(path), "value": version},
            )
        if version == 1:
            raise UnsupportedLockfileError(
                f"{path.name}: lockfileVersion 1 uses the legacy dependency tree",
                hint="upgrade the lockfile with 'npm install --package-lock-only' (npm >= 8)",
                context={"path": str(path), "lockfile_version": version},
            )
        if version not in SUPPORTED_VERSIONS:
            raise UnsupportedLockfileError(
                f"{path.name}: unsupported lockfileVersion {version}",
                hint="supported versions: 2 (npm 7-8) and 3 (npm 9+)",
                context={"path": str(path), "lockfile_version": version},
            )

        warnings: list[str] = []
        packages_raw = data.get("packages")
        raw_entries: list[_RawEntry]
        if packages_raw is None:
            if version == 2 and isinstance(data.get("dependencies"), dict):
                warnings.append(
                    "lockfileVersion 2 without a 'packages' map; fell back to the legacy tree"
                )
                raw_entries = list(self._iter_legacy_tree(data["dependencies"]))
            else:
                raise LockfileParseError(
                    f"{path.name}: missing 'packages' map",
                    hint="regenerate with npm install --package-lock-only",
                    context={"path": str(path)},
                )
        elif not isinstance(packages_raw, dict):
            raise LockfileParseError(
                f"{path.name}: 'packages' must be a JSON object",
                context={"path": str(path)},
            )
        else:
            raw_entries = list(self._iter_package_map(packages_raw))

        root_entry = packages_raw.get("") if isinstance(packages_raw, dict) else None
        if not isinstance(root_entry, dict):
            root_entry = {}
        workspace_keys = (
            [
                key
                for key in packages_raw
                if key != "" and "node_modules/" not in key
            ]
            if isinstance(packages_raw, dict)
            else []
        )
        direct_names = self._direct_names(root_entry)
        packages, skipped = self._normalise(raw_entries, direct_names, warnings)
        skipped += len(workspace_keys)

        if not packages:
            warnings.append("the lockfile records no installed packages")
        if skipped:
            warnings.append(
                f"skipped {skipped} local or workspace entries that are not registry dependencies"
            )
        metadata: dict[str, Any] = {
            "lockfile_version": version,
            "name": data.get("name"),
            "project_version": data.get("version"),
            "requires": data.get("requires"),
            "direct_dependencies": len(direct_names),
            "entry_count": len(raw_entries),
        }
        return ParsedLockfile(
            path=path,
            format=self.format,
            packages=sort_packages(packages),
            warnings=tuple(warnings),
            metadata=metadata,
        )

    def _iter_package_map(self, packages_raw: dict[str, Any]) -> Iterator[_RawEntry]:
        for key, entry in packages_raw.items():
            if key == "":
                continue
            if not isinstance(entry, dict):
                raise LockfileParseError(
                    f"'packages[{key!r}]' must be a JSON object",
                    context={"key": key},
                )
            name = self._name_from_install_path(key)
            if name is None:
                continue
            yield _RawEntry(
                install_path=key,
                name=name,
                entry=entry,
                depth=key.count("node_modules/"),
            )

    def _iter_legacy_tree(
        self, dependencies: dict[str, Any], prefix: str = "node_modules/"
    ) -> Iterator[_RawEntry]:
        for name, entry in dependencies.items():
            if not isinstance(entry, dict):
                raise LockfileParseError(
                    f"'dependencies[{name!r}]' must be a JSON object",
                    context={"name": name},
                )
            install_path = f"{prefix}{name}"
            yield _RawEntry(
                install_path=install_path,
                name=name,
                entry=entry,
                depth=install_path.count("node_modules/"),
            )
            nested = entry.get("dependencies")
            if isinstance(nested, dict):
                yield from self._iter_legacy_tree(
                    nested, f"{install_path}/node_modules/"
                )

    @staticmethod
    def _name_from_install_path(key: str) -> str | None:
        marker = "node_modules/"
        index = key.rfind(marker)
        if index == -1:
            return None
        tail = key[index + len(marker) :]
        if not tail:
            return None
        segments = tail.split("/")
        if segments[0].startswith("@") and len(segments) >= 2:
            return f"{segments[0]}/{segments[1]}"
        return segments[0]

    @staticmethod
    def _direct_names(root_entry: dict[str, Any]) -> set[str]:
        names: set[str] = set()
        for field_name in _ROOT_DEPENDENCY_FIELDS:
            declared = root_entry.get(field_name)
            if isinstance(declared, dict):
                names.update(normalize_npm_name(name) for name in declared)
            elif isinstance(declared, list):
                names.update(normalize_npm_name(name) for name in declared)
        return names

    def _normalise(
        self,
        raw_entries: list[_RawEntry],
        direct_names: set[str],
        warnings: list[str],
    ) -> tuple[list[Package], int]:
        merged: dict[tuple[str, str], Package] = {}
        order: list[tuple[str, str]] = []
        skipped = 0
        duplicate_pairs = 0
        for raw in raw_entries:
            entry = raw.entry
            if entry.get("link") is True:
                skipped += 1
                continue
            version = entry.get("version")
            if not isinstance(version, str) or not version.strip():
                warnings.append(f"skipped {raw.install_path}: entry has no version")
                continue
            license_text = self._license(entry)
            group = self._group(entry)
            dependencies = self._dependency_names(entry)
            package = Package(
                ecosystem=Ecosystem.NPM,
                name=raw.name,
                version=version.strip(),
                kind=(
                    PackageKind.DIRECT
                    if normalize_npm_name(raw.name) in direct_names
                    else PackageKind.TRANSITIVE
                ),
                license=license_text,
                integrity=self._integrity(entry),
                group=group,
                install_path=raw.install_path,
                source=self._source(entry),
                dependencies=dependencies,
            )
            identity = (package.normalized_name, package.version)
            existing = merged.get(identity)
            if existing is None:
                merged[identity] = package
                order.append(identity)
                continue
            duplicate_pairs += 1
            merged[identity] = self._merge(existing, package)
        if duplicate_pairs:
            warnings.append(
                f"merged {duplicate_pairs} duplicate name/version pairs installed at multiple paths"
            )
        return [merged[identity] for identity in order], skipped

    @staticmethod
    def _merge(existing: Package, incoming: Package) -> Package:
        prefer_incoming = (
            incoming.kind is PackageKind.DIRECT and existing.kind is not PackageKind.DIRECT
        ) or (
            (incoming.install_path or "").count("/") < (existing.install_path or "").count("/")
        )
        base = incoming if prefer_incoming else existing
        other = existing if prefer_incoming else incoming
        return Package(
            ecosystem=base.ecosystem,
            name=base.name,
            version=base.version,
            kind=(
                PackageKind.DIRECT
                if PackageKind.DIRECT in {existing.kind, incoming.kind}
                else PackageKind.TRANSITIVE
            ),
            license=base.license or other.license,
            integrity=base.integrity or other.integrity,
            group=base.group or other.group,
            extras=tuple(sorted(set(existing.extras) | set(incoming.extras))),
            install_path=base.install_path or other.install_path,
            source=base.source or other.source,
            dependencies=tuple(sorted(set(existing.dependencies) | set(incoming.dependencies))),
            occurrences=existing.occurrences + incoming.occurrences,
        )

    @staticmethod
    def _license(entry: dict[str, Any]) -> str | None:
        license_value = entry.get("license")
        if isinstance(license_value, str) and license_value.strip():
            return license_value.strip()
        if isinstance(license_value, dict):
            nested = license_value.get("type")
            if isinstance(nested, str) and nested.strip():
                return nested.strip()
        return None

    @staticmethod
    def _group(entry: dict[str, Any]) -> str | None:
        if entry.get("dev") is True and entry.get("optional") is True:
            return "dev+optional"
        if entry.get("dev") is True:
            return "dev"
        if entry.get("optional") is True:
            return "optional"
        if entry.get("peer") is True:
            return "peer"
        return "prod"

    @staticmethod
    def _dependency_names(entry: dict[str, Any]) -> tuple[str, ...]:
        names: set[str] = set()
        for field_name in ("dependencies", "optionalDependencies", "peerDependencies"):
            declared = entry.get(field_name)
            if isinstance(declared, dict):
                names.update(normalize_npm_name(name) for name in declared)
        return tuple(sorted(names))

    @staticmethod
    def _integrity(entry: dict[str, Any]) -> str | None:
        integrity = entry.get("integrity")
        if isinstance(integrity, str) and integrity.strip():
            return integrity.strip()
        return None

    @staticmethod
    def _source(entry: dict[str, Any]) -> str | None:
        resolved = entry.get("resolved")
        if isinstance(resolved, str) and resolved.strip():
            return resolved.strip()
        registry = entry.get("registry")
        if isinstance(registry, str) and registry.strip():
            return registry.strip()
        return None


register_parser(NpmLockParser())
