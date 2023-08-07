"""Parser for `poetry.lock` (lockfile formats 1.x and 2.x).

Poetry records the resolved graph with per-package dependency tables, optional
extras, and artifact hashes. Direct dependencies are recovered from the
sibling `pyproject.toml` because the lockfile itself does not distinguish them.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import LockfileParseError, UnsupportedLockfileError
from ..models import Ecosystem, Package, PackageKind
from .base import LockfileFormat, ParsedLockfile, register_parser, sort_packages
from .manifest import direct_dependencies, read_manifest

SUPPORTED_MAJOR_VERSIONS = (1, 2)


@dataclass(frozen=True, slots=True)
class _PoetryPackage:
    name: str
    version: str
    entry: dict[str, Any]
    index: int


class PoetryLockParser:
    """Parse poetry lockfiles into normalised :class:`Package` records."""

    format = LockfileFormat.POETRY

    def parse(self, path: Path) -> ParsedLockfile:
        from .base import read_lockfile_text

        return self.parse_text(read_lockfile_text(path), path)

    def parse_text(self, text: str, path: Path) -> ParsedLockfile:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise LockfileParseError(
                f"{path.name}: invalid TOML: {exc}",
                hint="regenerate the lockfile with 'poetry lock'",
                context={"path": str(path)},
            ) from exc
        if not isinstance(data, dict):
            raise LockfileParseError(
                f"{path.name}: top-level TOML value must be a table",
                context={"path": str(path)},
            )
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            raise LockfileParseError(
                f"{path.name}: missing [metadata] table",
                hint="this is not a poetry lockfile",
                context={"path": str(path)},
            )
        raw_lock_version = metadata.get("lock-version")
        if not isinstance(raw_lock_version, str) or not raw_lock_version.strip():
            raise LockfileParseError(
                f"{path.name}: [metadata] is missing lock-version",
                context={"path": str(path)},
            )
        lock_version = raw_lock_version.strip()
        try:
            major = int(lock_version.split(".", 1)[0])
        except ValueError as exc:
            raise UnsupportedLockfileError(
                f"{path.name}: unparsable poetry lock-version {lock_version!r}",
                context={"path": str(path), "lock_version": lock_version},
            ) from exc
        if major not in SUPPORTED_MAJOR_VERSIONS:
            raise UnsupportedLockfileError(
                f"{path.name}: unsupported poetry lock-version {lock_version}",
                hint="supported ranges: 1.x (poetry 1.1) and 2.x (poetry 1.2+)",
                context={"path": str(path), "lock_version": lock_version},
            )

        raw_packages = data.get("package")
        if raw_packages is None:
            raw_packages = []
        if not isinstance(raw_packages, list):
            raise LockfileParseError(
                f"{path.name}: 'package' must be an array of tables",
                context={"path": str(path)},
            )

        entries: list[_PoetryPackage] = []
        warnings: list[str] = []
        if not raw_packages:
            warnings.append("the lockfile records no resolved packages")
        for index, entry in enumerate(raw_packages):
            if not isinstance(entry, dict):
                raise LockfileParseError(
                    f"{path.name}: [[package]] entry {index} must be a table",
                    context={"path": str(path), "index": index},
                )
            name = entry.get("name")
            version = entry.get("version")
            if not isinstance(name, str) or not name.strip():
                raise LockfileParseError(
                    f"{path.name}: [[package]] entry {index} has no name",
                    context={"path": str(path), "index": index},
                )
            if not isinstance(version, str) or not version.strip():
                raise LockfileParseError(
                    f"{path.name}: package {name!r} has no version",
                    context={"path": str(path), "index": index, "package": name},
                )
            entries.append(
                _PoetryPackage(name=name.strip(), version=version.strip(), entry=entry, index=index)
            )

        manifest_path = path.parent / "pyproject.toml"
        manifest = read_manifest(manifest_path)
        direct: dict[str, str] = {}
        if manifest is None:
            warnings.append(
                f"no readable pyproject.toml next to {path.name}; every package is reported as transitive"
            )
        else:
            direct = direct_dependencies(manifest)
            if not direct:
                warnings.append(
                    f"{manifest_path.name} declares no dependencies; every package is reported as transitive"
                )

        merged: dict[tuple[str, str], Package] = {}
        order: list[tuple[str, str]] = []
        duplicates = 0
        for entry in entries:
            package = self._to_package(entry, direct)
            identity = (package.normalized_name, package.version)
            existing = merged.get(identity)
            if existing is None:
                merged[identity] = package
                order.append(identity)
                continue
            duplicates += 1
            merged[identity] = self._merge(existing, package)
        if duplicates:
            warnings.append(
                f"merged {duplicates} duplicate poetry entries that resolved to the same version"
            )

        metadata_out: dict[str, Any] = {
            "lock_version": lock_version,
            "content_hash": metadata.get("content-hash"),
            "python_versions": metadata.get("python-versions"),
            "direct_dependencies": len(direct),
            "entry_count": len(entries),
            "manifest": str(manifest_path) if manifest is not None else None,
        }
        return ParsedLockfile(
            path=path,
            format=self.format,
            packages=sort_packages(list(merged[identity] for identity in order)),
            warnings=tuple(warnings),
            metadata=metadata_out,
        )

    def _to_package(self, entry: _PoetryPackage, direct: dict[str, str]) -> Package:
        normalized = Ecosystem.PYPI.normalize(entry.name)
        groups = self._groups(entry.entry)
        return Package(
            ecosystem=Ecosystem.PYPI,
            name=entry.name,
            version=entry.version,
            kind=PackageKind.DIRECT if normalized in direct else PackageKind.TRANSITIVE,
            license=self._license(entry.entry),
            integrity=self._integrity(entry),
            group=direct.get(normalized) or groups,
            extras=self._extras(entry.entry),
            source=self._source(entry.entry),
            dependencies=self._dependencies(entry.entry),
            occurrences=1,
        )

    @staticmethod
    def _merge(existing: Package, incoming: Package) -> Package:
        return Package(
            ecosystem=existing.ecosystem,
            name=existing.name,
            version=existing.version,
            kind=(
                PackageKind.DIRECT
                if PackageKind.DIRECT in {existing.kind, incoming.kind}
                else PackageKind.TRANSITIVE
            ),
            license=existing.license or incoming.license,
            integrity=existing.integrity or incoming.integrity,
            group=existing.group or incoming.group,
            extras=tuple(sorted(set(existing.extras) | set(incoming.extras))),
            source=existing.source or incoming.source,
            dependencies=tuple(sorted(set(existing.dependencies) | set(incoming.dependencies))),
            occurrences=existing.occurrences + incoming.occurrences,
        )

    @staticmethod
    def _license(entry: dict[str, Any]) -> str | None:
        value = entry.get("license")
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    @staticmethod
    def _groups(entry: dict[str, Any]) -> str | None:
        groups = entry.get("groups")
        if isinstance(groups, list) and groups:
            labels = sorted(str(group) for group in groups)
            return ",".join(labels)
        category = entry.get("category")
        if isinstance(category, str) and category.strip():
            return category.strip()
        return None

    @staticmethod
    def _extras(entry: dict[str, Any]) -> tuple[str, ...]:
        extras = entry.get("extras")
        if not isinstance(extras, dict):
            return ()
        return tuple(sorted(str(key) for key in extras))

    @staticmethod
    def _dependencies(entry: dict[str, Any]) -> tuple[str, ...]:
        dependencies = entry.get("dependencies")
        if not isinstance(dependencies, dict):
            return ()
        return tuple(sorted(Ecosystem.PYPI.normalize(str(name)) for name in dependencies))

    @staticmethod
    def _integrity(entry: _PoetryPackage) -> str | None:
        files = entry.entry.get("files")
        if not isinstance(files, list):
            return None
        candidates: list[tuple[str, str]] = []
        for item in files:
            if not isinstance(item, dict):
                continue
            filename = item.get("file")
            digest = item.get("hash")
            if isinstance(digest, str) and digest.strip():
                candidates.append((filename if isinstance(filename, str) else "", digest.strip()))
        if not candidates:
            return None
        prefix = f"{entry.name.lower().replace('-', '_')}-{entry.version}"
        dashed = f"{entry.name.lower()}-{entry.version}"

        def rank(candidate: tuple[str, str]) -> tuple[int, int, str]:
            filename = candidate[0].lower()
            is_wheel = 0 if filename.endswith(".whl") else 1
            matches = 0 if filename.startswith((prefix, dashed)) else 1
            return (is_wheel, matches, filename)

        return sorted(candidates, key=rank)[0][1]

    @staticmethod
    def _source(entry: dict[str, Any]) -> str | None:
        source = entry.get("source")
        if not isinstance(source, dict):
            return None
        source_type = source.get("type")
        url = source.get("url")
        reference = source.get("reference")
        parts = [str(part) for part in (source_type, url, reference) if isinstance(part, str) and part]
        return " ".join(parts) if parts else None


register_parser(PoetryLockParser())
