"""Parser for `uv.lock` (lockfile format version 1).

uv records the resolved graph as TOML `[[package]]` tables. Workspace members
appear with an `editable` or `virtual` source and are treated as first-party
code: they are not scanned as dependencies, but their `dependencies` tables
mark which third-party packages the project declares directly. Duplicate
name/version pairs are possible when resolution markers split the graph; those
are merged with an occurrence count.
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

SUPPORTED_VERSIONS = (1,)
_LOCAL_SOURCES = ("editable", "virtual")


@dataclass(frozen=True, slots=True)
class _UvPackage:
    name: str
    version: str
    entry: dict[str, Any]
    index: int


class UvLockParser:
    """Parse uv lockfiles into normalised :class:`Package` records."""

    format = LockfileFormat.UV

    def parse(self, path: Path) -> ParsedLockfile:
        from .base import read_lockfile_text

        return self.parse_text(read_lockfile_text(path), path)

    def parse_text(self, text: str, path: Path) -> ParsedLockfile:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise LockfileParseError(
                f"{path.name}: invalid TOML: {exc}",
                hint="regenerate the lockfile with 'uv lock'",
                context={"path": str(path)},
            ) from exc
        if not isinstance(data, dict):
            raise LockfileParseError(
                f"{path.name}: top-level TOML value must be a table",
                context={"path": str(path)},
            )
        version = data.get("version")
        if version is None:
            raise LockfileParseError(
                f"{path.name}: missing top-level 'version'",
                hint="this is not a uv lockfile",
                context={"path": str(path)},
            )
        if isinstance(version, bool) or not isinstance(version, int):
            raise LockfileParseError(
                f"{path.name}: top-level 'version' must be an integer",
                context={"path": str(path), "value": version},
            )
        if version not in SUPPORTED_VERSIONS:
            raise UnsupportedLockfileError(
                f"{path.name}: unsupported uv.lock version {version}",
                hint="supported versions: 1 (uv 0.2 and newer)",
                context={"path": str(path), "version": version},
            )

        warnings: list[str] = []
        raw_packages = data.get("package")
        if raw_packages is None:
            raw_packages = []
        if not isinstance(raw_packages, list):
            raise LockfileParseError(
                f"{path.name}: 'package' must be an array of tables",
                context={"path": str(path)},
            )

        entries: list[_UvPackage] = []
        local_entries: list[dict[str, Any]] = []
        for index, entry in enumerate(raw_packages):
            if not isinstance(entry, dict):
                raise LockfileParseError(
                    f"{path.name}: [[package]] entry {index} must be a table",
                    context={"path": str(path), "index": index},
                )
            source = entry.get("source")
            if isinstance(source, dict) and any(key in source for key in _LOCAL_SOURCES):
                local_entries.append(entry)
                continue
            name = entry.get("name")
            version_value = entry.get("version")
            if not isinstance(name, str) or not name.strip():
                raise LockfileParseError(
                    f"{path.name}: [[package]] entry {index} has no name",
                    context={"path": str(path), "index": index},
                )
            if not isinstance(version_value, str) or not version_value.strip():
                raise LockfileParseError(
                    f"{path.name}: package {name!r} has no version",
                    context={"path": str(path), "index": index, "package": name},
                )
            entries.append(
                _UvPackage(
                    name=name.strip(),
                    version=version_value.strip(),
                    entry=entry,
                    index=index,
                )
            )

        direct: dict[str, str] = {}
        for local in local_entries:
            for name in self._dependency_names(local.get("dependencies")):
                direct.setdefault(name, "main")
            optional = local.get("optional-dependencies")
            if isinstance(optional, dict):
                for extra, group in optional.items():
                    for name in self._dependency_names(group):
                        direct.setdefault(name, f"optional:{extra}")
            for name in self._dev_dependency_names(local.get("dev-dependencies")):
                direct.setdefault(name, "dev")

        if not self._has_local_entry(local_entries):
            manifest = read_manifest(path.parent / "pyproject.toml")
            if manifest is None:
                warnings.append(
                    f"no editable project entry and no readable pyproject.toml next to {path.name}; "
                    "every package is reported as transitive"
                )
            else:
                for name, group in direct_dependencies(manifest).items():
                    direct.setdefault(name, group)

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
                f"merged {duplicates} duplicate uv entries that resolved to the same version"
            )
        if local_entries:
            warnings.append(
                f"treated {len(local_entries)} workspace entries as first-party and excluded them"
            )

        metadata: dict[str, Any] = {
            "uv_lock_version": version,
            "revision": data.get("revision"),
            "requires_python": data.get("requires-python"),
            "direct_dependencies": len(direct),
            "entry_count": len(entries),
            "workspace_entries": len(local_entries),
        }
        return ParsedLockfile(
            path=path,
            format=self.format,
            packages=sort_packages([merged[identity] for identity in order]),
            warnings=tuple(warnings),
            metadata=metadata,
        )

    @staticmethod
    def _has_local_entry(local_entries: list[dict[str, Any]]) -> bool:
        return any(
            isinstance(entry.get("dependencies"), list)
            or isinstance(entry.get("optional-dependencies"), dict)
            or isinstance(entry.get("dev-dependencies"), dict)
            for entry in local_entries
        )

    def _to_package(self, entry: _UvPackage, direct: dict[str, str]) -> Package:
        normalized = Ecosystem.PYPI.normalize(entry.name)
        group = direct.get(normalized)
        return Package(
            ecosystem=Ecosystem.PYPI,
            name=entry.name,
            version=entry.version,
            kind=PackageKind.DIRECT if normalized in direct else PackageKind.TRANSITIVE,
            license=None,
            integrity=self._integrity(entry.entry),
            group=group,
            extras=self._extras(entry.entry),
            source=self._source(entry.entry),
            dependencies=self._declared_names(entry.entry),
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
    def _dependency_names(value: Any) -> set[str]:
        names: set[str] = set()
        if not isinstance(value, list):
            return names
        for item in value:
            if isinstance(item, dict):
                name = item.get("name")
                if isinstance(name, str) and name.strip():
                    names.add(Ecosystem.PYPI.normalize(name))
            elif isinstance(item, str) and item.strip():
                names.add(Ecosystem.PYPI.normalize(item))
        return names

    def _dev_dependency_names(self, value: Any) -> set[str]:
        names: set[str] = set()
        if not isinstance(value, dict):
            return names
        for group in value.values():
            names |= self._dependency_names(group)
        return names

    def _declared_names(self, entry: dict[str, Any]) -> tuple[str, ...]:
        names = self._dependency_names(entry.get("dependencies"))
        optional = entry.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                names |= self._dependency_names(group)
        metadata = entry.get("metadata")
        if isinstance(metadata, dict):
            requires_dist = metadata.get("requires-dist")
            if isinstance(requires_dist, list):
                for item in requires_dist:
                    if isinstance(item, dict):
                        name = item.get("name")
                        if isinstance(name, str) and name.strip():
                            names.add(Ecosystem.PYPI.normalize(name))
        return tuple(sorted(names))

    @staticmethod
    def _extras(entry: dict[str, Any]) -> tuple[str, ...]:
        optional = entry.get("optional-dependencies")
        if not isinstance(optional, dict):
            return ()
        return tuple(sorted(str(key) for key in optional))

    @staticmethod
    def _integrity(entry: dict[str, Any]) -> str | None:
        sdist = entry.get("sdist")
        if isinstance(sdist, dict):
            digest = sdist.get("hash")
            if isinstance(digest, str) and digest.strip():
                return digest.strip()
        wheels = entry.get("wheels")
        if isinstance(wheels, list):
            digests: list[str] = []
            for wheel in wheels:
                if isinstance(wheel, dict):
                    digest = wheel.get("hash")
                    if isinstance(digest, str) and digest.strip():
                        digests.append(digest.strip())
            if digests:
                return sorted(digests)[0]
        return None

    @staticmethod
    def _source(entry: dict[str, Any]) -> str | None:
        source = entry.get("source")
        if not isinstance(source, dict):
            return None
        for key in ("registry", "git", "url", "path", "directory", "editable", "virtual"):
            value = source.get(key)
            if isinstance(value, str) and value:
                return f"{key}:{value}"
        return None


register_parser(UvLockParser())
