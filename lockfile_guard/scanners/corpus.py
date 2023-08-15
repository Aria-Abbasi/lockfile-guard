"""Committed top-package corpora used as the typosquat baseline.

Each corpus is a plain-text file shipped inside the package: comment lines
carry the provenance note, the entry count, the curation date, known official
scopes (npm), and documented aliases; the remaining lines are package names.
The loader validates every entry, normalises names, and refuses to accept a
file whose declared count does not match its contents.

Corpora are intentionally *top packages*, not the full registry: comparing a
dependency against the thousand most-deployed names catches the overwhelming
majority of name-confusion attacks while keeping the scan offline and fast.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Mapping

from ..errors import LockfileGuardError
from ..models import Ecosystem

LOGGER = logging.getLogger("lockfile_guard.corpus")

DEFAULT_CORPUS_FILES: dict[Ecosystem, str] = {
    Ecosystem.PYPI: "pypi_top.txt",
    Ecosystem.NPM: "npm_top.txt",
}
CORPUS_MINIMUM_ENTRIES = 1000

_METADATA_RE = re.compile(r"^#\s*([A-Za-z0-9_-]+)\s*:\s*(.+)$")
_ALIAS_RE = re.compile(r"^#\s*alias\s*:\s*([^=\s]+)\s*=\s*(\S+)\s*$")
_SCOPE_RE = re.compile(r"^#\s*scope\s*:\s*(\S+)\s*$")
_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_PYPI_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class CorpusError(LockfileGuardError):
    """A bundled or user-supplied corpus is missing or malformed."""

    kind = "corpus_error"


@dataclass(frozen=True, slots=True)
class Corpus:
    """A validated set of canonical package names for one ecosystem."""

    ecosystem: Ecosystem
    names: frozenset[str]
    aliases: Mapping[str, str] = field(default_factory=dict)
    known_scopes: frozenset[str] = frozenset()
    provenance: str = ""
    generated: str = ""
    path: str = ""

    @property
    def count(self) -> int:
        return len(self.names)

    def contains(self, name: str) -> bool:
        normalized = self.ecosystem.normalize(name)
        return normalized in self.names

    def alias_target(self, name: str) -> str | None:
        return self.aliases.get(self.ecosystem.normalize(name))

    def is_known(self, name: str) -> bool:
        """True when the name is canonical or a documented alias."""

        normalized = self.ecosystem.normalize(name)
        return normalized in self.names or normalized in self.aliases

    def to_dict(self) -> dict[str, object]:
        return {
            "ecosystem": self.ecosystem.slug,
            "count": self.count,
            "aliases": len(self.aliases),
            "known_scopes": sorted(self.known_scopes),
            "provenance": self.provenance,
            "generated": self.generated,
            "path": self.path,
        }


def parse_corpus_text(
    text: str, *, ecosystem: Ecosystem, source: str = "<memory>"
) -> Corpus:
    """Parse and validate one corpus document."""

    metadata: dict[str, str] = {}
    aliases: dict[str, str] = {}
    scopes: set[str] = set()
    names: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            alias_match = _ALIAS_RE.match(line)
            if alias_match:
                alias = ecosystem.normalize(alias_match.group(1))
                target = ecosystem.normalize(alias_match.group(2))
                aliases[alias] = target
                continue
            scope_match = _SCOPE_RE.match(line)
            if scope_match:
                scopes.add(scope_match.group(1).strip().lower())
                continue
            meta_match = _METADATA_RE.match(line)
            if meta_match:
                metadata[meta_match.group(1).lower()] = meta_match.group(2).strip()
            continue
        for token in line.split():
            name = ecosystem.normalize(token)
            pattern = _NPM_NAME_RE if ecosystem is Ecosystem.NPM else _PYPI_NAME_RE
            if not pattern.match(name):
                raise CorpusError(
                    f"invalid {ecosystem.slug} package name in corpus: {token!r}",
                    context={"source": source, "line": lineno, "name": token},
                )
            names.add(name)

    declared = metadata.get("count")
    if declared is not None:
        try:
            expected = int(declared)
        except ValueError as exc:
            raise CorpusError(
                f"corpus count metadata is not an integer: {declared!r}",
                context={"source": source},
            ) from exc
        if expected != len(names):
            raise CorpusError(
                f"corpus count metadata says {expected} but the file contains {len(names)} names",
                context={"source": source, "declared": expected, "actual": len(names)},
            )
        metadata["count"] = str(expected)
    else:
        metadata["count"] = str(len(names))

    provenance = metadata.get("provenance", "")
    if not provenance:
        raise CorpusError(
            "corpus is missing its provenance note",
            hint="add a '# provenance: ...' header line",
            context={"source": source},
        )
    for alias, target in aliases.items():
        if target not in names:
            LOGGER.warning(
                "corpus alias %s points at %s which is not in the corpus", alias, target
            )
    return Corpus(
        ecosystem=ecosystem,
        names=frozenset(names),
        aliases=aliases,
        known_scopes=frozenset(scopes),
        provenance=provenance,
        generated=metadata.get("generated", ""),
        path=source,
    )


def bundled_corpus_path(ecosystem: Ecosystem) -> Path:
    """Return the filesystem path of the corpus shipped in the wheel."""

    from importlib.resources import files

    filename = DEFAULT_CORPUS_FILES[ecosystem]
    resource = files("lockfile_guard.data").joinpath(filename)
    return Path(str(resource))


@lru_cache(maxsize=8)
def _load_default(ecosystem: Ecosystem) -> Corpus:
    path = bundled_corpus_path(ecosystem)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CorpusError(
            f"bundled corpus is missing: {path}",
            hint="reinstall the package; data files are required for typosquat scanning",
            context={"path": str(path), "reason": str(exc)},
        ) from exc
    return parse_corpus_text(text, ecosystem=ecosystem, source=str(path))


def load_corpus(ecosystem: Ecosystem, path: str | Path | None = None) -> Corpus:
    """Load a corpus, defaulting to the bundled file for the ecosystem."""

    if path is None:
        return _load_default(ecosystem)
    target = Path(path).expanduser()
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise CorpusError(
            f"cannot read corpus: {target}", context={"path": str(target), "reason": str(exc)}
        ) from exc
    return parse_corpus_text(text, ecosystem=ecosystem, source=str(target))


def load_corpora(paths: Mapping[Ecosystem, str | Path] | None = None) -> dict[Ecosystem, Corpus]:
    """Load every ecosystem corpus, honouring per-ecosystem overrides."""

    overrides = dict(paths or {})
    return {
        ecosystem: load_corpus(ecosystem, overrides.get(ecosystem))
        for ecosystem in DEFAULT_CORPUS_FILES
    }


def corpus_summary(corpora: Mapping[Ecosystem, Corpus]) -> Iterable[dict[str, object]]:
    """Yield JSON-ready summaries used by the `corpus` CLI command."""

    for ecosystem in (Ecosystem.PYPI, Ecosystem.NPM):
        corpus = corpora.get(ecosystem)
        if corpus is None:
            continue
        yield corpus.to_dict()
