"""Typosquat detection with Damerau-Levenshtein distance and homoglyph rules.

The scanner compares each dependency against a curated corpus of the most
widely deployed package names. A candidate is flagged when it is *not* in the
corpus but sits within a small edit distance of a corpus entry, or when it is
a homoglyph/delimiter variant of one. Both signals are cheap to compute and
have low false-positive rates once exact matches, documented aliases, and
short names are excluded.

Distance is optimal-string-alignment Damerau-Levenshtein, which counts an
adjacent transposition (`reqeusts` -> `requests`) as one edit. A character
multiset lower bound (`bag distance`) prunes candidates before the full
dynamic program runs, so a scan stays linear in the number of packages times
the number of corpus entries of similar length.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping

from ..models import Ecosystem, Finding, FindingKind, Package, Severity
from .corpus import Corpus

_HOMOGLYPHS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "9": "g",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)
_DIGRAPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_DELIMITERS = str.maketrans({"-": "", "_": "", ".": ""})
_SHORT_NAME_DISTANCE = 1


def damerau_levenshtein(left: str, right: str, max_distance: int | None = None) -> int:
    """Optimal string alignment distance between `left` and `right`.

    When `max_distance` is supplied the function stops as soon as the whole
    current row exceeds the bound and returns `max_distance + 1`.
    """

    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    if max_distance is not None and abs(len(left) - len(right)) > max_distance:
        return max_distance + 1

    previous_previous: list[int] | None = None
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, 1):
        current = [row] + [0] * len(right)
        row_minimum = row
        for column, right_char in enumerate(right, 1):
            cost = 0 if left_char == right_char else 1
            current[column] = min(
                previous[column] + 1,
                current[column - 1] + 1,
                previous[column - 1] + cost,
            )
            if (
                previous_previous is not None
                and row > 1
                and column > 1
                and left_char == right[column - 2]
                and left[row - 2] == right_char
            ):
                current[column] = min(current[column], previous_previous[column - 2] + 1)
            if current[column] < row_minimum:
                row_minimum = current[column]
        if max_distance is not None and row_minimum > max_distance:
            return max_distance + 1
        previous_previous, previous = previous, current
    return previous[-1]


def levenshtein(left: str, right: str) -> int:
    """Plain Levenshtein distance, used to label a transposition technique."""

    if left == right:
        return 0
    if not left or not right:
        return len(left) or len(right)
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, 1):
        current = [row] + [0] * len(right)
        for column, right_char in enumerate(right, 1):
            current[column] = min(
                previous[column] + 1,
                current[column - 1] + 1,
                previous[column - 1] + (0 if left_char == right_char else 1),
            )
        previous = current
    return previous[-1]


def bag_distance(left: str, right: str) -> int:
    """Character-multiset lower bound for the edit distance between the strings."""

    left_counts = Counter(left)
    right_counts = Counter(right)
    shared = sum(min(count, right_counts[letter]) for letter, count in left_counts.items())
    return max(len(left), len(right)) - shared


def homoglyph_skeleton(name: str) -> str:
    """Collapse characters and digraphs that are visually confusable."""

    skeleton = name.translate(_HOMOGLYPHS)
    for digraph, replacement in _DIGRAPHS:
        skeleton = skeleton.replace(digraph, replacement)
    return skeleton


def delimiter_skeleton(name: str) -> str:
    """Strip package-name delimiters so `a-b` and `a_b` compare equal."""

    return name.translate(_DELIMITERS)


@dataclass(frozen=True, slots=True)
class TyposquatMatch:
    """One corpus entry that a dependency resembles."""

    name: str
    similar_to: str
    distance: int
    similarity: float
    technique: str
    confidence: float

    @property
    def severity(self) -> Severity:
        if self.technique == "delimiter":
            return Severity.MODERATE
        if self.distance <= 1 or self.technique in {"homoglyph", "scope-confusion"}:
            return Severity.HIGH
        return Severity.MODERATE

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "similar_to": self.similar_to,
            "distance": self.distance,
            "similarity": self.similarity,
            "technique": self.technique,
            "confidence": self.confidence,
            "severity": self.severity.value,
        }


@dataclass(frozen=True, slots=True)
class _IndexedEntry:
    name: str
    length: int
    counts: Counter[str]
    scoped: bool
    homoglyph_key: str
    delimiter_key: str


class _CorpusIndex:
    """Pre-computed lookups that keep candidate checks cheap."""

    def __init__(self, corpus: Corpus) -> None:
        self.corpus = corpus
        self.entries: list[_IndexedEntry] = []
        self.by_length: dict[int, list[_IndexedEntry]] = {}
        self.by_homoglyph: dict[str, list[_IndexedEntry]] = {}
        self.by_delimiter: dict[str, list[_IndexedEntry]] = {}
        for name in sorted(corpus.names):
            entry = _IndexedEntry(
                name=name,
                length=len(name),
                counts=Counter(name),
                scoped=name.startswith("@"),
                homoglyph_key=homoglyph_skeleton(name),
                delimiter_key=delimiter_skeleton(name),
            )
            self.entries.append(entry)
            self.by_length.setdefault(entry.length, []).append(entry)
            self.by_homoglyph.setdefault(entry.homoglyph_key, []).append(entry)
            self.by_delimiter.setdefault(entry.delimiter_key, []).append(entry)


class TyposquatScanner:
    """Score dependencies against one corpus per ecosystem."""

    def __init__(
        self,
        corpora: Mapping[Ecosystem, Corpus],
        *,
        max_distance: int = 2,
        min_similarity: float = 0.8,
        min_name_length: int = 4,
        max_matches_per_package: int = 2,
    ) -> None:
        if max_distance < 1:
            raise ValueError("max_distance must be at least 1")
        if not 0.0 < min_similarity <= 1.0:
            raise ValueError("min_similarity must be in (0, 1]")
        if min_name_length < 2:
            raise ValueError("min_name_length must be at least 2")
        self._corpora = dict(corpora)
        self.max_distance = max_distance
        self.min_similarity = min_similarity
        self.min_name_length = min_name_length
        self.max_matches_per_package = max_matches_per_package
        self._indexes: dict[Ecosystem, _CorpusIndex] = {}

    def _index(self, ecosystem: Ecosystem) -> _CorpusIndex | None:
        corpus = self._corpora.get(ecosystem)
        if corpus is None:
            return None
        index = self._indexes.get(ecosystem)
        if index is None:
            index = _CorpusIndex(corpus)
            self._indexes[ecosystem] = index
        return index

    def check(self, name: str, ecosystem: Ecosystem) -> tuple[TyposquatMatch, ...]:
        """Return the strongest corpus matches for one dependency name."""

        index = self._index(ecosystem)
        if index is None:
            return ()
        normalized = ecosystem.normalize(name)
        if not normalized or index.corpus.is_known(normalized):
            return ()
        scoped = normalized.startswith("@")
        base = normalized.split("/", 1)[1] if scoped else normalized
        if len(base) < self.min_name_length:
            return ()

        matches: dict[str, TyposquatMatch] = {}
        candidate_counts = Counter(normalized)

        homoglyph_key = homoglyph_skeleton(normalized)
        for entry in index.by_homoglyph.get(homoglyph_key, []):
            if entry.name == normalized:
                continue
            matches[entry.name] = self._build_match(
                normalized, entry.name, "homoglyph", damerau_levenshtein(normalized, entry.name)
            )

        if ecosystem is Ecosystem.NPM and not scoped:
            delimiter_key = delimiter_skeleton(normalized)
            candidates = index.by_delimiter.get(delimiter_key, [])
            if len(candidates) == 1 and candidates[0].name != normalized:
                entry = candidates[0]
                matches.setdefault(
                    entry.name,
                    self._build_match(
                        normalized,
                        entry.name,
                        "delimiter",
                        max(1, damerau_levenshtein(normalized, entry.name)),
                    ),
                )

        if scoped:
            scope, remainder = normalized.split("/", 1)
            for known_scope in sorted(index.corpus.known_scopes):
                if known_scope == scope or abs(len(known_scope) - len(scope)) > 1:
                    continue
                if damerau_levenshtein(scope, known_scope, 1) != 1:
                    continue
                target = f"{known_scope}/{remainder}"
                if not index.corpus.contains(target):
                    continue
                matches.setdefault(
                    target,
                    self._build_match(normalized, target, "scope-confusion", 1),
                )

        allowed = self.max_distance if len(normalized) >= 6 else _SHORT_NAME_DISTANCE
        for length in range(len(normalized) - allowed, len(normalized) + allowed + 1):
            for entry in index.by_length.get(length, ()):
                if entry.name in matches or entry.scoped != scoped:
                    continue
                shared = sum(
                    min(count, entry.counts.get(letter, 0))
                    for letter, count in candidate_counts.items()
                )
                if max(len(normalized), entry.length) - shared > allowed:
                    continue
                distance = damerau_levenshtein(normalized, entry.name, allowed)
                if distance == 0 or distance > allowed:
                    continue
                similarity = 1.0 - distance / max(len(normalized), entry.length)
                if similarity < self.min_similarity:
                    continue
                technique = (
                    "transposition"
                    if distance < levenshtein(normalized, entry.name)
                    else "edit-distance"
                )
                matches[entry.name] = self._build_match(
                    normalized, entry.name, technique, distance
                )

        ranked = sorted(
            matches.values(),
            key=lambda match: (match.distance, -match.similarity, match.similar_to),
        )
        return tuple(ranked[: self.max_matches_per_package])

    def scan(self, packages: Iterable[Package]) -> list[Finding]:
        """Return one finding per suspicious dependency name."""

        findings: list[Finding] = []
        for package in packages:
            for match in self.check(package.name, package.ecosystem):
                findings.append(self._finding(package, match))
        return findings

    def _build_match(
        self, name: str, similar_to: str, technique: str, distance: int
    ) -> TyposquatMatch:
        similarity = 1.0 - distance / max(len(name), len(similar_to))
        confidence = similarity
        if technique == "homoglyph":
            confidence = max(confidence, 0.97)
        elif technique == "scope-confusion":
            confidence = max(confidence, 0.93)
        elif technique == "delimiter":
            confidence = max(confidence, 0.92)
        return TyposquatMatch(
            name=name,
            similar_to=similar_to,
            distance=distance,
            similarity=round(similarity, 4),
            technique=technique,
            confidence=round(min(confidence, 1.0), 4),
        )

    @staticmethod
    def _finding(package: Package, match: TyposquatMatch) -> Finding:
        details = match.to_dict()
        details["ecosystem"] = package.ecosystem.slug
        details["declared"] = package.name
        return Finding(
            kind=FindingKind.TYPOSQUAT,
            rule_id=f"typosquat/{match.technique}",
            severity=match.severity,
            package=package,
            title=f"Possible typosquat of {match.similar_to}",
            message=(
                f"{package.name}@{package.version} is {match.technique.replace('-', ' ')} of "
                f"the widely used package {match.similar_to} "
                f"(distance {match.distance}, similarity {match.similarity:.3f})"
            ),
            remediation=(
                f"Confirm the package is intentional; if not, remove it and depend on "
                f"{match.similar_to} instead, then regenerate the lockfile."
            ),
            details=details,
        )
