"""Typosquat detection: edit distance, homoglyphs, delimiters, and findings."""

from __future__ import annotations

import pytest
from lockfile_guard.models import Ecosystem, FindingKind, Severity
from lockfile_guard.scanners.corpus import CorpusError, load_corpora, parse_corpus_text
from lockfile_guard.scanners.typosquat import (
    TyposquatScanner,
    bag_distance,
    damerau_levenshtein,
    delimiter_skeleton,
    homoglyph_skeleton,
    levenshtein,
)


@pytest.fixture(scope="module")
def corpora():
    return load_corpora()


@pytest.fixture(scope="module")
def scanner(corpora):
    return TyposquatScanner(corpora)


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("kitten", "sitting", 3),
        ("reqeusts", "requests", 1),
        ("lodahs", "lodash", 1),
        ("", "abc", 3),
        ("same", "same", 0),
    ],
)
def test_damerau_levenshtein(left: str, right: str, expected: int) -> None:
    assert damerau_levenshtein(left, right) == expected
    assert damerau_levenshtein(right, left) == expected


def test_damerau_handles_repeated_characters_and_edges() -> None:
    assert damerau_levenshtein("aaa", "a") == 2
    assert damerau_levenshtein("aaaa", "a") == 3
    assert damerau_levenshtein("a", "aaa") == 2
    assert damerau_levenshtein("ab", "ba") == 1


def test_levenshtein_and_bag_distance_bounds() -> None:
    assert levenshtein("abc", "abd") == 1
    assert bag_distance("aab", "abb") == 1
    assert bag_distance("abc", "abc") == 0


def test_delimiter_and_homoglyph_skeletons() -> None:
    assert delimiter_skeleton("python-dateutils") == delimiter_skeleton("python_dateutils")
    assert homoglyph_skeleton("l0dash") == homoglyph_skeleton("lodash")
    assert homoglyph_skeleton("lodash") == homoglyph_skeleton("lodash")


def test_scanner_flags_transposed_pypi_name(scanner: TyposquatScanner) -> None:
    matches = scanner.check("reqeusts", Ecosystem.PYPI)
    assert matches
    assert matches[0].similar_to == "requests"
    assert matches[0].distance == 1
    assert matches[0].technique == "transposition"


def test_scanner_flags_npm_typosquat(scanner: TyposquatScanner) -> None:
    matches = scanner.check("lodahs", Ecosystem.NPM)
    assert matches and matches[0].similar_to == "lodash"


def test_scanner_flags_delimiter_confusion(scanner: TyposquatScanner) -> None:
    matches = scanner.check("python_dateutils", Ecosystem.PYPI)
    assert any(m.similar_to == "python-dateutil" for m in matches)


def test_exact_corpus_names_are_not_flagged(scanner: TyposquatScanner) -> None:
    assert scanner.check("requests", Ecosystem.PYPI) == ()
    assert scanner.check("lodash", Ecosystem.NPM) == ()
    assert scanner.check("@scope/logger", Ecosystem.NPM) == ()


def test_short_names_are_ignored(scanner: TyposquatScanner) -> None:
    assert scanner.check("ab", Ecosystem.PYPI) == ()


def test_scan_produces_high_severity_findings(scanner: TyposquatScanner, make_package) -> None:
    package = make_package("reqeusts", "0.0.1")
    findings = scanner.scan([package])
    assert findings
    finding = findings[0]
    assert finding.kind is FindingKind.TYPOSQUAT
    assert finding.severity in {Severity.HIGH, Severity.CRITICAL}
    assert finding.package is package
    assert "requests" in finding.message


def test_custom_corpus_requires_provenance() -> None:
    with pytest.raises(CorpusError):
        parse_corpus_text("requests\n", ecosystem=Ecosystem.PYPI)


def test_custom_corpus_parses_aliases() -> None:
    corpus = parse_corpus_text(
        "# provenance: test corpus\n# alias: sklean=sklearn\nrequests\nsklearn\n",
        ecosystem=Ecosystem.PYPI,
    )
    assert corpus.count == 2
    assert corpus.alias_target("sklean") == "sklearn"
    assert corpus.is_known("sklearn")
