"""SPDX license identifier handling and expression evaluation.

Lockfiles rarely contain a single clean SPDX identifier: npm packages write
`MIT`, `Apache-2.0`, `(MIT OR Apache-2.0)` or prose such as
`BSD 3-Clause License`. This module canonicalises those spellings and parses
`AND` / `OR` / `WITH` expressions so the policy engine can evaluate them
without guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import AbstractSet, Iterable

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.+:-]*")
_OPERATORS = {"AND", "OR", "WITH"}

LICENSE_IDS: frozenset[str] = frozenset(
    {
        "0BSD",
        "AFL-3.0",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "Apache-1.1",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "BSD-4-Clause",
        "BSL-1.0",
        "BUSL-1.1",
        "CC-BY-3.0",
        "CC-BY-4.0",
        "CC-BY-NC-4.0",
        "CC-BY-NC-SA-4.0",
        "CC-BY-ND-4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "CDDL-1.0",
        "CDDL-1.1",
        "CECILL-2.1",
        "CPAL-1.0",
        "CPL-1.0",
        "EPL-1.0",
        "EPL-2.0",
        "EUPL-1.2",
        "Elastic-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "JSON",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MIT-0",
        "MPL-1.1",
        "MPL-2.0",
        "MS-PL",
        "MS-RL",
        "NCSA",
        "OFL-1.1",
        "OSL-3.0",
        "OpenSSL",
        "PHP-3.01",
        "PSF-2.0",
        "PostgreSQL",
        "Python-2.0",
        "Ruby",
        "SSPL-1.0",
        "Sleepycat",
        "UPL-1.0",
        "Unlicense",
        "W3C",
        "WTFPL",
        "X11",
        "Zlib",
        "ZPL-2.1",
        "Zope-2.1",
    }
)

_CANONICAL_BY_LOWER = {license_id.lower(): license_id for license_id in LICENSE_IDS}

_ALIASES: dict[str, str] = {
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "agpl-3": "AGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "cc0": "CC0-1.0",
    "gpl": "GPL-3.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-3": "GPL-3.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gplv2": "GPL-2.0-only",
    "gplv3": "GPL-3.0-only",
    "isc license": "ISC",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgplv3": "LGPL-3.0-only",
    "mit license": "MIT",
    "mit licence": "MIT",
    "mozilla public license 2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl-2": "MPL-2.0",
    "psf": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "the mit license": "MIT",
    "unlicensed": "Unlicense",
    "zlib/libpng": "Zlib",
}

_LATER_VARIANTS = {
    "GPL-2.0-only": "GPL-2.0-or-later",
    "GPL-3.0-only": "GPL-3.0-or-later",
    "LGPL-2.1-only": "LGPL-2.1-or-later",
    "LGPL-3.0-only": "LGPL-3.0-or-later",
    "AGPL-3.0-only": "AGPL-3.0-or-later",
}


class LicenseExpressionError(ValueError):
    """The license text is not a parsable SPDX expression."""


@dataclass(frozen=True, slots=True)
class LicenseId:
    """A single canonical license identifier."""

    license_id: str

    @property
    def licenses(self) -> frozenset[str]:
        return frozenset({self.license_id})

    def render(self) -> str:
        return self.license_id

    def satisfies(self, allowed: AbstractSet[str]) -> bool:
        return self.license_id in allowed


@dataclass(frozen=True, slots=True)
class LicenseWith:
    """A license identifier qualified by an exception (`A WITH B`)."""

    license_id: str
    exception: str

    @property
    def licenses(self) -> frozenset[str]:
        return frozenset({self.license_id})

    @property
    def compound(self) -> str:
        return f"{self.license_id} WITH {self.exception}"

    def render(self) -> str:
        return self.compound

    def satisfies(self, allowed: AbstractSet[str]) -> bool:
        return self.compound in allowed or self.license_id in allowed


@dataclass(frozen=True, slots=True)
class LicenseAnd:
    """Conjunction: every operand must be satisfied."""

    left: "LicenseNode"
    right: "LicenseNode"

    @property
    def licenses(self) -> frozenset[str]:
        return self.left.licenses | self.right.licenses

    def render(self) -> str:
        return f"({self.left.render()} AND {self.right.render()})"

    def satisfies(self, allowed: AbstractSet[str]) -> bool:
        return self.left.satisfies(allowed) and self.right.satisfies(allowed)


@dataclass(frozen=True, slots=True)
class LicenseOr:
    """Disjunction: at least one operand must be satisfied."""

    left: "LicenseNode"
    right: "LicenseNode"

    @property
    def licenses(self) -> frozenset[str]:
        return self.left.licenses | self.right.licenses

    def render(self) -> str:
        return f"({self.left.render()} OR {self.right.render()})"

    def satisfies(self, allowed: AbstractSet[str]) -> bool:
        return self.left.satisfies(allowed) or self.right.satisfies(allowed)


@dataclass(frozen=True, slots=True)
class UnknownLicense:
    """Text that could not be mapped to a known SPDX identifier."""

    raw: str

    @property
    def licenses(self) -> frozenset[str]:
        return frozenset()

    def render(self) -> str:
        return self.raw

    def satisfies(self, allowed: AbstractSet[str]) -> bool:
        return False


LicenseNode = LicenseId | LicenseWith | LicenseAnd | LicenseOr | UnknownLicense


def canonical_license_id(raw: str) -> str | None:
    """Return the canonical SPDX identifier for `raw`, or `None`."""

    text = raw.strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith("see license in"):
        return None
    if lowered.endswith("+"):
        base = canonical_license_id(text[:-1])
        if base in _LATER_VARIANTS:
            return _LATER_VARIANTS[base]
        if base in {"GPL-2.0-or-later", "GPL-3.0-or-later", "LGPL-2.1-or-later", "LGPL-3.0-or-later"}:
            return base
        return base
    if lowered in _ALIASES:
        return _ALIASES[lowered]
    if lowered in _CANONICAL_BY_LOWER:
        return _CANONICAL_BY_LOWER[lowered]
    normalized = lowered.replace("_", "-")
    if normalized in _CANONICAL_BY_LOWER:
        return _CANONICAL_BY_LOWER[normalized]
    return None


def _tokenize(text: str) -> list[str]:
    tokens = _TOKEN_RE.findall(text)
    if not tokens:
        raise LicenseExpressionError("empty license expression")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._index = 0

    def parse(self) -> LicenseNode:
        node = self._parse_or()
        if self._index != len(self._tokens):
            raise LicenseExpressionError(
                f"unexpected trailing token {self._tokens[self._index]!r}"
            )
        return node

    def _peek(self) -> str | None:
        if self._index >= len(self._tokens):
            return None
        return self._tokens[self._index]

    def _advance(self) -> str:
        token = self._tokens[self._index]
        self._index += 1
        return token

    def _parse_or(self) -> LicenseNode:
        node = self._parse_and()
        while (token := self._peek()) is not None and token.upper() == "OR":
            self._advance()
            node = LicenseOr(node, self._parse_and())
        return node

    def _parse_and(self) -> LicenseNode:
        node = self._parse_factor()
        while (token := self._peek()) is not None and token.upper() == "AND":
            self._advance()
            node = LicenseAnd(node, self._parse_factor())
        return node

    def _parse_factor(self) -> LicenseNode:
        token = self._peek()
        if token is None:
            raise LicenseExpressionError("unexpected end of license expression")
        if token == "(":
            self._advance()
            node = self._parse_or()
            closing = self._peek()
            if closing != ")":
                raise LicenseExpressionError("unbalanced parenthesis in license expression")
            self._advance()
            return node
        if token in "()" or token.upper() in _OPERATORS:
            raise LicenseExpressionError(f"unexpected token {token!r} in license expression")
        identifier = self._advance()
        canonical = canonical_license_id(identifier)
        if canonical is None:
            return UnknownLicense(identifier)
        if (following := self._peek()) is not None and following.upper() == "WITH":
            self._advance()
            exception = self._peek()
            if exception is None or exception.upper() in _OPERATORS or exception in "()":
                raise LicenseExpressionError("WITH requires an exception identifier")
            self._advance()
            return LicenseWith(canonical, exception)
        return LicenseId(canonical)


def parse_expression(text: str) -> LicenseNode:
    """Parse an SPDX license expression into an evaluable tree."""

    return _Parser(_tokenize(text)).parse()


def expression_licenses(text: str) -> frozenset[str]:
    """Return every canonical license identifier referenced by `text`."""

    try:
        return parse_expression(text).licenses
    except LicenseExpressionError:
        return frozenset()


def is_known_expression(text: str) -> bool:
    """True when every identifier in `text` maps to a known SPDX license."""

    try:
        node = parse_expression(text)
    except LicenseExpressionError:
        return False
    if isinstance(node, UnknownLicense):
        return False
    return all(not isinstance(child, UnknownLicense) for child in _walk(node))


def _walk(node: LicenseNode) -> Iterable[LicenseNode]:
    yield node
    if isinstance(node, (LicenseAnd, LicenseOr)):
        yield from _walk(node.left)
        yield from _walk(node.right)


def suggest_license_id(raw: str, *, limit: int = 3) -> list[str]:
    """Return close SPDX identifiers for a mistyped allow/deny entry."""

    import difflib

    return difflib.get_close_matches(raw, sorted(LICENSE_IDS), n=limit, cutoff=0.6)
