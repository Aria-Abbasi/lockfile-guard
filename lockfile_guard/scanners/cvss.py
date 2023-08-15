"""CVSS base-score arithmetic for v2 and v3 vectors.

OSV advisories carry severity as CVSS vectors, not as severities, so the
scanner computes base scores itself. The formulas and the round-up rule are
taken from the public CVSS specifications:

* v3: `ISS = 1 - (1-C)(1-I)(1-A)`, `Impact = 6.42 * ISS` for an unchanged
  scope and `7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.02)^15` for a changed
  scope, `Exploitability = 8.22 * AV * AC * PR * UI`, then
  `min(Impact + Exploitability, 10)` (scaled by 1.08 for a changed scope) and
  rounded up to one decimal.
* v2: `Impact = 10.41 * (1 - (1-C)(1-I)(1-A))`,
  `Exploitability = 20 * AV * AC * Au`, and the base score is rounded to the
  nearest decimal.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ..models import Severity

V3_PREFIXES = ("CVSS:3.0", "CVSS:3.1")
V2_PREFIXES = ("CVSS:2.0",)

_V3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_V3_AC = {"L": 0.77, "H": 0.44}
_V3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_V3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_V3_UI = {"N": 0.85, "R": 0.62}
_V3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.66}


class CvssError(ValueError):
    """A CVSS vector is malformed or uses unsupported metrics."""


@dataclass(frozen=True, slots=True)
class CvssResult:
    """A parsed vector and the base score derived from it."""

    version: str
    vector: str
    score: float
    severity: Severity

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity.value,
        }


def score_to_severity(score: float) -> Severity:
    """Map a CVSS base score onto the four-band qualitative rating."""

    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MODERATE
    if score > 0.0:
        return Severity.LOW
    return Severity.UNKNOWN


def roundup(value: float) -> float:
    """CVSS v3 round-up: the smallest one-decimal number >= `value`."""

    scaled = int(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def _split_vector(vector: str) -> tuple[str, dict[str, str]]:
    text = vector.strip()
    if not text:
        raise CvssError("empty CVSS vector")
    parts = text.split("/")
    prefix = parts[0].strip().upper()
    if prefix.startswith("CVSS:"):
        version = prefix.split(":", 1)[1]
        metrics = parts[1:]
    else:
        version = ""
        metrics = parts
    values: dict[str, str] = {}
    for metric in metrics:
        if not metric:
            continue
        if ":" not in metric:
            raise CvssError(f"malformed metric segment: {metric!r}")
        key, _, raw_value = metric.partition(":")
        key = key.strip().upper()
        if key in values:
            raise CvssError(f"duplicate metric {key} in vector")
        values[key] = raw_value.strip().upper()
    return version, values


def _require(values: dict[str, str], key: str, allowed: dict[str, float]) -> float:
    if key not in values:
        raise CvssError(f"missing required metric {key}")
    raw = values[key]
    if raw not in allowed:
        raise CvssError(f"invalid value {raw!r} for metric {key}")
    return allowed[raw]


def base_score(vector: str) -> CvssResult:
    """Compute the base score for a v2 or v3 CVSS vector."""

    version, values = _split_vector(vector)
    if version.startswith("3.") or (version == "" and "PR" in values):
        return _v3_result(vector, values, version)
    if version.startswith("2.") or (version == "" and "AU" in values):
        return _v2_result(vector, values)
    raise CvssError(f"unsupported CVSS version: {version or vector!r}")


def _v3_result(vector: str, values: dict[str, str], version: str = "3.1") -> CvssResult:
    scope = values.get("S", "U")
    if scope not in {"U", "C"}:
        raise CvssError(f"invalid value {scope!r} for metric S")
    av = _require(values, "AV", _V3_AV)
    ac = _require(values, "AC", _V3_AC)
    pr_table = _V3_PR_UNCHANGED if scope == "U" else _V3_PR_CHANGED
    pr = _require(values, "PR", pr_table)
    ui = _require(values, "UI", _V3_UI)
    confidentiality = _require(values, "C", _V3_CIA)
    integrity = _require(values, "I", _V3_CIA)
    availability = _require(values, "A", _V3_CIA)

    iss = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability)
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "C":
        score = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = roundup(min(impact + exploitability, 10.0))
    label = version if version.startswith("3.") else "3.1"
    return CvssResult(
        version=label,
        vector=vector.strip(),
        score=score,
        severity=score_to_severity(score),
    )


def _v2_result(vector: str, values: dict[str, str]) -> CvssResult:
    av = _require(values, "AV", _V2_AV)
    ac = _require(values, "AC", _V2_AC)
    authentication = _require(values, "AU", _V2_AU)
    confidentiality = _require(values, "C", _V2_CIA)
    integrity = _require(values, "I", _V2_CIA)
    availability = _require(values, "A", _V2_CIA)

    impact = 10.41 * (1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability))
    exploitability = 20.0 * av * ac * authentication
    factor = 0.0 if impact == 0 else 1.176
    raw = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * factor
    score = math.floor(max(raw, 0.0) * 10.0 + 0.5) / 10.0
    return CvssResult(
        version="2.0",
        vector=vector.strip(),
        score=score,
        severity=score_to_severity(score),
    )


def severity_from_vector(vector: str) -> Severity | None:
    """Return the severity for a vector, or `None` when it is unsupported."""

    try:
        return base_score(vector).severity
    except CvssError:
        return None
