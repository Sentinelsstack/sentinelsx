"""CVSS v3.1 base score computation.

The findings spine used to assign a *fabricated* score (``DEFAULT_CVSS``)
purely from the severity - a missing ``Referrer-Policy`` header was reported
as "CVSS 8.2".  This module implements the real CVSS v3.1 base score so a
finding can carry a vector and a score that means something.

Reference: CVSS v3.1 specification (FIRST), section "Base Score".

Example::

    score = base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    score  # 9.8
"""

from __future__ import annotations

import math
from typing import Any

#: Metric weights (CVSS v3.1 spec, table "Base Score").
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

#: The metric keys a vector must carry.
REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    """The vector string is malformed or uses an unknown metric value."""


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v3.1 vector string into a metric mapping.

    Raises:
        CvssError: when the vector is malformed or a value is unknown.
    """
    text = str(vector or "").strip()
    if not text:
        raise CvssError("empty CVSS vector")
    parts = text.split("/")
    if parts[0].upper() not in ("CVSS:3.1", "CVSS:3.0"):
        raise CvssError("vector must start with 'CVSS:3.1'")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"malformed metric '{part}'")
        key, _, value = part.partition(":")
        key = key.strip().upper()
        value = value.strip().upper()
        if key in metrics:
            raise CvssError(f"duplicate metric '{key}'")
        metrics[key] = value
    missing = [m for m in REQUIRED_METRICS if m not in metrics]
    if missing:
        raise CvssError(f"missing metrics: {', '.join(missing)}")
    return metrics


def _roundup(value: float) -> float:
    """CVSS v3.1 "Roundup" (round to one decimal, always up)."""
    return math.ceil(value * 10) / 10


def base_score(vector: str) -> float:
    """Return the CVSS v3.1 base score of *vector* (0.0 - 10.0).

    Raises:
        CvssError: when the vector is malformed.
    """
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
        ui = _UI[m["UI"]]
        c = _CIA[m["C"]]
        i = _CIA[m["I"]]
        a = _CIA[m["A"]]
    except KeyError as exc:
        raise CvssError(f"unknown metric value: {exc.args[0]}") from exc

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10)
    else:
        raw = min(impact + exploitability, 10)
    return _roundup(raw)


def severity_for(score: float) -> str:
    """Map a CVSS base score to the qualitative severity rating."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


#: Default vectors per finding class.
#:
#: These are *base* vectors for the typical case of the defect (network
#: reachable, no privileges, no user interaction).  An analyst can refine
#: them per engagement; the finding records which source was used so a
#: report never presents an estimate as a measurement.
DEFAULT_VECTORS: dict[str, str] = {
    "sqli_error_based": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli_boolean_based": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "sqli_time_based": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "nosql_operator_injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "nosql_auth_bypass": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "nosql_time_based": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "reflected_xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "reflected_xss_form": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "lfi": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "open_redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
    "insecure_cookie": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "missing_security_header": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
}


def default_vector(finding_type: str) -> str | None:
    """Return the default vector for a finding *type* (or ``None``)."""
    return DEFAULT_VECTORS.get(finding_type)


def score_finding(
    finding_type: str, vector: str | None = None
) -> tuple[float | None, str | None, str]:
    """Return ``(score, vector, source)`` for a finding.

    * an explicit *vector* is used as given (``source="computed"``);
    * otherwise the default vector of the finding class is used
      (``source="estimated"``);
    * without any vector the score stays unknown (``source="none"``) - the
      finding is **not** given an invented score.
    """
    if vector:
        try:
            return base_score(vector), vector, "computed"
        except CvssError:
            return None, None, "none"
    default = default_vector(finding_type)
    if not default:
        return None, None, "none"
    try:
        return base_score(default), default, "estimated"
    except CvssError:  # pragma: no cover - the catalogue is validated by tests
        return None, None, "none"


def describe(vector: str) -> dict[str, Any]:
    """Return a breakdown of *vector* (metrics, score, severity)."""
    metrics = parse_vector(vector)
    score = base_score(vector)
    return {
        "vector": vector,
        "metrics": metrics,
        "score": score,
        "severity": severity_for(score),
    }


__all__ = [
    "CvssError",
    "DEFAULT_VECTORS",
    "base_score",
    "default_vector",
    "describe",
    "parse_vector",
    "score_finding",
    "severity_for",
]
