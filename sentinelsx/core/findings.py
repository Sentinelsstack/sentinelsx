"""Canonical cross-module security findings (Phase 1 of the findings spine).

Every analysis module (network scan, web app testing, defensive assessment,
recon, password audit) keeps its own native result shape, but each maps to the
shared :class:`Finding` record at the persistence boundary (see
:mod:`sentinelsx.core.finding_map`). Findings persist in the ``findings``
table, power the ``sentinelsx findings`` CLI and summary, and — once there
are multiple runs — enable baseline diffing (Phase 2).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from . import database as _database

#: Canonical severity vocabulary (shared by every module).
SEVERITIES = ("info", "low", "medium", "high", "critical")

#: Stable ordering/lookup for severity comparisons.
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

#: Default CVSS estimate used when a module does not supply a real score.
DEFAULT_CVSS = {
    "info": 0.0,
    "low": 3.6,
    "medium": 6.0,
    "high": 8.2,
    "critical": 9.8,
}


def _utcnow_iso() -> str:
    return _database.now_utc_iso()


@dataclass
class Finding:
    """A single security finding in the canonical cross-module shape.

    Attributes:
        module: Producing family: ``scan``, ``webapp``, ``defensive``,
            ``recon`` or ``password``.
        category: What kind of issue: ``port``, ``host``, ``service-script``,
            ``web-vuln``, ``vulnerability``, ``credential``, ``hash-cracked``,
            ``technology``, ``zone-transfer``, ...
        title: Short human-readable summary (one line).
        severity: One of :data:`SEVERITIES` (normalised on construction).
        target: Host, IP or URL the finding applies to.
        port: Network port when applicable (``None`` otherwise).
        cvss: CVSS base score estimate (defaults from severity when unset).
        evidence: Raw, self-contained evidence text (banner, header, probe
            output). Secrets (cracked passwords) are deliberately **never**
            written here.
        remediation: Suggested fix, when known.
        id: UUID identifying this individual observation.
        discovered_at: ISO-8601 UTC timestamp of discovery.
        raw: Optional module-specific source data (excluded from rendering;
            stored in the row for later analysis). Callers must not put
            secrets in ``raw`` after mapping.
    """

    module: str
    category: str
    title: str
    severity: str = "info"
    target: str = ""
    port: int | None = None
    cvss: float | None = None
    evidence: str = ""
    remediation: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    discovered_at: str = field(default_factory=_utcnow_iso)
    raw: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.severity = normalise_severity(self.severity)
        if self.cvss is None:
            self.cvss = DEFAULT_CVSS[self.severity]
        self.title = (self.title or "").strip() or "untitled finding"

    # -- helpers ------------------------------------------------------------

    @property
    def fingerprint(self) -> str:
        """Stable identity of *what* was found (ignores when/who).

        Two findings with the same fingerprint across different runs are the
        same issue - this is the join key Phase-2 diffing will use.
        """
        payload = "|".join(
            (
                self.module,
                self.target,
                "" if self.port is None else str(self.port),
                self.category,
                self.title,
            )
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def rank(self) -> int:
        """Severity as a comparable integer (0 = info ... 4 = critical)."""
        return SEVERITY_RANK.get(self.severity, 0)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable dict (fingerprint included)."""
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        """Tolerant builder from a persisted/rendered dict.

        Unknown keys are ignored, missing keys get defaults and ``port`` is
        coerced to ``int | None`` when possible.
        """
        port = data.get("port")
        if isinstance(port, str):
            digits = "".join(ch for ch in port if ch.isdigit())
            port = int(digits) if digits else None
        raw = data.get("raw")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw) if raw else None
            except (json.JSONDecodeError, ValueError):  # pragma: no cover
                raw = {"raw_text": raw}
        known = {f for f in cls.__dataclass_fields__ if f in data}
        kwargs = {key: data[key] for key in known}
        kwargs["port"] = port if isinstance(port, int) else None
        kwargs.setdefault("category", "unknown")
        kwargs.setdefault("title", "")
        if "raw" not in kwargs:
            kwargs["raw"] = raw
        return cls(**kwargs)


def normalise_severity(value: Any) -> str:
    """Map module-specific severities onto :data:`SEVERITIES`.

    Unknown/emergency values degrade to ``info`` rather than raising, so one
    chatty module can never crash the persistence path.
    """
    name = str(value or "info").strip().lower()
    aliases = {
        "none": "info",
        "informational": "info",
        "warning": "low",
        "moderate": "medium",
        "severe": "high",
    }
    return aliases.get(name, name if name in SEVERITIES else "info")


def summarize(findings: Iterable[Finding]) -> dict[str, Any]:
    """Counts by severity (incl. zero entries) for report/GUI rendering."""
    by_severity = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        by_severity[normalise_severity(finding.severity)] += 1
    return {"total": sum(by_severity.values()), "by_severity": by_severity}


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """Drop repeated fingerprints, keeping the earliest occurrence."""
    seen: set[str] = set()
    kept: list[Finding] = []
    for finding in findings:
        if finding.fingerprint in seen:
            continue
        seen.add(finding.fingerprint)
        kept.append(finding)
    return kept


# -- persistence ---------------------------------------------------------------

#: Reason of the most recent failed :func:`save_findings` call.
_LAST_PERSIST_ERROR: str | None = None


def save_findings(findings: Iterable[Finding], run_id: int | None = None) -> int:
    """Persist findings into the ``findings`` table. Returns rows written.

    *run_id* records the producing run (e.g. ``scans.id``) so consecutive
    runs of a target can be diffed later. Never raises: a findings regression
    should not take down a running scan/CLI command.

    A *failure* returns ``-1`` (not ``0``) so callers can tell "nothing to
    save" from "the database refused the write" - the reason is available via
    :func:`last_persistence_error`.
    """
    global _LAST_PERSIST_ERROR
    _LAST_PERSIST_ERROR = None
    try:
        if _database.SessionLocal is None:
            _database.init_db()
        session = _database.get_session()
        try:
            count = 0
            for finding in findings:
                session.add(_database.FindingRecord.from_finding(finding, run_id))
                count += 1
            session.commit()
            return count
        finally:
            session.close()
    except Exception as exc:  # noqa: BLE001 - persistence must never abort the tool
        _LAST_PERSIST_ERROR = f"{type(exc).__name__}: {exc}"
        return -1


def last_persistence_error() -> str | None:
    """Return the reason of the last failed :func:`save_findings` call."""
    return _LAST_PERSIST_ERROR


def load_runs(
    target: str,
    module: str = "scan",
    limit: int = 2,
) -> list[tuple[int, list[Finding]]]:
    """Group persisted findings by run for *target* (Phase-2 diffing).

    Returns up to *limit* ``(run_id, findings)`` tuples ordered **outdated
    first**: index ``0`` is the older baseline, index ``-1`` the newest run.
    Runs with no ``run_id`` (non-scan modules) are excluded.
    """
    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        rows = (
            session.query(_database.FindingRecord)
            .filter(
                _database.FindingRecord.target == target,
                _database.FindingRecord.module == module,
                _database.FindingRecord.run_id.isnot(None),
            )
            .order_by(_database.FindingRecord.run_id.desc())
            .all()
        )
    finally:
        session.close()

    grouped: dict[int, list[Finding]] = {}
    for row in rows:
        grouped.setdefault(int(row.run_id), []).append(_row_to_finding(row))
    runs = sorted(grouped.items())  # ascending run id == chronological
    return runs[-int(limit):] if limit else runs


def load_findings(
    module: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    category: str | None = None,
    limit: int | None = None,
) -> list[Finding]:
    """Query persisted findings into canonical :class:`Finding` objects.

    Args:
        module: Filter by producing module.
        severity: Filter by normalised severity (exact match).
        target: Substring match against the target column.
        category: Filter by category (exact match).
        limit: Maximum number of rows (newest first).
    """
    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        query = session.query(_database.FindingRecord)
        if module:
            query = query.filter(_database.FindingRecord.module == module)
        if severity:
            query = query.filter(
                _database.FindingRecord.severity == normalise_severity(severity)
            )
        if category:
            query = query.filter(_database.FindingRecord.category == category)
        if target:
            query = query.filter(_database.FindingRecord.target.startswith(target))
        rows = query.order_by(
            _database.FindingRecord.discovered_at.desc(),
        ).all()
        if limit:
            # rows are newest-first, so the *head* holds the newest entries
            rows = rows[: int(limit)]
        return [_row_to_finding(row) for row in reversed(rows)]
    finally:
        session.close()


def _row_to_finding(row: Any) -> Finding:
    raw: Any = None
    if getattr(row, "raw", ""):
        try:
            raw = json.loads(row.raw)
        except (json.JSONDecodeError, ValueError):
            raw = {"raw_text": row.raw}
    return Finding(
        module=row.module,
        category=row.category,
        title=row.title,
        severity=row.severity,
        target=row.target,
        port=row.port,
        cvss=row.cvss,
        evidence=row.evidence or "",
        remediation=row.remediation or "",
        id=row.id,
        discovered_at=row.discovered_at.isoformat() if row.discovered_at else "",
        raw=raw,
    )
