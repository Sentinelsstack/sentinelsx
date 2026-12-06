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
from pathlib import Path
from typing import Any, Iterable

from . import database as _database

#: Canonical severity vocabulary (shared by every module).
SEVERITIES = ("info", "low", "medium", "high", "critical")

#: Stable ordering/lookup for severity comparisons.
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

#: Confidence vocabulary: how sure the detector is.
CONFIDENCES = ("confirmed", "possible", "low", "medium", "high")

#: Finding workflow states.  ``new`` is the state a detector produces; the
#: rest track the triage of an engagement.
STATUSES = (
    "new",
    "triaged",
    "confirmed",
    "in_remediation",
    "accepted",
    "false_positive",
    "closed",
)

#: Legal status transitions (used by the CLI and the API).
STATUS_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("triaged", "confirmed", "accepted", "false_positive", "closed"),
    "triaged": ("confirmed", "accepted", "false_positive", "closed"),
    "confirmed": ("in_remediation", "accepted", "false_positive", "closed"),
    "in_remediation": ("closed", "accepted"),
    "accepted": ("closed",),
    "false_positive": ("new", "closed"),
    "closed": ("new",),
}

#: Statuses that mean "a human decided this needs no action": triage-aware
#: gating (CI, diff) and the web console treat their findings as suppressed.
TRIAGED_AWAY = ("false_positive", "accepted", "closed")

#: Columns of the CSV export (stable order, spreadsheet-friendly).
EXPORT_COLUMNS = (
    "id",
    "module",
    "category",
    "title",
    "severity",
    "cvss",
    "cvss_source",
    "cvss_vector",
    "confidence",
    "status",
    "target",
    "port",
    "tags",
    "cwe",
    "assignee",
    "occurrence_count",
    "first_seen_at",
    "last_seen_at",
    "discovered_at",
    "fingerprint",
)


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
        cvss: CVSS v3.1 base score.  ``None`` means *unknown* - the score is
            never invented from the severity (see :mod:`sentinelsx.core.cvss`).
        cvss_vector: The vector the score was computed from.
        cvss_source: ``computed`` (from a vector), ``estimated`` (default
            vector of the finding class), ``cve`` (published score) or
            ``none``.
        confidence: How sure the detector is (``confirmed``/``possible``/...).
        status: Workflow state (see :data:`STATUSES`).
        tags: Free-form labels for triage.
        cwe: CWE identifiers.
        references: External references (advisories, docs).
        assignee: Operator responsible for the finding (workflow).
        first_seen_at: ISO-8601 UTC timestamp of the *first* observation.
        last_seen_at: ISO-8601 UTC timestamp of the most recent observation.
        occurrence_count: How often the finding was observed.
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
    cvss_vector: str | None = None
    cvss_source: str = "none"
    confidence: str = ""
    status: str = "new"
    tags: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    assignee: str | None = None
    first_seen_at: str = ""
    last_seen_at: str = ""
    occurrence_count: int = 1
    evidence: str = ""
    remediation: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    discovered_at: str = field(default_factory=_utcnow_iso)
    raw: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.severity = normalise_severity(self.severity)
        self.title = (self.title or "").strip() or "untitled finding"
        if not self.first_seen_at:
            self.first_seen_at = self.discovered_at
        if not self.last_seen_at:
            self.last_seen_at = self.discovered_at
        if self.cvss is not None and self.cvss_source == "none":
            # a score without a stated source: "computed" when a vector was
            # supplied, otherwise it is an estimate
            self.cvss_source = "computed" if self.cvss_vector else "estimated"
        if self.confidence and self.confidence not in CONFIDENCES:
            self.confidence = "possible"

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


def _merge_duplicates(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse observations that share a :attr:`Finding.fingerprint`.

    A single run can report the same issue more than once (for example the
    same header checked by two probes). Storing that as several rows inflates
    every count, so identical fingerprints are merged here instead: the
    severity is the worst observed, tags/references are unioned, the newest
    ``last_seen_at`` wins and ``occurrence_count`` records how many
    observations were folded together. Findings from *different* runs are
    never merged - baseline diffing depends on one row per run.
    """
    merged: dict[str, Finding] = {}
    for finding in findings:
        current = merged.get(finding.fingerprint)
        if current is None:
            merged[finding.fingerprint] = finding
        else:
            merged[finding.fingerprint] = _merge_pair(current, finding)
    return list(merged.values())


def _merge_pair(current: Finding, other: Finding) -> Finding:
    """Combine two observations of one issue without losing information."""
    from dataclasses import replace

    tags = list(dict.fromkeys([*(current.tags or []), *(other.tags or [])]))
    references = list(
        dict.fromkeys([*(current.references or []), *(other.references or [])])
    )
    severity = current.severity
    if SEVERITY_RANK.get(other.severity, 0) > SEVERITY_RANK.get(severity, 0):
        severity = other.severity
    evidence = current.evidence or ""
    if len(other.evidence or "") > len(evidence):
        evidence = other.evidence
    return replace(
        current,
        severity=severity,
        evidence=evidence,
        tags=tags,
        references=references,
        cwe=current.cwe or other.cwe,
        last_seen_at=max(current.last_seen_at or "", other.last_seen_at or ""),
        occurrence_count=(current.occurrence_count or 1)
        + (other.occurrence_count or 1),
    )


def save_findings(findings: Iterable[Finding], run_id: int | None = None) -> int:
    """Persist findings into the ``findings`` table. Returns rows written.

    *run_id* records the producing run (e.g. ``scans.id``) so consecutive
    runs of a target can be diffed later. Never raises: a findings regression
    should not take down a running scan/CLI command.

    Duplicate observations *within this call* (same :attr:`Finding.fingerprint`)
    collapse into one row with ``occurrence_count`` set, so the return value is
    the number of distinct issues stored rather than the number passed in.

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
            unique = _merge_duplicates(findings)
            session.add_all(
                [
                    _database.FindingRecord.from_finding(finding, run_id)
                    for finding in unique
                ]
            )
            session.commit()
            return len(unique)
        finally:
            session.close()
    except Exception as exc:  # noqa: BLE001 - persistence must never abort the tool
        _LAST_PERSIST_ERROR = f"{type(exc).__name__}: {exc}"
        return -1


def last_persistence_error() -> str | None:
    """Return the reason of the last failed :func:`save_findings` call."""
    return _LAST_PERSIST_ERROR


def latest_status_by_fingerprint(
    fingerprints: Iterable[str], chunk: int = 400
) -> dict[str, str]:
    """Return the newest workflow status of each issue fingerprint.

    Triage happens on a persisted row, but the same issue can be observed by
    later runs (a new row with status ``new``).  Gating therefore asks "has an
    operator already decided about this issue?" rather than "is this run's row
    triaged?".  Later rows win, so re-opening a finding takes effect.

    Never raises: on a database problem the caller simply sees no overrides.
    """
    wanted = [fp for fp in dict.fromkeys(fingerprints) if fp]
    if not wanted:
        return {}
    try:
        from sqlalchemy import select

        if _database.SessionLocal is None:
            _database.init_db()
        record = _database.FindingRecord
        statuses: dict[str, str] = {}
        session = _database.get_session()
        try:
            for start in range(0, len(wanted), chunk):
                batch = wanted[start : start + chunk]
                rows = session.execute(
                    select(record.fingerprint, record.status)
                    .where(record.fingerprint.in_(batch))
                    .order_by(record.discovered_at.asc())
                ).all()
                for fingerprint, status in rows:
                    statuses[fingerprint] = status or "new"
        finally:
            session.close()
        return statuses
    except Exception as exc:  # noqa: BLE001 - gating must not crash on a DB hiccup
        _LAST_PERSIST_ERROR = f"{type(exc).__name__}: {exc}"
        return {}


def split_triaged(
    findings: Iterable[Finding],
    statuses: dict[str, str] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Split *findings* into ``(active, triaged_away)``.

    A finding is triaged away when an operator marked any observation of that
    issue ``false_positive``/``accepted``/``closed``.  Callers can pass a
    precomputed :func:`latest_status_by_fingerprint` map to avoid one query
    per item; fresh findings without a persisted row fall back to their own
    ``status`` field.
    """
    items = list(findings)
    if statuses is None:
        statuses = latest_status_by_fingerprint(f.fingerprint for f in items)
    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in items:
        status = statuses.get(finding.fingerprint, finding.status)
        if status in TRIAGED_AWAY:
            suppressed.append(finding)
        else:
            active.append(finding)
    return active, suppressed


def render_findings(
    findings: Iterable[Finding],
    fmt: str = "jsonl",
) -> str:
    """Render *findings* as JSON Lines or CSV text (in-memory export)."""
    items = list(findings)
    fmt = (fmt or "jsonl").lower()
    if fmt == "jsonl":
        return "".join(
            json.dumps(finding.to_dict(), ensure_ascii=False) + "\n"
            for finding in items
        )
    if fmt == "csv":
        import csv
        import io

        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=EXPORT_COLUMNS)
        writer.writeheader()
        for finding in items:
            row = finding.to_dict()
            row["tags"] = ";".join(finding.tags or [])
            row["cwe"] = ";".join(finding.cwe or [])
            writer.writerow({key: row.get(key) for key in EXPORT_COLUMNS})
        return buffer.getvalue()
    raise ValueError(f"unknown export format {fmt!r} (expected jsonl or csv)")


def export_findings(
    findings: Iterable[Finding],
    path: str | Path,
    fmt: str = "jsonl",
) -> int:
    """Write *findings* to *path* as JSON Lines or CSV; returns rows written.

    JSONL keeps the full canonical record (including ``raw`` evidence) and is
    the format to script against; CSV has a stable column set for spreadsheets
    with list fields joined by ``;``.
    """
    items = list(findings)
    text = render_findings(items, fmt)
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return len(items)


def load_runs(
    target: str,
    module: str = "scan",
    limit: int = 2,
) -> list[tuple[int, list[Finding]]]:
    """Group persisted findings by run for *target* (Phase-2 diffing).

    Returns up to *limit* ``(run_id, findings)`` tuples ordered **outdated
    first**: index ``0`` is the older baseline, index ``-1`` the newest run.
    Findings without a ``run_id`` (e.g. plugin emissions) are excluded.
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


def get_finding(finding_id: str) -> Finding | None:
    """Return the persisted finding with *finding_id* (or ``None``)."""
    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        row = session.get(_database.FindingRecord, str(finding_id))
        return _row_to_finding(row) if row is not None else None
    finally:
        session.close()


def apply_triage(
    finding_ids: Iterable[str],
    status: str | None = None,
    add_tags: Iterable[str] = (),
    remove_tags: Iterable[str] = (),
    assignee: str | None = None,
    clear_assignee: bool = False,
    actor: str = "cli",
    ip: str = "127.0.0.1",
    note: str = "",
) -> tuple[int, list[str]]:
    """Update the triage fields of persisted findings.

    Applies a workflow *status* (validated against
    :data:`STATUS_TRANSITIONS`), tag additions/removals and an assignee to
    every id in *finding_ids*.  An optional *note* (max 2000 chars) is
    appended to the audit detail as operator justification, so a change can
    carry context without a separate comment system.  Returns
    ``(updated_count, errors)`` - unknown ids and illegal transitions are
    reported per finding instead of aborting the batch, so a script can triage
    a whole selection.

    Every effective change is written to the audit log as
    ``findings.triage`` (actor, finding id, old -> new status, tag/assignee
    changes and the note).  Auditing is best effort: an unwritable log never
    blocks the mutation.

    Raises:
        ValueError: when *status* is not a known status or *note* is too long.
    """
    if status is not None and status not in STATUSES:
        raise ValueError(
            f"unknown status '{status}' (expected one of: {', '.join(STATUSES)})"
        )
    note = " ".join(str(note or "").split())
    if len(note) > 2000:
        raise ValueError("note must be at most 2000 characters")
    tags_add = {str(t).strip() for t in add_tags if str(t).strip()}
    tags_drop = {str(t).strip() for t in remove_tags if str(t).strip()}
    ids = [str(i) for i in finding_ids]
    errors: list[str] = []
    updated = 0
    audit_events: list[tuple[str, str]] = []

    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        for finding_id in ids:
            row = session.get(_database.FindingRecord, finding_id)
            if row is None:
                errors.append(f"{finding_id}: no such finding")
                continue
            old_status = row.status or "new"
            changes: list[str] = []
            if status is not None and status != row.status:
                allowed = STATUS_TRANSITIONS.get(row.status or "new", ())
                if status not in allowed:
                    errors.append(
                        f"{finding_id}: cannot move {row.status!r} -> {status!r} "
                        f"(allowed: {', '.join(allowed) or 'none'})"
                    )
                    continue
                row.status = status
                changes.append(f"status {old_status}->{status}")
            if tags_add or tags_drop:
                current = {t for t in _decode_list(row.tags)}
                before = set(current)
                current |= tags_add
                current -= tags_drop
                row.tags = json.dumps(sorted(current))
                added = sorted(current - before)
                removed = sorted(before - current)
                if added:
                    changes.append("tags +" + ",".join(added))
                if removed:
                    changes.append("tags -" + ",".join(removed))
            if assignee is not None:
                row.assignee = assignee or None
                changes.append(f"assignee {assignee or '-'}")
            elif clear_assignee:
                row.assignee = None
                changes.append("assignee -")
            if note:
                changes.append(f"note: {note}")
            updated += 1
            if changes:
                audit_events.append((finding_id, "; ".join(changes)))
        session.commit()
    finally:
        session.close()
    for finding_id, detail in audit_events:
        _audit_triage(actor, finding_id, detail, ip)
    return updated, errors


def _audit_triage(actor: str, finding_id: str, detail: str, ip: str) -> None:
    """Append one ``findings.triage`` audit event (never raises)."""
    try:
        from .audit import log_event

        log_event(
            user=actor or "unknown",
            action="findings.triage",
            details=f"{finding_id}: {detail}",
            ip=ip,
        )
    except Exception:  # noqa: BLE001 - auditing must never block a triage
        return


def _apply_filters(
    query: Any,
    module: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    category: str | None = None,
    status: str | None = None,
    confidence: str | None = None,
    tag: str | None = None,
    assignee: str | None = None,
    run_id: int | None = None,
) -> Any:
    """Apply the shared findings filters to a SQLAlchemy query.

    ``tag`` is a JSON-array column, so it is matched with a ``LIKE``
    prefilter (a superset); callers that need exactness re-check the decoded
    list on the returned page.
    """
    record = _database.FindingRecord
    if module:
        query = query.filter(record.module == module)
    if severity:
        query = query.filter(record.severity == normalise_severity(severity))
    if category:
        query = query.filter(record.category == category)
    if target:
        query = query.filter(record.target.startswith(target))
    if status:
        query = query.filter(record.status == status)
    if confidence:
        query = query.filter(record.confidence == confidence)
    if tag:
        query = query.filter(record.tags.like(f'%"{tag}"%'))
    if assignee:
        query = query.filter(record.assignee == assignee)
    if run_id is not None:
        query = query.filter(record.run_id == int(run_id))
    return query


def load_findings(
    module: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    category: str | None = None,
    limit: int | None = None,
    offset: int = 0,
    status: str | None = None,
    confidence: str | None = None,
    tag: str | None = None,
    assignee: str | None = None,
    run_id: int | None = None,
) -> list[Finding]:
    """Query persisted findings into canonical :class:`Finding` objects.

    Args:
        module: Filter by producing module.
        severity: Filter by normalised severity (exact match).
        target: Substring match against the target column.
        category: Filter by category (exact match).
        limit: Maximum number of rows (newest first); ``0``/``None`` = all.
        offset: Skip the newest *offset* matching rows (pagination).
        status: Filter by workflow state.
        confidence: Filter by detector confidence.
        tag: Filter by tag (exact match on the decoded list).
        assignee: Filter by the current assignee (exact match).
        run_id: Filter by producing run (the id shown by ``sentinelsx runs``).
    """
    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        query = _apply_filters(
            session.query(_database.FindingRecord),
            module=module,
            severity=severity,
            target=target,
            category=category,
            status=status,
            confidence=confidence,
            tag=tag,
            assignee=assignee,
            run_id=run_id,
        )
        query = query.order_by(_database.FindingRecord.discovered_at.desc())
        if offset and int(offset) > 0:
            query = query.offset(int(offset))
        if limit:
            query = query.limit(int(limit))
        rows = query.all()
        if tag:
            rows = [row for row in rows if tag in _decode_list(row.tags)]
        return [_row_to_finding(row) for row in reversed(rows)]
    finally:
        session.close()


def _ordered(counts: dict[str, int], keys: tuple[str, ...]) -> dict[str, int]:
    """Return non-zero counts in *keys* order, followed by unexpected keys."""
    ordered = {key: counts[key] for key in keys if counts.get(key)}
    ordered.update(
        {key: value for key, value in counts.items() if key not in keys and value}
    )
    return ordered


def count_findings(
    module: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    category: str | None = None,
    status: str | None = None,
    confidence: str | None = None,
    tag: str | None = None,
    assignee: str | None = None,
    run_id: int | None = None,
) -> int:
    """Count findings matching the shared filters (for API pagination)."""
    from sqlalchemy import func

    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        record = _database.FindingRecord
        query = _apply_filters(
            session.query(func.count()).select_from(record),
            module=module,
            severity=severity,
            target=target,
            category=category,
            status=status,
            confidence=confidence,
            tag=tag,
            assignee=assignee,
            run_id=run_id,
        )
        return int(query.scalar() or 0)
    finally:
        session.close()


def summarize_findings(
    module: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    category: str | None = None,
    status: str | None = None,
    confidence: str | None = None,
    tag: str | None = None,
    assignee: str | None = None,
    run_id: int | None = None,
) -> dict[str, Any]:
    """Aggregate counts by severity, status, module and confidence.

    Uses the same filters as :func:`load_findings`, so the dashboard chips and
    the table always describe the same selection.  ``dismissed`` is the number
    of findings in a triaged-away state.  Zero counts are omitted from the
    per-key maps (the total still covers them).
    """
    from collections import Counter

    from sqlalchemy import func

    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        record = _database.FindingRecord
        filters: dict[str, Any] = {
            "module": module,
            "severity": severity,
            "target": target,
            "category": category,
            "status": status,
            "confidence": confidence,
            "tag": tag,
            "assignee": assignee,
            "run_id": run_id,
        }
        counts: dict[str, Counter[str]] = {}
        if tag:
            # The SQL LIKE prefilter is a superset for JSON tags: re-check the
            # decoded lists before counting (same rule as load_findings).
            query = _apply_filters(
                session.query(
                    record.severity,
                    record.status,
                    record.module,
                    record.confidence,
                    record.tags,
                ),
                **filters,
            )
            rows = [
                (row.severity, row.status, row.module, row.confidence)
                for row in query.all()
                if tag in _decode_list(row.tags)
            ]
            counts["severity"] = Counter(str(row[0] or "unknown") for row in rows)
            counts["status"] = Counter(str(row[1] or "unknown") for row in rows)
            counts["module"] = Counter(str(row[2] or "unknown") for row in rows)
            counts["confidence"] = Counter(str(row[3] or "unknown") for row in rows)
        else:
            # The grouped columns have different value types; the explicit
            # annotation keeps the tuple iterable for the type checker.
            grouped: tuple[tuple[str, Any], ...] = (
                ("severity", record.severity),
                ("status", record.status),
                ("module", record.module),
                ("confidence", record.confidence),
            )
            for key, column in grouped:
                query = _apply_filters(
                    session.query(column, func.count()).group_by(column), **filters
                )
                counts[key] = Counter(
                    {str(value or "unknown"): int(total) for value, total in query.all()}
                )
        by_status = _ordered(dict(counts["status"]), STATUSES)
        return {
            "total": int(sum(counts["severity"].values())),
            "dismissed": sum(by_status.get(state, 0) for state in TRIAGED_AWAY),
            "by_severity": _ordered(dict(counts["severity"]), SEVERITIES),
            "by_status": by_status,
            "by_module": _ordered(dict(counts["module"]), ()),
            "by_confidence": _ordered(dict(counts["confidence"]), CONFIDENCES),
        }
    finally:
        session.close()


def prune_findings(
    before: Any,
    target: str | None = None,
    only_dismissed: bool = False,
    dry_run: bool = True,
) -> tuple[int, int]:
    """Count (and optionally delete) findings last seen before *before*.

    ``last_seen_at`` is preferred, falling back to ``discovered_at`` for legacy
    rows that never got a last-seen timestamp.  Returns ``(matched, deleted)``;
    ``deleted`` is always 0 in dry-run mode.  Rows are only removed when
    *dry_run* is false, and the caller is responsible for auditing the action.
    """
    from sqlalchemy import and_, func, or_

    if _database.SessionLocal is None:
        _database.init_db()
    session = _database.get_session()
    try:
        record = _database.FindingRecord
        condition = [
            or_(
                record.last_seen_at < before,
                and_(
                    record.last_seen_at.is_(None),
                    record.discovered_at < before,
                ),
            )
        ]
        if target:
            condition.append(record.target.startswith(target))
        if only_dismissed:
            condition.append(record.status.in_(TRIAGED_AWAY))
        matched = int(
            session.query(func.count())
            .select_from(record)
            .filter(*condition)
            .scalar()
            or 0
        )
        deleted = 0
        if not dry_run and matched:
            deleted = int(
                session.query(record)
                .filter(*condition)
                .delete(synchronize_session=False)
            )
            session.commit()
        return matched, deleted
    finally:
        session.close()


def _decode_list(value: Any) -> list[str]:
    """Decode a JSON list column into a list of strings."""
    if not value:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    try:
        loaded = json.loads(str(value))
    except (json.JSONDecodeError, ValueError):
        return []
    if isinstance(loaded, list):
        return [str(v) for v in loaded]
    return []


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
        cvss_vector=getattr(row, "cvss_vector", None),
        cvss_source=getattr(row, "cvss_source", "none") or "none",
        confidence=getattr(row, "confidence", "") or "",
        status=getattr(row, "status", "new") or "new",
        tags=_decode_list(getattr(row, "tags", "")),
        cwe=_decode_list(getattr(row, "cwe", "")),
        references=_decode_list(getattr(row, "references", "")),
        first_seen_at=(
            row.first_seen_at.isoformat()
            if getattr(row, "first_seen_at", None)
            else ""
        ),
        last_seen_at=(
            row.last_seen_at.isoformat()
            if getattr(row, "last_seen_at", None)
            else ""
        ),
        occurrence_count=int(getattr(row, "occurrence_count", 1) or 1),
        assignee=getattr(row, "assignee", None),
        evidence=row.evidence or "",
        remediation=row.remediation or "",
        id=row.id,
        discovered_at=row.discovered_at.isoformat() if row.discovered_at else "",
        raw=raw,
    )
