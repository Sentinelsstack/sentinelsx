"""Tests for the findings model v2 (real CVSS, triage workflow, reports).

Covers:

* :mod:`sentinelsx.core.cvss` - the CVSS v3.1 base score against the
  official FIRST specification examples;
* the new :class:`~sentinelsx.core.findings.Finding` fields (no fabricated
  score, workflow status, tags, confidence, first/last seen);
* schema v3 -> v4 migration on a pre-existing database;
* triage mutations (status transitions, tags, assignee) with their errors;
* the ``findings`` CLI triage flags and exit codes;
* the report layer's canonical-dialect normalisation.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sentinelsx.core import cvss, database
from sentinelsx.core import findings as F
from sentinelsx.core.database import init_db

# -- CVSS v3.1 -----------------------------------------------------------------

#: Official base-score examples from the CVSS v3.1 specification.
SPEC_VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", 4.3),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


@pytest.mark.parametrize(("vector", "expected"), SPEC_VECTORS)
def test_cvss_matches_specification_examples(vector: str, expected: float) -> None:
    assert cvss.base_score(vector) == expected


def test_cvss_severity_bands() -> None:
    assert cvss.severity_for(9.8) == "critical"
    assert cvss.severity_for(9.0) == "critical"
    assert cvss.severity_for(8.9) == "high"
    assert cvss.severity_for(7.0) == "high"
    assert cvss.severity_for(4.0) == "medium"
    assert cvss.severity_for(3.9) == "low"
    assert cvss.severity_for(0.1) == "low"
    assert cvss.severity_for(0.0) == "info"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # missing CVSS:3.1 prefix
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing metric
        "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad value
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
    ],
)
def test_cvss_rejects_malformed_vectors(bad: str) -> None:
    with pytest.raises(cvss.CvssError):
        cvss.base_score(bad)


def test_every_default_vector_is_valid() -> None:
    for finding_type, vector in cvss.DEFAULT_VECTORS.items():
        score, _, source = cvss.score_finding(finding_type)
        assert source == "estimated", finding_type
        assert score is not None and 0.0 <= score <= 10.0, finding_type
        # the catalogue and the computed score must agree
        assert score == cvss.base_score(vector), finding_type


def test_score_finding_prefers_an_explicit_vector() -> None:
    score, vector, source = cvss.score_finding(
        "sqli_error_based", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    )
    assert (score, source) == (7.5, "computed")
    assert vector is not None and vector.startswith("CVSS:3.1/")


def test_score_finding_without_a_vector_is_unknown() -> None:
    score, vector, source = cvss.score_finding("something_unmapped")
    assert (score, vector, source) == (None, None, "none")


# -- Finding model -------------------------------------------------------------


def test_finding_has_no_invented_score() -> None:
    finding = F.Finding(module="defensive", category="hardening", title="x")
    assert finding.cvss is None
    assert finding.cvss_vector is None
    assert finding.cvss_source == "none"


def test_finding_workflow_defaults() -> None:
    finding = F.Finding(module="scan", category="port", title="x")
    assert finding.status == "new"
    assert finding.confidence == ""
    assert finding.tags == []
    assert finding.cwe == []
    assert finding.references == []
    assert finding.occurrence_count == 1
    assert finding.first_seen_at == finding.discovered_at
    assert finding.last_seen_at == finding.discovered_at


def test_finding_normalises_unknown_confidence_and_status_is_kept() -> None:
    finding = F.Finding(
        module="scan",
        category="port",
        title="x",
        confidence="banana",
        status="triaged",
    )
    assert finding.confidence == "possible"
    assert finding.status == "triaged"


def test_finding_computes_source_from_a_vector() -> None:
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title="x",
        cvss=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    assert finding.cvss_source == "computed"


def test_webapp_mapping_attaches_a_real_cvss_vector() -> None:
    from sentinelsx.core.finding_map import from_webapp

    mapped = from_webapp(
        {
            "findings": [
                {
                    "type": "sqli_error_based",
                    "url": "https://h/p?id=1",
                    "param": "id",
                    "severity": "high",
                    "confidence": "confirmed",
                    "evidence": "You have an error in your SQL syntax",
                }
            ]
        }
    )
    finding = mapped[0]
    assert finding.cvss == 9.8
    assert finding.cvss_source == "estimated"
    assert finding.cvss_vector is not None
    assert finding.confidence == "confirmed"
    assert finding.tags == []


# -- Persistence / migration ---------------------------------------------------


def test_roundtrip_preserves_the_engagement_fields() -> None:
    init_db()
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title="migration roundtrip",
        severity="high",
        target="v2-roundtrip.local",
        cvss=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cvss_source="computed",
        confidence="confirmed",
        status="triaged",
        tags=["sqli", "owasp-a03"],
        cwe=["CWE-89"],
        references=["https://owasp.org/Top10/A03_2021"],
        occurrence_count=3,
        assignee="alice",
    )
    assert F.save_findings([finding]) == 1
    loaded = [f for f in F.load_findings(target="v2-roundtrip.local")]
    assert len(loaded) == 1
    row = loaded[0]
    assert row.cvss == 7.5
    assert row.cvss_source == "computed"
    assert row.cvss_vector is not None and row.cvss_vector.startswith("CVSS:3.1/")
    assert row.confidence == "confirmed"
    assert row.status == "triaged"
    assert row.tags == ["sqli", "owasp-a03"]
    assert row.cwe == ["CWE-89"]
    assert row.references
    assert row.occurrence_count == 3
    assert row.assignee == "alice"


def test_schema_v4_migration_upgrades_a_v3_database(tmp_path: Path) -> None:
    """An existing v3 findings table gains the new columns, keeping its rows."""
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    try:
        conn.execute(
            "CREATE TABLE findings ("
            "id VARCHAR(36) PRIMARY KEY, module VARCHAR(32), category VARCHAR(32),"
            "title VARCHAR(256), severity VARCHAR(16), cvss FLOAT, target VARCHAR(255),"
            "port INTEGER, evidence TEXT, remediation TEXT, discovered_at DATETIME,"
            "fingerprint VARCHAR(64), raw TEXT, run_id INTEGER)"
        )
        conn.execute(
            "INSERT INTO findings VALUES "
            "('legacy-1','scan','port','open port','low',3.6,'h',80,'','',"
            "'2026-01-01 00:00:00','fp','',NULL)"
        )
        conn.commit()
    finally:
        conn.close()

    migration = database._MIGRATIONS[3]
    from sqlalchemy import create_engine, inspect, text

    engine = create_engine(f"sqlite:///{db_file}")
    try:
        with engine.begin() as connection:
            migration(connection)
        columns = {c["name"] for c in inspect(engine).get_columns("findings")}
        expected = {
            "cvss_vector",
            "cvss_source",
            "confidence",
            "status",
            "tags",
            "cwe",
            "references",
            "first_seen_at",
            "last_seen_at",
            "occurrence_count",
            "assignee",
        }
        assert expected <= columns
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT status, first_seen_at, last_seen_at, cvss "
                    "FROM findings"
                )
            ).one()
        assert row[0] == "new"
        assert row[1] is not None and row[2] is not None
        # the old severity-derived score was a fabrication: it is cleared
        assert row[3] is None
        # running it twice is a no-op (idempotent)
        with engine.begin() as connection:
            migration(connection)
    finally:
        engine.dispose()


def test_migrated_legacy_row_loads_as_a_finding(tmp_path: Path) -> None:
    """A v3 row must survive a read through the v2 model defaults."""
    from sentinelsx.core.findings import _row_to_finding

    class Row:
        module = "scan"
        category = "port"
        title = "open port"
        severity = "low"
        target = "h"
        port = 80
        cvss = 3.6
        evidence = ""
        remediation = ""
        id = "legacy-2"
        discovered_at = None
        raw = ""
        cvss_vector = None
        cvss_source = "none"
        confidence = ""
        status = "new"
        tags = ""
        cwe = ""
        references = ""
        first_seen_at = None
        last_seen_at = None
        occurrence_count = 1
        assignee = None

    finding = _row_to_finding(Row())
    assert finding.tags == [] and finding.cwe == []
    assert finding.cvss == 3.6
    assert finding.occurrence_count == 1


# -- Triage --------------------------------------------------------------------


def _persist_triage_finding(target: str, status: str = "new") -> F.Finding:
    init_db()
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title="triage me",
        severity="high",
        target=target,
        status=status,
    )
    assert F.save_findings([finding]) == 1
    return finding


def test_apply_triage_valid_transition_and_tags() -> None:
    finding = _persist_triage_finding("triage-a.local")
    updated, errors = F.apply_triage(
        [finding.id],
        status="confirmed",
        add_tags=["sqli", "sqli", " "],
        assignee="bob",
    )
    assert (updated, errors) == (1, [])
    reloaded = F.get_finding(finding.id)
    assert reloaded is not None
    assert reloaded.status == "confirmed"
    assert reloaded.tags == ["sqli"]
    assert reloaded.assignee == "bob"

    updated, errors = F.apply_triage([finding.id], remove_tags=["sqli"])
    assert (updated, errors) == (1, [])
    assert F.get_finding(finding.id).tags == []  # type: ignore[union-attr]


def test_apply_triage_rejects_an_illegal_transition() -> None:
    finding = _persist_triage_finding("triage-b.local")
    updated, errors = F.apply_triage([finding.id], status="in_remediation")
    assert updated == 0
    assert errors and "new" in errors[0] and "in_remediation" in errors[0]
    assert F.get_finding(finding.id).status == "new"  # type: ignore[union-attr]

    # new -> triaged is legal
    updated, errors = F.apply_triage([finding.id], status="triaged")
    assert (updated, errors) == (1, [])
    # triaged -> new is not (it would silently un-triage)
    updated, errors = F.apply_triage([finding.id], status="new")
    assert updated == 0 and errors


def test_apply_triage_reports_unknown_ids() -> None:
    updated, errors = F.apply_triage(["does-not-exist"], status="triaged")
    assert updated == 0
    assert errors == ["does-not-exist: no such finding"]


def test_apply_triage_rejects_an_unknown_status() -> None:
    with pytest.raises(ValueError):
        F.apply_triage(["x"], status="banana")


def test_apply_triage_can_clear_an_assignee() -> None:
    finding = _persist_triage_finding("triage-c.local")
    F.apply_triage([finding.id], assignee="carol")
    assert F.get_finding(finding.id).assignee == "carol"  # type: ignore[union-attr]
    F.apply_triage([finding.id], clear_assignee=True)
    assert F.get_finding(finding.id).assignee is None  # type: ignore[union-attr]


# -- CLI -----------------------------------------------------------------------


def _run_cli(argv: list[str]) -> int:
    from sentinelsx.cli.main import main

    return int(main(argv) or 0)


def test_cli_triage_by_id() -> None:
    finding = _persist_triage_finding("cli-triage.local")
    assert _run_cli(
        ["findings", "--id", finding.id, "--set-status", "triaged", "--add-tag", "cli"]
    ) == 0
    reloaded = F.get_finding(finding.id)
    assert reloaded is not None
    assert reloaded.status == "triaged"
    assert reloaded.tags == ["cli"]


def test_cli_triage_without_a_selection_is_a_usage_error() -> None:
    # exit code 2 == usage error (never a silent no-op)
    assert _run_cli(["findings", "--set-status", "triaged"]) == 2


def test_cli_triage_rejects_an_illegal_transition() -> None:
    finding = _persist_triage_finding("cli-triage-2.local")
    # new -> in_remediation is not a legal transition
    assert _run_cli(
        ["findings", "--id", finding.id, "--set-status", "in_remediation"]
    ) == 1
    assert F.get_finding(finding.id).status == "new"  # type: ignore[union-attr]


def test_cli_triage_all_requires_matching_findings() -> None:
    assert _run_cli(
        ["findings", "--all", "--target", "no-such-target.invalid", "--set-status", "triaged"]
    ) == 1


def test_cli_findings_filters_by_status_and_tag() -> None:
    finding = _persist_triage_finding("cli-filter.local")
    F.apply_triage([finding.id], status="triaged", add_tags=["reportable"])
    assert _run_cli(["findings", "--status", "triaged", "--json"]) == 0
    # filters that match nothing still exit 0 (an empty result is not an error)
    assert _run_cli(["findings", "--status", "closed", "--json"]) == 0


# -- Reports -------------------------------------------------------------------


def test_report_normalises_canonical_findings() -> None:
    from sentinelsx.modules.reporting._data import normalize

    canonical = F.Finding(
        module="webapp",
        category="web-vuln",
        title="Error-based SQL injection",
        severity="critical",
        target="https://app.example.com/login",
        cvss=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_source="computed",
        confidence="confirmed",
        evidence="DBMS error signature",
        remediation="Use parameterised queries",
        tags=["sqli"],
    ).to_dict()
    report = normalize({"target": "app.example.com", "findings": [canonical]})
    row = report["findings"][0]
    assert row["title"] == "Error-based SQL injection"
    assert row["target"] == "https://app.example.com/login"
    assert row["cvss"] == 9.8
    assert row["cvss_source"] == "computed"
    assert row["confidence"] == "confirmed"
    assert row["status"] == "new"
    assert row["tags"] == ["sqli"]


def test_report_still_accepts_the_defensive_dialect() -> None:
    from sentinelsx.modules.reporting._data import normalize

    report = normalize(
        {"findings": [{"name": "weak policy", "host": "h", "severity": "medium"}]}
    )
    row = report["findings"][0]
    assert row["title"] == "weak policy"
    assert row["target"] == "h"
    assert row["cvss"] is None


def test_html_report_renders_canonical_findings(tmp_path: Path) -> None:
    from sentinelsx.modules.reporting.html_report import generate_html

    canonical = F.Finding(
        module="webapp",
        category="web-vuln",
        title="Reflected XSS",
        severity="medium",
        target="https://h/search",
        cvss=6.1,
        cvss_source="estimated",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        evidence="payload reflected unencoded",
    ).to_dict()
    out = generate_html(
        {"target": "h", "findings": [canonical]}, tmp_path / "report.html"
    )
    text = Path(out).read_text(encoding="utf-8")
    assert "Reflected XSS" in text
    assert "https://h/search" in text
    assert "6.1" in text
    # an estimated score is clearly marked as such
    assert "estimated from the default CVSS" in text
