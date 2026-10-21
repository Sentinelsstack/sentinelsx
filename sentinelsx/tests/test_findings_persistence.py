"""Tests for the findings persistence contract (never silently lose findings)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelsx.core import findings as F  # noqa: E402


def _finding(title: str = "verify-finding"):
    return F.Finding(
        module="scan",
        category="service",
        severity="info",
        title=title,
        target="t.local",
        evidence="e",
    )


def test_save_findings_returns_row_count():
    saved = F.save_findings([_finding("count-check")])
    assert saved == 1
    assert F.last_persistence_error() is None


def test_save_findings_reports_failure_instead_of_silent_zero(monkeypatch):
    """A broken write must not look like 'nothing to save'."""

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(F._database, "get_session", boom)
    saved = F.save_findings([_finding("fail-check")])
    assert saved == -1
    assert "disk on fire" in (F.last_persistence_error() or "")


def test_persist_results_propagates_failure(monkeypatch):
    from sentinelsx.core import finding_map

    monkeypatch.setattr(finding_map, "save_findings", lambda *a, **k: -1)
    assert finding_map.persist_results("scan", {"hosts": []}) == -1
    assert finding_map.persist_results("scan", {"hosts": []}, persist=False) == 0


def test_load_findings_limit_returns_newest():
    """--limit must return the newest rows, not the oldest."""
    for i in range(3):
        F.save_findings([_finding(f"newest-check-{i}")])
    rows = F.load_findings(limit=1)
    assert rows, "expected at least one finding"
    assert rows[-1].title.startswith("newest-check-2")


def test_load_findings_limit_zero_keeps_everything():
    """A limit of 0 means 'no limit', not 'nothing'."""
    F.save_findings([_finding("zero-check")])
    assert len(F.load_findings(limit=0)) >= 1


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
