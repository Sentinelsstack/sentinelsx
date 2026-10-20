"""Baseline diffing of persisted findings (Phase 2).

Compares a run pair produced by :func:`sentinelsx.core.findings.load_runs`
and classifies findings by stable fingerprint:

* **added** - present in the newest run, not in the baseline;
* **resolved** - present in the baseline, gone in the newest run;
* **unchanged** - present in both (count only).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .findings import Finding, load_runs


@dataclass
class DiffResult:
    """Outcome of comparing two runs for one target."""

    target: str
    baseline_run: int | None = None
    current_run: int | None = None
    added: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    unchanged: int = 0

    def stats(self) -> dict[str, Any]:
        """JSON-serialisable summary (used by the CLI and the GUI)."""
        return {
            "target": self.target,
            "baseline_run": self.baseline_run,
            "current_run": self.current_run,
            "added": [f.to_dict() for f in self.added],
            "resolved": [f.to_dict() for f in self.resolved],
            "unchanged": self.unchanged,
        }

    def worst_added_rank(self) -> int:
        """Severity rank of the worst new finding (0=-info like ranks)."""
        return max((f.rank() for f in self.added), default=-1)


def diff_target(
    target: str,
    module: str = "scan",
) -> DiffResult:
    """Diff the last two runs for *target* using persisted findings.

    Args:
        target: Exact scan target as persisted in the ``findings`` table.
        module: Producing module family (only scan runs carry run ids today).

    Returns:
        A :class:`DiffResult`; with fewer than two runs the baseline is empty
        and everything current counts as *added* (a first-scan baseline).
    """
    runs = load_runs(target, module=module, limit=2)
    result = DiffResult(target=target)
    if not runs:
        return result

    baseline_findings: list[Finding] = []
    if len(runs) >= 2:
        baseline_run, baseline_findings = runs[0]
        result.baseline_run = int(baseline_run)
    current_run, current_findings = runs[-1]
    result.current_run = int(current_run)

    baseline_fp = {f.fingerprint: f for f in baseline_findings}
    current_fp = {f.fingerprint: f for f in current_findings}

    result.added = [current_fp[fp] for fp in current_fp if fp not in baseline_fp]
    result.resolved = [baseline_fp[fp] for fp in baseline_fp if fp not in current_fp]
    result.unchanged = len(set(baseline_fp) & set(current_fp))
    return result
