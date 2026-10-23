"""PDF report generation for SentinelsX.

:func:`generate_pdf` produces a professionally laid-out PDF using ReportLab
with a cover page, executive summary, technical findings table and remediation
section.
"""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ._data import normalize

#: Severity colours for the findings table.
_SEVERITY_COLOURS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#22c55e",
    "info": "#64748b",
}


def generate_pdf(data: Any, output_path: str | Path) -> str:
    """Render the normalized report data to a PDF file.

    The PDF contains: cover page, executive summary (with severity counts),
    technical findings table, remediation section and (when present) hardening
    checks.

    Args:
        data: Report input (see :func:`sentinelsx.modules.reporting._data.normalize`).
        output_path: Destination ``.pdf`` path.

    Returns:
        The absolute path written.
    """
    report = normalize(data)
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(target),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=report["meta"]["title"],
    )
    story = _build_story(report)
    doc.build(story)
    return str(target)


def _build_story(report: dict[str, Any]) -> list:
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CoverTitle", parent=styles["Title"], fontSize=30, leading=36
    )
    cover = [
        Spacer(1, 6 * cm),
        Paragraph(escape(report["meta"]["title"]), title_style),
        Spacer(1, 1 * cm),
        Paragraph(
            f"Target: <b>{escape(report['meta']['target'] or 'N/A')}</b>",
            styles["Heading2"],
        ),
        Spacer(1, 0.5 * cm),
        Paragraph(
            f"Generated: {escape(report['meta']['generated_at'])}", styles["Normal"]
        ),
        Paragraph(
            f"SentinelsX version {escape(report['meta']['version'])}", styles["Normal"]
        ),
        PageBreak(),
    ]

    exec_summary = [
        Paragraph("Executive Summary", styles["Heading1"]),
        Paragraph(
            f"SentinelsX identified <b>{report['summary']['total']}</b> finding(s) "
            "against the target during this assessment.",
            styles["Normal"],
        ),
        Spacer(1, 0.3 * cm),
        _summary_table(report),
        PageBreak(),
    ]

    findings = [Paragraph("Technical Findings", styles["Heading1"])]
    if report["findings"]:
        findings.append(_findings_table(report["findings"]))
    else:
        findings.append(Paragraph("No findings recorded.", styles["Normal"]))

    remediation = [Paragraph("Remediation", styles["Heading1"])]
    remediation.extend(_remediation(report["findings"]))

    hardening = []
    if report["hardening"]:
        hardening = [
            Paragraph("Hardening Checks", styles["Heading1"]),
            _hardening_table(report["hardening"]),
        ]

    inventory = []
    if report.get("inventory"):
        inventory = _inventory_story(report["inventory"])

    return cover + exec_summary + inventory + findings + remediation + hardening


def _inventory_story(inventory: dict[str, Any]) -> list:
    """Render the optional asset-inventory coverage section (Batch 14)."""
    styles = getSampleStyleSheet()
    targets = inventory.get("targets") or {}
    coverage = inventory.get("coverage") or {}
    findings = inventory.get("findings") or {}

    metrics = [
        ["Metric", "Value"],
        ["Inventory targets", str(targets.get("total", 0))],
        ["Scanned at least once", str(coverage.get("scanned", 0))],
        ["Never scanned", str(coverage.get("never_scanned", 0))],
        ["Active but never scanned", str(coverage.get("never_scanned_active", 0))],
        ["Need a rescan (stale or never)", str(coverage.get("needs_scan", 0))],
        ["Coverage", f"{coverage.get('percent_scanned', 0.0)}%"],
        ["Fresh (<= 7 days)", str((coverage.get("freshness") or {}).get("fresh", 0))],
        ["Aging (<= 30 days)", str((coverage.get("freshness") or {}).get("aging", 0))],
        ["Stale (> 30 days)", str((coverage.get("freshness") or {}).get("stale", 0))],
        ["Never scanned (freshness)", str((coverage.get("freshness") or {}).get("never", 0))],
        ["Open findings (all hosts)", str(findings.get("open", 0))],
        ["Hosts with findings but no inventory row", str(findings.get("unknown_targets", 0))],
    ]
    story = [
        Paragraph("Asset Inventory &amp; Coverage", styles["Heading1"]),
        Paragraph(
            "Coverage counts inventory assets with at least one recorded run. The "
            "finding totals here cover the whole database, including hosts outside "
            "the report filters.",
            styles["Normal"],
        ),
        Spacer(1, 0.3 * cm),
        _inventory_table(metrics, [9 * cm, 5 * cm]),
    ]

    top = inventory.get("top_targets") or []
    if top:
        rows = [
            ["Host", "Criticality", "Status", "Open", "Critical", "High", "Risk"]
        ]
        for row in top:
            rows.append(
                [
                    Paragraph(escape(str(row.get("host", ""))), styles["BodyText"]),
                    str(row.get("criticality", "")).upper(),
                    str(row.get("status", "")),
                    str(row.get("open", 0)),
                    str(row.get("critical", 0)),
                    str(row.get("high", 0)),
                    str(row.get("risk_score", 0)),
                ]
            )
        story.extend(
            [
                Spacer(1, 0.5 * cm),
                Paragraph("Riskiest assets", styles["Heading2"]),
                _inventory_table(rows, [4.2 * cm, 2.2 * cm, 2.2 * cm, 1.4 * cm, 1.6 * cm, 1.2 * cm, 1.2 * cm]),
            ]
        )
    story.append(PageBreak())
    return story


def _inventory_table(rows: list, col_widths: list) -> Table:
    table = Table(rows, colWidths=col_widths, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def _summary_table(report: dict[str, Any]) -> Table:
    by_sev = report["summary"]["by_severity"]
    rows = [["Severity", "Count", "Severity", "Count"]]
    severities = ["critical", "high", "medium", "low", "info"]
    half = (len(severities) + 1) // 2
    left = severities[:half]
    right = severities[half:]
    for i in range(max(len(left), len(right))):
        l_sev = left[i] if i < len(left) else ""
        l_cnt = by_sev.get(l_sev, 0) if l_sev else ""
        r_sev = right[i] if i < len(right) else ""
        r_cnt = by_sev.get(r_sev, 0) if r_sev else ""
        rows.append([l_sev, str(l_cnt), r_sev, str(r_cnt)])
    table = Table(rows, colWidths=[4 * cm, 3 * cm, 4 * cm, 3 * cm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return table


def _findings_table(findings: list) -> Table:
    rows = [["Target", "Port", "Finding", "Severity", "CVSS", "Conf."]]
    for f in findings:
        sev = f.get("severity", "info")
        cvss = f.get("cvss")
        if cvss is None:
            cvss_text = "-"
        else:
            cvss_text = f"{float(cvss):.1f}"
            if f.get("cvss_source") == "estimated":
                cvss_text += "*"
        rows.append(
            [
                escape(str(f.get("target", ""))),
                str(f.get("port", "") if f.get("port") else ""),
                Paragraph(
                    f"<b>{escape(str(f.get('title', '')))}</b><br/>"
                    f"{escape(str(f.get('evidence', '')))}",
                    ParagraphStyle("cell", fontSize=9, leading=11),
                ),
                sev,
                cvss_text,
                escape(str(f.get("confidence", "") or "-")),
            ]
        )
    table = Table(
        rows,
        colWidths=[2.6 * cm, 1.2 * cm, 7.0 * cm, 2.0 * cm, 1.4 * cm, 1.6 * cm],
        repeatRows=1,
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, 1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def _remediation(findings: list) -> list:
    items = []
    seen = set()
    for f in findings:
        rem = f.get("remediation", "")
        if rem and rem not in seen:
            seen.add(rem)
            items.append(f"• {escape(str(rem))}")
    if not items:
        return [
            Paragraph(
                "No remediation required at this time.",
                ParagraphStyle("body", parent=getSampleStyleSheet()["Normal"]),
            )
        ]
    body = "<br/>".join(items)
    return [Paragraph(body, ParagraphStyle("remediation", fontSize=10, leading=14))]


def _hardening_table(checks: list) -> Table:
    rows = [["Check", "Status", "Finding", "Recommendation"]]
    for c in checks:
        rows.append(
            [
                escape(str(c.get("check", ""))),
                escape(str(c.get("status", ""))),
                Paragraph(
                    escape(str(c.get("finding", ""))),
                    ParagraphStyle("cell", fontSize=8, leading=10),
                ),
                Paragraph(
                    escape(str(c.get("recommendation", ""))),
                    ParagraphStyle("cell", fontSize=8, leading=10),
                ),
            ]
        )
    table = Table(rows, colWidths=[3 * cm, 2 * cm, 5.5 * cm, 4.9 * cm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table
