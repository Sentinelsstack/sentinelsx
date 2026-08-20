"""Reporting facade for SentinelsX.

The :class:`Reporter` dispatches report generation to the JSON, HTML or PDF
generators based on the requested format.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Union

from .html_report import generate_html
from .json_export import export_json, to_json_string
from .pdf_report import generate_pdf

#: Supported output formats and their file extensions.
FORMATS = {
    "json": ".json",
    "html": ".html",
    "pdf": ".pdf",
}


class Reporter:
    """Generate assessment reports in JSON/HTML/PDF formats.

    Example::

        reporter = Reporter()
        reporter.generate("html", scan_data, "reports/assessment.html")
        reporter.generate("pdf", combined_data, "reports/assessment.pdf")
    """

    def generate(
        self,
        format: str,
        data: Any,
        output_path: Union[str, Path],
    ) -> str:
        """Write *data* as a report in the requested *format*.

        Args:
            format: One of ``json``, ``html``, ``pdf``.
            data: Scan/assessment data (see the reporting ``_data.normalize``).
            output_path: Destination file path.

        Returns:
            The absolute path written.

        Raises:
            ValueError: For an unsupported format.
        """
        fmt = (format or "").strip().lower()
        if fmt == "json":
            return export_json(data, output_path)
        if fmt == "html":
            return generate_html(data, output_path)
        if fmt == "pdf":
            return generate_pdf(data, output_path)
        raise ValueError(
            f"unsupported format {format!r}; choose from {sorted(FORMATS)}"
        )

    def to_json(self, data: Any) -> str:
        """Return the report as a JSON string (no file written)."""
        return to_json_string(data)


__all__ = ["Reporter", "FORMATS", "export_json", "generate_html", "generate_pdf"]