"""JSON export for the SentinelsX reporting module.

:func:`export_json` writes any report data (normalized or raw) to a compact,
readable JSON file suitable for machine consumption or feeding back into other
SentinelsX modules.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._data import normalize


def export_json(data: Any, filename: str | Path) -> str:
    """Write report data to a JSON file.

    Args:
        data: Scan result, assessment, or combined report data.
        filename: Destination path.

    Returns:
        The absolute path written.
    """
    report = normalize(data)
    target = Path(filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return str(target)


def to_json_string(data: Any) -> str:
    """Return the normalized report as a JSON string (no file)."""
    return json.dumps(normalize(data), indent=2, default=str)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    sample = {
        "target": "10.0.0.1",
        "hosts": [
            {
                "address": "10.0.0.1",
                "ports": [{"port": 23, "state": "open", "service": "telnet"}],
            }
        ],
    }
    print(export_json(sample, "data/report_test.json"))
