"""Pytest configuration: make the ``sentinelsx`` package importable.

The package lives at ``<repo>/sentinelsx``; its parent directory is added to
``sys.path`` so tests can ``import sentinelsx.core...``.
"""

from __future__ import annotations

import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent.parent  # .../sentinelsx
PROJECT_ROOT = PACKAGE_ROOT.parent  # the parent dir holding the package

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
