"""Pytest configuration: make the ``sentinelsx`` package importable.

The package lives at ``<repo>/sentinelsx``; its parent directory is added to
``sys.path`` so tests can ``import sentinelsx.core...``.

The suite also **isolates the runtime state**: database, vault, signing keys
and the audit log are redirected into a temporary directory via
``SENTINELSX_DATA_DIR`` (see :func:`sentinelsx.core.utils.data_path`).  Without
this the tests would write into the developer's real ``sentinelsx/data``,
``sentinelsx/config`` and ``sentinelsx/logs`` - polluting the findings table
and interleaving test entries into the production audit chain.
"""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent.parent  # .../sentinelsx
PROJECT_ROOT = PACKAGE_ROOT.parent  # the parent dir holding the package

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

#: Temporary runtime directory used by the whole test session.
_TEST_RUNTIME = Path(tempfile.mkdtemp(prefix="sentinelsx_runtime_"))
os.environ.setdefault("SENTINELSX_DATA_DIR", str(_TEST_RUNTIME))
atexit.register(shutil.rmtree, _TEST_RUNTIME, True)
