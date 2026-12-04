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

import pytest

PACKAGE_ROOT = Path(__file__).resolve().parent.parent  # .../sentinelsx
PROJECT_ROOT = PACKAGE_ROOT.parent  # the parent dir holding the package

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

#: Temporary runtime directory used by the whole test session.
_TEST_RUNTIME = Path(tempfile.mkdtemp(prefix="sentinelsx_runtime_"))
os.environ.setdefault("SENTINELSX_DATA_DIR", str(_TEST_RUNTIME))
atexit.register(shutil.rmtree, _TEST_RUNTIME, True)


@pytest.fixture(autouse=True)
def _empty_default_database():
    """Leave the session-wide fallback database empty after every test.

    ``init_db()`` without an explicit URL is the fallback used by the CLI and
    by a few library helpers.  It opens the session-wide runtime database, so
    rows written by one test were still there for the next one and the
    assertions became order-dependent.  The *file* is shared on purpose -
    building the schema and replaying the migrations for every test would
    dominate the runtime - but its rows are dropped between tests.
    """
    path = _default_database_path()
    before = _file_stamp(path)
    yield
    if _file_stamp(path) != before:
        # Only a test that actually wrote to the fallback database leaves
        # rows behind; everything else can skip the wipe.
        _wipe_default_database(path)


def _default_database_path() -> Path | None:
    """Return the file of the fallback database (``None`` when unknown)."""
    from sentinelsx.core import database

    try:
        url = database._default_db_path()
        name = url.split("sqlite:///", 1)[-1]
    except Exception:  # noqa: BLE001 - a broken path must not fail the suite
        return None
    if not name or name.startswith(":"):
        return None
    return Path(name)


def _file_stamp(path: Path | None) -> tuple[int, int] | None:
    """Return ``(mtime_ns, size)`` of *path* (``None`` when it is missing)."""
    if path is None:
        return None
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def _wipe_default_database(path: Path | None) -> None:
    """Delete every row of the fallback database (best effort)."""
    from sqlalchemy import create_engine, text

    from sentinelsx.core import database

    if path is None or not path.exists():
        return
    try:
        engine = create_engine(f"sqlite:///{path.as_posix()}", future=True)
    except Exception:  # noqa: BLE001 - a broken path must not fail the suite
        return
    try:
        with engine.begin() as conn:
            present = {
                str(row[0])
                for row in conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'table'")
                )
            }
            for table in reversed(database.Base.metadata.sorted_tables):
                if table.name not in present:
                    continue
                if table.name == "schema_version":
                    # Keep the schema stamp: clearing it would make the next
                    # init_db() replay every migration.
                    continue
                # The table name comes from the model metadata (never from
                # user input); it is validated all the same.
                conn.execute(text(f'DELETE FROM "{database._safe_identifier(table.name)}"'))
    except Exception:  # noqa: BLE001 - the wipe is best effort
        pass
    finally:
        engine.dispose()


@pytest.fixture(autouse=True)
def _reset_login_throttle():
    """Clear process-global auth state between tests.

    * the web login throttle is keyed by client IP + username, so failed-login
      tests would otherwise exhaust the budget for later tests;
    * a persisted CLI session (``sentinelsx auth login``) would make unrelated
      CLI tests run under someone else's role, and the ambient ``current_user``
      context variable would leak into the next test.
    """
    try:
        from sentinelsx.core.auth import cli_session_path, set_current_user
        from sentinelsx.web.auth import reset_login_throttle
    except Exception:  # pragma: no cover - web deps always present in tests
        yield
        return

    def _clean() -> None:
        reset_login_throttle()
        set_current_user(None)
        path = cli_session_path()
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass

    _clean()
    yield
    _clean()
