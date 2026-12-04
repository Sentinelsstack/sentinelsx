"""Tests for the database layer helpers.

Two things are covered here:

* :func:`sentinelsx.core.database.current_database_file` - the engine may be
  bound to a file other than the default location, so callers that need to
  fingerprint the live database have to ask the engine;
* :func:`sentinelsx.core.database._safe_identifier` - SQLite cannot bind
  identifiers as parameters, so the few DDL statements that interpolate a
  column name validate it against an allowlist first.
"""

from __future__ import annotations

import pytest

from sentinelsx.core.database import (
    _safe_identifier,
    current_database_file,
    dispose_engine,
    init_db,
)


@pytest.fixture(autouse=True)
def _clean_engine():
    dispose_engine()
    yield
    dispose_engine()


def test_current_database_file_reports_the_bound_file(tmp_path) -> None:
    url = f"sqlite:///{(tmp_path / 'bound.db').as_posix()}"
    init_db(url)
    assert current_database_file() == tmp_path / "bound.db"


def test_current_database_file_is_none_without_an_engine() -> None:
    assert current_database_file() is None


def test_current_database_file_is_none_for_an_in_memory_database() -> None:
    init_db("sqlite:///:memory:")
    assert current_database_file() is None


@pytest.mark.parametrize("name", ["column", "_column", "Column_1", "a" * 63])
def test_safe_identifier_accepts_plain_names(name: str) -> None:
    assert _safe_identifier(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "1column",
        "column name",
        "column-name",
        "column;DROP TABLE users",
        'column"',
        "a" * 64,
        "café",
    ],
)
def test_safe_identifier_rejects_everything_else(name: str) -> None:
    with pytest.raises(ValueError):
        _safe_identifier(name)
