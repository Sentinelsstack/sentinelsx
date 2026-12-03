"""Tests for the local CLI login session (``sentinelsx auth``).

The CLI keeps its historical "shell access == admin" behaviour until a user
logs in; after ``auth login`` every command is authorised against the account
role and denials are audited.  ``auth logout`` revokes the token so it cannot
be replayed.
"""

from __future__ import annotations

import json

import pytest

from sentinelsx.cli.main import main
from sentinelsx.core.auth import (
    cli_session_path,
    create_user,
    load_cli_session,
    session_is_active,
    set_current_user,
)
from sentinelsx.core.database import dispose_engine, init_db


@pytest.fixture(autouse=True)
def _db(tmp_path):
    set_current_user(None)
    init_db(f"sqlite:///{(tmp_path / 'cli-auth.db').as_posix()}")
    yield
    set_current_user(None)
    path = cli_session_path()
    if path.exists():
        path.unlink()
    dispose_engine()


def _login(username: str, password: str) -> int:
    return main(
        ["auth", "login", "--username", username, "--password", password],
        enforce_roles=True,
    )


def test_login_whoami_logout_roundtrip(capsys) -> None:
    create_user("dana", "pw", role="operator")

    assert _login("dana", "pw") == 0
    assert cli_session_path().exists()

    # whoami reads the persisted session and reports the role
    set_current_user(None)
    capsys.readouterr()  # discard the login output
    assert main(["auth", "whoami", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["authenticated"] is True
    assert payload["username"] == "dana"
    assert payload["role"] == "operator"

    # capture the token so we can prove logout revokes it
    token = json.loads(cli_session_path().read_text(encoding="utf-8"))["token"]
    assert session_is_active(token) is True

    assert main(["auth", "logout"]) == 0
    assert not cli_session_path().exists()
    assert load_cli_session() is None
    assert session_is_active(token) is False


def test_login_rejects_bad_credentials() -> None:
    create_user("dana", "pw", role="operator")
    assert _login("dana", "wrong") == 1
    assert not cli_session_path().exists()


def test_viewer_denied_operator_command(monkeypatch) -> None:
    create_user("vince", "pw", role="viewer")
    assert _login("vince", "pw") == 0

    # Fail loudly if the command body is reached at all.
    import sentinelsx.cli.commands.scan_cmd as scan_cmd

    def _boom(_args):
        raise AssertionError("denied command must not execute")

    monkeypatch.setattr(scan_cmd, "run", _boom)

    # Denied before dispatch: no scan is ever attempted.
    assert main(["scan", "--target", "127.0.0.1"]) == 1


def test_viewer_allowed_offline_command() -> None:
    create_user("vince", "pw", role="viewer")
    assert _login("vince", "pw") == 0

    # ``transform`` is a viewer command and must still run.
    assert main(["transform", "--list"]) == 0


def test_no_session_keeps_legacy_behaviour() -> None:
    """Without a session the CLI behaves as before (local admin)."""
    assert load_cli_session() is None
    # ``transform`` is harmless and should run regardless.
    assert main(["transform", "--list"]) == 0


def test_logout_without_session_is_ok() -> None:
    assert main(["auth", "logout"]) == 0


def test_session_survives_fresh_process(monkeypatch) -> None:
    """RBAC must still apply in a new CLI process (no database handle yet).

    A real CLI invocation starts with ``SessionLocal is None``; the session
    file is the only hint that a login happened, so loading it must reopen the
    database instead of silently skipping the role check.
    """
    from sentinelsx.core import database

    # Rebuild everything on the *default* database path so the session file
    # and the database agree, like they would for a real user.
    dispose_engine()
    init_db()
    create_user("frank", "pw", role="viewer")
    assert _login("frank", "pw") == 0

    # Simulate process exit: drop the engine and the in-memory identity.
    dispose_engine()
    set_current_user(None)
    assert database.SessionLocal is None

    assert load_cli_session() is not None
    assert database.SessionLocal is not None

    import sentinelsx.cli.commands.scan_cmd as scan_cmd

    def _boom(_args):
        raise AssertionError("denied command must not execute")

    monkeypatch.setattr(scan_cmd, "run", _boom)

    dispose_engine()  # back to a "fresh process" for the actual dispatch
    set_current_user(None)
    assert main(["scan", "--target", "127.0.0.1"]) == 1


def test_invalid_session_fails_closed(capsys) -> None:
    """A corrupt session file denies commands instead of granting local admin."""
    path = cli_session_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")

    assert load_cli_session() is None
    assert main(["transform", "--list"]) == 1
    assert "auth login" in capsys.readouterr().out
