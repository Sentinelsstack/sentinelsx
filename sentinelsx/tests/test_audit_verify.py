"""Tests for audit-chain verification (``admin verify-audit``) and key rotation."""

from __future__ import annotations

import json

from sentinelsx.cli.commands import admin_cmd
from sentinelsx.core.audit import rotate_key, verify_log
from sentinelsx.core.logger import AuditLogger

KEY = b"k" * 32


def _chain(path, entries: int = 3, key: bytes = KEY) -> AuditLogger:
    logger = AuditLogger(path, key)
    for index in range(entries):
        logger.log_event("alice", f"test.action.{index}", f"detail {index}")
    return logger


def _args(**kw):
    return type("Args", (), kw)()


def test_intact_chain_verifies(tmp_path) -> None:
    log = tmp_path / "audit.log"
    _chain(log, entries=4)
    ok, message, count = verify_log(log, key_file=_key_file(tmp_path))
    assert ok, message
    assert count == 4


def _key_file(tmp_path) -> str:
    path = tmp_path / "audit_hmac.key"
    path.write_text(KEY.hex(), encoding="utf-8")
    return str(path)


def test_tampered_entry_is_detected(tmp_path) -> None:
    log = tmp_path / "audit.log"
    _chain(log)
    lines = log.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["hmac"] = "0" * 64
    lines[1] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, message, _ = verify_log(log, key_file=_key_file(tmp_path))
    assert not ok
    assert "line 2" in message and "signature mismatch" in message


def test_removed_entry_breaks_the_chain(tmp_path) -> None:
    log = tmp_path / "audit.log"
    _chain(log, entries=4)
    lines = log.read_text(encoding="utf-8").splitlines()
    del lines[1]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, message, _ = verify_log(log, key_file=_key_file(tmp_path))
    assert not ok
    assert "broken chain link" in message


def test_wrong_key_does_not_verify(tmp_path) -> None:
    log = tmp_path / "audit.log"
    _chain(log)
    wrong = tmp_path / "wrong.key"
    wrong.write_text((b"x" * 32).hex(), encoding="utf-8")
    ok, message, _ = verify_log(log, key_file=str(wrong))
    assert not ok and "signature mismatch" in message


def test_cli_reports_intact_chain(tmp_path, capsys) -> None:
    log = tmp_path / "audit.log"
    _chain(log, entries=2)
    args = _args(log=str(log), key_file=_key_file(tmp_path), json=True, master_password=None)
    assert admin_cmd.verify_audit_cmd(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["entries"] == 2


def test_cli_exits_one_for_a_tampered_chain(tmp_path, capsys) -> None:
    log = tmp_path / "audit.log"
    _chain(log)
    log.write_text(log.read_text(encoding="utf-8") + "not json\n", encoding="utf-8")
    args = _args(log=str(log), key_file=_key_file(tmp_path), json=False, master_password=None)
    assert admin_cmd.verify_audit_cmd(args) == 1
    assert "BROKEN" in capsys.readouterr().out


def test_cli_missing_log_is_an_error(tmp_path, capsys) -> None:
    args = _args(
        log=str(tmp_path / "nope.log"),
        key_file=None,
        json=False,
        master_password=None,
    )
    assert admin_cmd.verify_audit_cmd(args) == 1
    assert "no audit log" in capsys.readouterr().out


def test_rotation_archives_the_old_key_too(tmp_path, monkeypatch) -> None:
    import sentinelsx.core.audit as audit

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path))
    audit._logger = None
    live = audit.get_audit_logger(force_new=True)
    live.log_event("alice", "before.rotation", "old chain")

    archive, _new_key_file = rotate_key()
    assert archive is not None
    key_archives = list((tmp_path / "config").glob("audit_hmac.key.*.bak"))
    assert len(key_archives) == 1

    # the archived chain verifies with the archived key ...
    ok, message, entries = verify_log(archive, key_file=key_archives[0])
    assert ok, message
    assert entries == 1
    # ... and not with the live (rotated) key
    audit._logger = None
    ok_live, _, _ = verify_log(archive)
    assert not ok_live

    # the new chain is empty but valid
    ok_new, message_new, entries_new = verify_log()
    assert ok_new, message_new
    assert entries_new == 0
    audit._logger = None
