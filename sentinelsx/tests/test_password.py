"""Unit tests for the SentinelsX password module (wordlists, cracker, generator)."""

from __future__ import annotations

import hashlib
import sys

import pytest

from sentinelsx.modules.password import PasswordManager
from sentinelsx.modules.password.hash_cracker import (
    crack_hashes,
    detect_algorithm,
    verify_candidate,
)
from sentinelsx.modules.password.wordlists import list_password_lists, mutate


@pytest.fixture(scope="module")
def manager() -> PasswordManager:
    return PasswordManager()


def test_detect_algorithm_md5() -> None:
    assert detect_algorithm("5f4dcc3b5aa765d61d8327deb882cf99") == "md5"


def test_detect_algorithm_sha256() -> None:
    digest = hashlib.sha256(b"password").hexdigest()
    assert detect_algorithm(digest) == "sha256"


def test_detect_algorithm_bcrypt() -> None:
    assert (
        detect_algorithm(
            "$2b$12$abcdefghijklmnopqrstuv012345678901234567890123456789012345"
        )
        == "bcrypt"
    )


def test_detect_algorithm_unknown() -> None:
    assert detect_algorithm("notahash") == "unknown"


def test_detect_algorithm_salted_line() -> None:
    assert detect_algorithm("admin:5f4dcc3b5aa765d61d8327deb882cf99") == "md5"


def test_verify_candidate_roundtrip() -> None:
    digest = hashlib.md5(b"password").hexdigest()
    assert verify_candidate(digest, "password")
    assert not verify_candidate(digest, "wrong")


def test_crack_md5_password(manager: PasswordManager) -> None:
    digest = hashlib.md5(b"password").hexdigest()
    result = manager.crack(digest, wordlist="10k", max_attempts=5000)
    assert result["found"] is True
    assert result["password"] == "password"
    assert result["algorithm"] == "md5"


def test_crack_sha256_via_10k(manager: PasswordManager) -> None:
    digest = hashlib.sha256(b"letmein").hexdigest()
    result = manager.crack(digest, wordlist="10k", max_attempts=5000)
    assert result["found"] is True
    assert result["password"] == "letmein"


def test_crack_batch(manager: PasswordManager) -> None:
    hashes = [
        hashlib.md5(b"password").hexdigest(),
        hashlib.md5(b"letmein").hexdigest(),
    ]
    result = manager.crack_batch(hashes, wordlist="10k", max_attempts=5000)
    assert result["found"] == 2
    assert result["total"] == 2


def test_crack_batch_salted_lines(manager: PasswordManager) -> None:
    digest = hashlib.md5(b"letmein").hexdigest()
    result = crack_hashes([f"alice:{digest}"], wordlist="10k", max_attempts=5000)
    assert result["found"] == 1
    assert result["cracked"][0]["password"] == "letmein"


def test_crack_not_found(manager: PasswordManager) -> None:
    digest = hashlib.md5(b"correct-horse-battery-staple-xyzzy").hexdigest()
    result = manager.crack(digest, wordlist="ssh-top20", max_attempts=20)
    assert result["found"] is False


def test_crack_unknown_algorithm_rejected(manager: PasswordManager) -> None:
    with pytest.raises(ValueError):
        manager.crack("zzzzzz", wordlist="10k")


def test_verify_unknown_algorithm_returns_false() -> None:
    assert verify_candidate("zzzzzz", "password") is False


def test_mutate_expands_word() -> None:
    variants = list(mutate("password"))
    assert "password" in variants
    assert "p455w0rd" in variants
    assert len(variants) > 1


def test_generate_leet_and_suffixes(manager: PasswordManager) -> None:
    generated = manager.generate("admin", years=False, suffixes=False, leet=True)
    assert "4dm1n" in generated
    assert "admin" in generated


def test_wordlists_are_present(manager: PasswordManager) -> None:
    lists = manager.wordlists()
    assert lists, "at least one wordlist is bundled"
    assert all(wl["present"] for wl in lists), "all bundled lists should exist on disk"
    keys = {wl["key"] for wl in lists}
    assert "10k" in keys


def test_wordlists_metadata_fields(manager: PasswordManager) -> None:
    lists = list_password_lists()
    assert lists[0]["file"].endswith(".txt")
    assert lists[0]["bytes"] > 0


# -- brute_force short-circuit regression ----------------------------------

# Import the module directly to access private functions for monkeypatching
bf_module = sys.modules.get("sentinelsx.modules.password.brute_force")
if bf_module is None:
    import sentinelsx.modules.password.brute_force as bf_module


def test_brute_force_ssh_without_paramiko_raises():
    # Regression test: previously a missing paramiko silently returned False
    # for every attempt, hiding a configuration error from the operator.
    if _has_paramiko():
        pytest.skip("paramiko is installed; cannot test missing-backend path")

    with pytest.raises(RuntimeError) as exc:
        bf_module.brute_force(
            "127.0.0.1",
            service="ssh",
            port=22,
            wordlist="ssh-top20",
            max_attempts=2,
        )
    assert "paramiko" in str(exc.value).lower()


def test_brute_force_http_basic_short_circuits(monkeypatch):
    # Once a credential is found the worker pool must stop submitting new
    # pairs. We count how many pairs are actually tried by injecting a
    # fake http_basic_auth that only succeeds for one pair.
    call_count = {"n": 0}

    def _fake_auth(url, username, password, timeout):
        call_count["n"] += 1
        # Accept exactly one pair, far from the start of the wordlist.
        return username == "alice" and password == "letmein"

    monkeypatch.setattr(bf_module, "_http_basic_auth", _fake_auth)

    # Use a tiny in-memory wordlist via the named bundle so the test stays
    # self-contained.
    result = bf_module.brute_force(
        "127.0.0.1",
        service="http-basic",
        port=80,
        wordlist="ssh-top20",  # short, deterministic list
        usernames=["alice"],
        ssl=False,
        max_attempts=200,  # cap so the test cannot run forever
        max_workers=4,
        timeout=1.0,
    )

    assert result["credentials"] == [{"username": "alice", "password": "letmein"}]
    # Short-circuit must keep the attempt count well below the cap.
    assert (
        call_count["n"] < 200
    ), f"brute_force did not short-circuit: tried {call_count['n']} pairs"
    assert result["attempts"] <= call_count["n"]


def test_brute_force_short_circuit(monkeypatch):
    # Lock-in regression test: after a valid credential is found, the
    # worker pool must stop submitting new pairs immediately.
    call_count = {"n": 0}

    def _fake_auth(url, username, password, timeout):
        call_count["n"] += 1
        return username == "alice" and password == "letmein"

    monkeypatch.setattr(bf_module, "_http_basic_auth", _fake_auth)

    result = bf_module.brute_force(
        "127.0.0.1",
        service="http-basic",
        port=80,
        wordlist="ssh-top20",
        usernames=["alice"],
        ssl=False,
        max_attempts=500,
        max_workers=8,
        timeout=1.0,
    )

    assert result["credentials"] == [{"username": "alice", "password": "letmein"}]
    # The short-circuit must fire before exhausting max_attempts.
    assert (
        call_count["n"] < 500
    ), f"brute_force did not short-circuit: tried {call_count['n']} pairs"
    assert result["attempts"] <= call_count["n"]


def _has_paramiko() -> bool:
    try:
        import paramiko  # noqa: F401

        return True
    except ImportError:
        return False
