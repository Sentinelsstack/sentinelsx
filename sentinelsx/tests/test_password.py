"""Unit tests for the SentinelsX password module (wordlists, cracker, generator)."""

from __future__ import annotations

import hashlib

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
    assert detect_algorithm("$2b$12$abcdefghijklmnopqrstuv012345678901234567890123456789012345") == "bcrypt"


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
    assert all(l["present"] for l in lists), "all bundled lists should exist on disk"
    keys = {l["key"] for l in lists}
    assert "10k" in keys


def test_wordlists_metadata_fields(manager: PasswordManager) -> None:
    lists = list_password_lists()
    assert lists[0]["file"].endswith(".txt")
    assert lists[0]["bytes"] > 0