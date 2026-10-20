"""Offline password hash cracking for SentinelsX.

Supports common single-round digests (MD5, SHA-1, SHA-256, SHA-512, bcrypt).
Candidate passwords come from the bundled SecLists wordlists, optionally
expanded with :func:`mutate` (leet substitutions and common suffixes) before
hashing. Only for authorised password-audit engagements.
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from collections.abc import Callable, Iterator
from typing import Any

from ...core.audit import log_event
from .wordlists import iter_wordlist, mutate

#: Digest name -> normalisation callable (lowercased, colon-stripped hex).
_ALGORITHMS: dict[str, Callable[..., hashlib._Hash]] = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha224": hashlib.sha224,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}

#: bcrypt hashes always carry this prefix.
_BCRYPT_PREFIX = "$2"


def detect_algorithm(target_hash: str) -> str:
    """Guess the hash type of *target_hash*.

    Returns one of the keys in :data:`_ALGORITHMS` plus ``"bcrypt"`` or
    ``"unknown"``.

    Args:
        target_hash: The hash string to classify.
    """
    h = (target_hash or "").strip().lower()
    if h.startswith(_BCRYPT_PREFIX):
        return "bcrypt"
    if ":" in h:
        h = h.split(":", 1)[1].strip()
    length = len(h)
    for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
        if length == _ALGORITHMS[name]().digest_size * 2:
            return name
    return "unknown"


def _hex_digest(algorithm: str, candidate: bytes) -> str:
    return _ALGORITHMS[algorithm](candidate).hexdigest()


def _load_candidates(
    wordlist: str | None = None,
    mutations: bool = False,
) -> Iterator[str]:
    for word in iter_wordlist(wordlist):
        if mutations:
            yield from mutate(word)
        else:
            yield word


def _match_bcrypt(target_hash: str, candidate: str) -> bool:
    try:
        import bcrypt
    except ImportError:
        return False
    try:
        return bcrypt.checkpw(candidate.encode("utf-8"), target_hash.encode("ascii"))
    except ValueError:
        return False


def _match_hash(algorithm: str, target_hash: str, candidate: str) -> bool:
    if algorithm == "bcrypt":
        return _match_bcrypt(target_hash, candidate)
    if algorithm not in _ALGORITHMS:
        return False
    target = target_hash.strip().lower()
    if ":" in target:
        target = target.split(":", 1)[1].strip()
    return _hex_digest(algorithm, candidate.encode("utf-8")) == target


def crack_hash(
    target_hash: str,
    algorithm: str | None = None,
    wordlist: str | None = None,
    mutations: bool = False,
    max_attempts: int | None = None,
    user: str = "operator",
) -> dict[str, Any]:
    """Attempt to recover *target_hash* from a wordlist.

    Args:
        target_hash: The hash to crack.
        algorithm: Force a hash type (see :func:`detect_algorithm`). Auto-
            detected when omitted.
        wordlist: Wordlist key or path (see ``modules.password.wordlists``).
        mutations: Expand candidates with leet/suffix mutations.
        max_attempts: Stop after this many candidates (safety guard).
        user: Username for the audit log.

    Returns:
        ``{"found": bool, "password": str|None, "algorithm": str,
        "attempts": int, "cracked_hashes": [...]}``.

    Raises:
        ValueError: If the algorithm cannot be determined.
    """
    algorithm = algorithm or detect_algorithm(target_hash)
    if algorithm == "unknown":
        raise ValueError(
            f"could not detect algorithm for hash {target_hash[:32]!r}; "
            "pass --algorithm explicitly"
        )

    log_event(user, "password.crack", f"algorithm={algorithm}")
    cracked: dict[str, str] = {}
    attempts = 0
    for candidate in _load_candidates(wordlist, mutations):
        if max_attempts is not None and attempts >= max_attempts:
            break
        attempts += 1
        if _match_hash(algorithm, target_hash, candidate):
            cracked[target_hash] = candidate
            break

    found = target_hash in cracked
    return {
        "found": found,
        "password": cracked.get(target_hash),
        "algorithm": algorithm,
        "attempts": attempts,
        "cracked_hashes": (
            [{"hash": target_hash, "password": cracked[target_hash]}] if found else []
        ),
    }


def crack_hashes(
    hashes: list,
    algorithm: str | None = None,
    wordlist: str | None = None,
    mutations: bool = False,
    max_attempts: int | None = None,
    user: str = "operator",
) -> dict[str, Any]:
    """Crack a batch of hashes in one pass over the wordlist.

    Args:
        hashes: A list of hash strings (may include ``user:hash`` lines).
        algorithm: Force a hash type for all entries.
        wordlist: Wordlist key or path.
        mutations: Expand candidates with leet/suffix mutations.
        max_attempts: Per-hash attempt cap.
        user: Username for the audit log.

    Returns:
        ``{"found": [...], "cracked": [...], "attempts": int}``.
    """
    algo_by_hash: OrderedDict[str, str] = OrderedDict()
    for h in hashes or []:
        h = str(h).strip()
        if not h:
            continue
        algo = algorithm or detect_algorithm(h.split(":", 1)[-1].strip())
        if algo == "unknown":
            continue
        algo_by_hash[h] = algo

    if not algo_by_hash:
        raise ValueError("no crackable hashes supplied (unsupported algorithm)")

    log_event(user, "password.crack_batch", f"hashes={len(algo_by_hash)}")
    cracked: dict[str, str] = {}
    attempts = 0
    for candidate in _load_candidates(wordlist, mutations):
        if max_attempts is not None and attempts >= max_attempts:
            break
        attempts += 1
        remaining = [h for h in algo_by_hash if h not in cracked]
        if not remaining:
            break
        for h in remaining:
            if _match_hash(algo_by_hash[h], h, candidate):
                cracked[h] = candidate
        if len(cracked) == len(algo_by_hash):
            break

    found = [{"hash": h, "password": p} for h, p in cracked.items()]
    return {
        "found": len(found),
        "total": len(algo_by_hash),
        "cracked": found,
        "attempts": attempts,
    }


def verify_candidate(
    target_hash: str, candidate: str, algorithm: str | None = None
) -> bool:
    """Return ``True`` if *candidate* hashes to *target_hash*."""
    algorithm = algorithm or detect_algorithm(target_hash)
    return _match_hash(algorithm, target_hash, candidate)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    plain = "password123"
    md5 = hashlib.md5(plain.encode()).hexdigest()
    print("detected:", detect_algorithm(md5))
    print(crack_hash(md5, wordlist="10k"))
    print("sanity:", verify_candidate(md5, "password123"))
