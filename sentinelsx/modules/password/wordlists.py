"""Wordlist loading for the SentinelsX password module.

Bundled lists are SecLists-derived files stored under
``data/wordlists/``. Loading is streaming (generator-based) so large
lists such as ``xato-net-10-million-passwords-100000.txt`` do not
need to be held in memory at once.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from ...core.utils import resource_path

#: Default password wordlists bundled with the framework (SecLists-derived).
PASSWORD_LISTS: dict = {
    "10k": "10k-most-common.txt",
    "10k-xato": "xato-net-10-million-passwords-10000.txt",
    "100k": "xato-net-10-million-passwords-100000.txt",
    "darkweb-1000": "darkweb2017_top-1000.txt",
    "seclists-2025": "2025-199_most_used_passwords.txt",
    "ssh-top20": "top-20-common-SSH-passwords.txt",
}

#: Default usernames commonly tested in brute-force runs.
DEFAULT_USERNAMES: tuple = ("admin", "root", "user", "administrator", "test")

#: Simple leet-speak substitutions used by the mutation generator.
_LEET_MAP: dict = {
    "a": "4",
    "e": "3",
    "i": "1",
    "o": "0",
    "s": "5",
    "t": "7",
    "b": "8",
    "g": "9",
}

#: Common suffixes appended by the mutation generator.
_SUFFIXES: tuple = ("!", "1", "123", "123!", "2023", "2024", "2025", "@", "#", "01")


def resolve_wordlist(name_or_path: str | None = None) -> Path:
    """Resolve a wordlist name (from :data:`PASSWORD_LISTS`) or a file path.

    Args:
        name_or_path: A known list key (e.g. ``"10k"``, ``"100k"``) or a path
            to a custom newline-separated wordlist. ``None`` selects the
            default ``10k`` list.

    Returns:
        The resolved :class:`Path`.

    Raises:
        FileNotFoundError: If the named list is unknown or the file is absent.
    """
    if not name_or_path:
        name_or_path = "10k"
    candidate = PASSWORD_LISTS.get(str(name_or_path).strip().lower())
    if candidate is not None:
        path = resource_path("data", "wordlists", candidate)
    else:
        path = Path(str(name_or_path))
    if not path.is_file():
        raise FileNotFoundError(
            f"wordlist not found: {name_or_path!r} (use a key from "
            f"{sorted(PASSWORD_LISTS)} or an absolute path)"
        )
    return path


def iter_wordlist(name_or_path: str | None = None) -> Iterator[str]:
    """Yield password candidates from a wordlist, one line at a time.

    Lines are stripped, lower-cased (passwords are case-insensitive by
    convention) and empty/comment lines are skipped. Deduplication is left to
    the caller (an ordered dict) to keep streaming memory-light.

    Args:
        name_or_path: Wordlist key or path (see :func:`resolve_wordlist`).
    """
    path = resolve_wordlist(name_or_path)
    with path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            word = line.strip().lower()
            if word and not word.startswith("#"):
                yield word


def list_password_lists() -> list:
    """Return the bundled password list keys and their file sizes."""
    out = []
    for key, filename in PASSWORD_LISTS.items():
        path = resource_path("data", "wordlists", filename)
        out.append(
            {
                "key": key,
                "file": filename,
                "bytes": path.stat().st_size if path.is_file() else 0,
                "present": path.is_file(),
            }
        )
    return out


def mutate(word: str) -> Iterator[str]:
    """Yield common mutations of a base word (leet + digit/char suffixes).

    Args:
        word: The base password candidate.
    """
    base = word.strip().lower()
    if not base:
        return
    leet = "".join(_LEET_MAP.get(ch, ch) for ch in base)
    seen = {base, leet}
    yield base
    if leet != base:
        yield leet
    for suffix in _SUFFIXES:
        for variant in (base + suffix, leet + suffix):
            if variant not in seen:
                seen.add(variant)
                yield variant


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    print(list_password_lists())
    print("first 5 of default list:", [next(iter_wordlist("10k")) for _ in range(5)])
