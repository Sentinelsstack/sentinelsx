"""Password generation and mangling for SentinelsX.

Produces candidate passwords from a base word (or wordlist) using common
mutation rules: capitalisation, leet substitution, digit/character suffixes
and year appendages. Useful to build custom wordlists for authorised password
audits.
"""

from __future__ import annotations

from collections.abc import Iterator

from .wordlists import _LEET_MAP, _SUFFIXES

#: Case variants applied to every base/mutation.
_CASE_VARIANTS = (str.lower, str.capitalize, str.upper)

#: Recent years appended by default.
_YEARS = ("2020", "2021", "2022", "2023", "2024", "2025")


def _leet(word: str) -> str:
    return "".join(_LEET_MAP.get(ch, ch) for ch in word)


def generate(
    base: str,
    years: bool = True,
    suffixes: bool = True,
    leet: bool = True,
) -> Iterator[str]:
    """Yield mutations of a single *base* word (deduplicated).

    Args:
        base: The seed word (e.g. a company name or common term).
        years: Append recent years.
        suffixes: Append common suffixes (!, 123, etc.).
        leet: Substitute letters with digits (a->4, e->3, ...).
    """
    seen: set[str] = set()
    base = base.strip()
    if not base:
        return

    def emit(word: str) -> Iterator[str]:
        if word and word not in seen:
            seen.add(word)
            yield word

    for case in _CASE_VARIANTS:
        yield from emit(case(base))

    if leet:
        for case in _CASE_VARIANTS:
            yield from emit(_leet(case(base)))

    if suffixes:
        for suffix in _SUFFIXES:
            for case in _CASE_VARIANTS:
                yield from emit(case(base) + suffix)
                if leet:
                    yield from emit(_leet(case(base)) + suffix)

    if years:
        for year in _YEARS:
            for case in _CASE_VARIANTS:
                yield from emit(case(base) + year)


def generate_list(
    base: str,
    years: bool = True,
    suffixes: bool = True,
    leet: bool = True,
) -> list[str]:
    """Return the full mutation set for *base* as a list."""
    return list(generate(base, years=years, suffixes=suffixes, leet=leet))


def dump_to_file(
    output: str,
    bases: list[str],
    years: bool = True,
    suffixes: bool = True,
    leet: bool = True,
) -> str:
    """Write mutated candidates for every *base* to *output*.

    Args:
        output: Destination file path.
        bases: Seed words to mangle.
        years: Include year suffixes.
        suffixes: Include common suffixes.
        leet: Include leet substitutions.

    Returns:
        The output path.
    """
    from pathlib import Path

    seen: set = set()
    path = Path(output)
    with path.open("w", encoding="utf-8") as fh:
        for base in bases:
            for word in generate(base, years=years, suffixes=suffixes, leet=leet):
                if word not in seen:
                    seen.add(word)
                    fh.write(word + "\n")
    return str(path)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    print(generate_list("password", years=False, suffixes=False)[:8])
