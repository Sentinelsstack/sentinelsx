"""Password auditing facade for SentinelsX.

Combines offline hash cracking (:mod:`sentinelsx.modules.password.hash_cracker`),
online credential brute-force (:mod:`sentinelsx.modules.password.brute_force`),
wordlist management (:mod:`sentinelsx.modules.password.wordlists`) and password
generation (:mod:`sentinelsx.modules.password.generator`) behind one interface.

Authorised use only - run these techniques solely against systems you own or
are explicitly permitted to test.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ...core.audit import log_event
from .brute_force import brute_force
from .generator import dump_to_file, generate, generate_list
from .hash_cracker import crack_hash, crack_hashes, detect_algorithm, verify_candidate
from .wordlists import list_password_lists, resolve_wordlist


class PasswordManager:
    """High-level interface to the password-auditing capabilities.

    Example::

        pm = PasswordManager()
        pm.crack("5f4dcc3b5aa765d61d8327deb882cf99", wordlist="10k")  # "password"
        pm.brute("10.0.0.5", service="ssh", wordlist="ssh-top20")
        pm.generate("acme")  # mutations of "acme"
    """

    # -- offline cracking ------------------------------------------------

    def crack(
        self,
        target_hash: str,
        algorithm: Optional[str] = None,
        wordlist: Optional[str] = None,
        mutations: bool = False,
        max_attempts: Optional[int] = None,
        user: str = "operator",
    ) -> Dict[str, Any]:
        """Attempt to recover a single *target_hash* from a wordlist."""
        return crack_hash(
            target_hash,
            algorithm=algorithm,
            wordlist=wordlist,
            mutations=mutations,
            max_attempts=max_attempts,
            user=user,
        )

    def crack_batch(
        self,
        hashes: List[str],
        algorithm: Optional[str] = None,
        wordlist: Optional[str] = None,
        mutations: bool = False,
        max_attempts: Optional[int] = None,
        user: str = "operator",
    ) -> Dict[str, Any]:
        """Crack multiple hashes in a single wordlist pass."""
        return crack_hashes(
            hashes,
            algorithm=algorithm,
            wordlist=wordlist,
            mutations=mutations,
            max_attempts=max_attempts,
            user=user,
        )

    def detect(self, target_hash: str) -> str:
        """Guess the hash algorithm of *target_hash*."""
        return detect_algorithm(target_hash)

    def verify(self, target_hash: str, candidate: str, algorithm: Optional[str] = None) -> bool:
        """Return ``True`` if *candidate* hashes to *target_hash*."""
        return verify_candidate(target_hash, candidate, algorithm=algorithm)

    # -- online brute force ----------------------------------------------

    def brute(
        self,
        host: str,
        service: str = "http-basic",
        port: Optional[int] = None,
        wordlist: Optional[str] = None,
        usernames: Optional[List[str]] = None,
        path: str = "/",
        ssl: bool = False,
        username_field: str = "username",
        password_field: str = "password",
        timeout: Optional[float] = None,
        delay: float = 0.0,
        max_attempts: Optional[int] = None,
        max_workers: int = 1,
        user: str = "operator",
    ) -> Dict[str, Any]:
        """Attempt online credential guessing against *host*."""
        return brute_force(
            host,
            port=port,
            service=service,
            wordlist=wordlist,
            usernames=usernames,
            path=path,
            ssl=ssl,
            username_field=username_field,
            password_field=password_field,
            timeout=timeout,
            delay=delay,
            max_attempts=max_attempts,
            max_workers=max_workers,
            user=user,
        )

    # -- wordlists -------------------------------------------------------

    def wordlists(self) -> List[Dict[str, Any]]:
        """Return the bundled SecLists password lists."""
        return list_password_lists()

    def resolve_wordlist(self, name_or_path: Optional[str] = None) -> str:
        """Resolve a wordlist key/path to its absolute path."""
        return str(resolve_wordlist(name_or_path))

    # -- generation ------------------------------------------------------

    def generate(
        self,
        base: str,
        years: bool = True,
        suffixes: bool = True,
        leet: bool = True,
    ) -> List[str]:
        """Return mutations of a base word as a list."""
        return generate_list(base, years=years, suffixes=suffixes, leet=leet)

    def generate_to_file(
        self,
        output: str,
        bases: List[str],
        years: bool = True,
        suffixes: bool = True,
        leet: bool = True,
        user: str = "operator",
    ) -> str:
        """Write generated candidates to *output*."""
        log_event(user, "password.generate", f"bases={len(bases)} output={output}")
        return dump_to_file(output, bases, years=years, suffixes=suffixes, leet=leet)


__all__ = [
    "PasswordManager",
    "crack_hash",
    "crack_hashes",
    "detect_algorithm",
    "verify_candidate",
    "brute_force",
    "generate",
    "generate_list",
    "dump_to_file",
    "list_password_lists",
    "resolve_wordlist",
]