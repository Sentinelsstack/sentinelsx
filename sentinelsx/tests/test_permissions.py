"""Tests for owner-only permissions on key material.

The JWT signing key, the audit HMAC key and the encrypted vault must not be
readable by other local users: a leak would allow forging session tokens or
breaking the audit chain.  On POSIX that is ``chmod 0600``; on Windows the
inherited DACL of the profile directory has to be replaced with a single
explicit grant for the current account.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys

import pytest

from sentinelsx.core.utils import restrict_permissions


def test_owner_only_permissions(tmp_path) -> None:
    """The file must end up readable/writable by its owner only."""
    target = tmp_path / "secret.key"
    target.write_text("secret", encoding="utf-8")

    restrict_permissions(target)

    if sys.platform == "win32":
        result = subprocess.run(
            ["icacls", str(target)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        listing = result.stdout
        account = os.environ.get("USERNAME", "").strip()
        if account:
            assert account.lower() in listing.lower()
        # No inherited access-control entry may survive: those are the ones
        # that expose the file to "Everyone" and "Authenticated Users".
        assert "(I)" not in listing, listing
    else:
        mode = stat.S_IMODE(target.stat().st_mode)
        assert mode == 0o600


def test_missing_file_is_ignored(tmp_path) -> None:
    """A missing file must not raise - the caller writes it first."""
    restrict_permissions(tmp_path / "not-there.key")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only mode check")
def test_posix_mode_is_0600(tmp_path) -> None:
    target = tmp_path / "secret.key"
    target.write_text("secret", encoding="utf-8")
    target.chmod(0o644)

    restrict_permissions(target)

    assert stat.S_IMODE(target.stat().st_mode) == 0o600
