"""Hashing operations for the SentinelsX transformation engine.

All functions return the hex digest as ASCII ``bytes`` so they chain cleanly
with the encoding operations. ``hmac_sha256`` requires a secret key.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
from typing import Union


def _as_bytes(data: Union[str, bytes]) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"expected str or bytes, got {type(data).__name__}")


def md5(data: Union[str, bytes]) -> bytes:
    """Return the MD5 digest of *data* as hex ASCII."""
    return hashlib.md5(_as_bytes(data)).hexdigest().encode("ascii")


def sha1(data: Union[str, bytes]) -> bytes:
    """Return the SHA-1 digest of *data* as hex ASCII."""
    return hashlib.sha1(_as_bytes(data)).hexdigest().encode("ascii")


def sha256(data: Union[str, bytes]) -> bytes:
    """Return the SHA-256 digest of *data* as hex ASCII."""
    return hashlib.sha256(_as_bytes(data)).hexdigest().encode("ascii")


def sha512(data: Union[str, bytes]) -> bytes:
    """Return the SHA-512 digest of *data* as hex ASCII."""
    return hashlib.sha512(_as_bytes(data)).hexdigest().encode("ascii")


def hmac_sha256(key: Union[str, bytes], data: Union[str, bytes]) -> bytes:
    """Return HMAC-SHA256(key, data) as hex ASCII."""
    return _hmac.new(
        _as_bytes(key), _as_bytes(data), hashlib.sha256
    ).hexdigest().encode("ascii")


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    assert sha256(b"abc") == hashlib.sha256(b"abc").hexdigest().encode()
    print("sha256(abc):", sha256(b"abc").decode())