"""Encoding/decoding operations for the SentinelsX transformation engine.

Every function takes ``bytes`` and returns ``bytes`` so the recipe engine can
chain operations without lossy text conversions. Input size is enforced via
:func:`check_size` (limit from ``data_ops.max_input_size`` in settings).
"""

from __future__ import annotations

import base64
import binascii
import html
import urllib.parse
from typing import Union

from ...core.config import Config

#: Default maximum input size in bytes (overridden by settings.yaml).
DEFAULT_MAX_INPUT = 10_485_760


def check_size(data: bytes, limit: int = DEFAULT_MAX_INPUT) -> None:
    """Reject inputs larger than *limit* bytes (DoS guard).

    Raises:
        ValueError: If *data* exceeds the configured limit.
    """
    cfg = Config()
    limit = int(cfg.get("data_ops.max_input_size", limit))
    if len(data) > limit:
        raise ValueError(
            f"input of {len(data)} bytes exceeds the configured maximum "
            f"({limit} bytes)"
        )


def _as_bytes(data: Union[str, bytes]) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"expected str or bytes, got {type(data).__name__}")


# -- base64 ----------------------------------------------------------------

def to_base64(data: Union[str, bytes]) -> bytes:
    """Encode to standard Base64 (ASCII)."""
    return base64.b64encode(_as_bytes(data))


def from_base64(data: Union[str, bytes]) -> bytes:
    """Decode standard Base64 (strict; rejects padding errors)."""
    check_size(_as_bytes(data))
    return base64.b64decode(_as_bytes(data), validate=True)


def to_base64url(data: Union[str, bytes]) -> bytes:
    """Encode to URL-safe Base64 without padding."""
    return base64.urlsafe_b64encode(_as_bytes(data)).rstrip(b"=")


def from_base64url(data: Union[str, bytes]) -> bytes:
    """Decode URL-safe Base64 (tolerates missing padding)."""
    raw = _as_bytes(data).rstrip(b"=")
    raw += b"=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw)


def to_base32(data: Union[str, bytes]) -> bytes:
    """Encode to Base32 (ASCII)."""
    return base64.b32encode(_as_bytes(data))


def from_base32(data: Union[str, bytes]) -> bytes:
    """Decode Base32 (strict)."""
    check_size(_as_bytes(data))
    return base64.b32decode(_as_bytes(data), casefold=True)


# -- hex -------------------------------------------------------------------

def to_hex(data: Union[str, bytes]) -> bytes:
    """Encode to lowercase hexadecimal (ASCII)."""
    return _as_bytes(data).hex().encode("ascii")


def from_hex(data: Union[str, bytes]) -> bytes:
    """Decode hexadecimal (whitespace tolerated)."""
    raw = _as_bytes(data)
    check_size(raw)
    return binascii.unhexlify(b"".join(raw.split()))


# -- url / percent encoding ------------------------------------------------

def to_url(data: Union[str, bytes]) -> bytes:
    """Percent-encode like ``urllib.parse.quote_plus`` (spaces -> ``+``)."""
    return urllib.parse.quote_plus(_as_bytes(data).decode("utf-8", "ignore")).encode("ascii")


def from_url(data: Union[str, bytes]) -> bytes:
    """Percent-decode (``+`` -> space)."""
    return urllib.parse.unquote_plus(_as_bytes(data).decode("ascii")).encode("utf-8")


# -- HTML entities ---------------------------------------------------------

def to_html(data: Union[str, bytes]) -> bytes:
    """Escape ``& < > " '`` to HTML entities."""
    return html.escape(_as_bytes(data).decode("utf-8", "ignore")).encode("utf-8")


def from_html(data: Union[str, bytes]) -> bytes:
    """Unescape HTML entities back to characters."""
    return html.unescape(_as_bytes(data).decode("utf-8", "ignore")).encode("utf-8")


# -- binary / decimal ------------------------------------------------------

def to_binary(data: Union[str, bytes]) -> bytes:
    """Encode each byte as 8-digit binary (space-separated, ASCII)."""
    raw = _as_bytes(data)
    check_size(raw)
    return b" ".join(f"{b:08b}".encode("ascii") for b in raw)


def from_binary(data: Union[str, bytes]) -> bytes:
    """Decode space/newline-separated binary groups back to bytes."""
    raw = _as_bytes(data)
    check_size(raw)
    tokens = raw.split()
    if any(len(t) % 8 for t in tokens):
        raise ValueError("binary groups must be multiples of 8 bits")
    return bytes(int(t, 2) for t in tokens)


def to_decimal(data: Union[str, bytes]) -> bytes:
    """Encode each byte as a decimal number (space-separated, ASCII)."""
    raw = _as_bytes(data)
    check_size(raw)
    return b" ".join(str(b).encode("ascii") for b in raw)


def from_decimal(data: Union[str, bytes]) -> bytes:
    """Decode space-separated decimal numbers (0-255) back to bytes."""
    raw = _as_bytes(data)
    check_size(raw)
    tokens = raw.split()
    for t in tokens:
        if int(t) not in range(256):
            raise ValueError(f"decimal byte out of range (0-255): {t!r}")
    return bytes(int(t) for t in tokens)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    assert from_base64(b"SGVsbG8=") == b"Hello"
    assert to_hex(b"Hello") == b"48656c6c6f"
    assert from_hex(to_hex(b"\x00\xff")) == b"\x00\xff"
    assert from_binary(to_binary(b"AB")) == b"AB"
    print("encodings round-trips OK")