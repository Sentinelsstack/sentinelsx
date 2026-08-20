"""Cryptographic primitives for SentinelsX.

Implements the encryption/decryption and key-derivation helpers used by the
configuration vault, the audit logger, and the data-transformation module.

Security notes:
    * AES-256-GCM is used for encryption (authenticated encryption: any
      tampering with the ciphertext fails the tag verification at decryption).
    * Keys are derived with PBKDF2-HMAC-SHA256 (200,000 iterations by default).
    * ``encrypt`` returns a single base64 string carrying nonce + ciphertext +
      tag, so callers never have to manage nonces manually.

Only the :mod:`cryptography` library (OpenSSL-backed) is required.
"""

from __future__ import annotations

import base64
import os
from typing import Optional, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

#: Size of the random salt used for key derivation (bytes).
SALT_SIZE = 16
#: AES-GCM nonce length in bytes (12 is the recommended size for GCM).
NONCE_SIZE = 12
#: AES-256 key length in bytes.
KEY_SIZE = 32
#: PBKDF2 iteration count (OWASP recommendation for PBKDF2-HMAC-SHA256).
PBKDF2_ITERATIONS = 200_000


def generate_salt(size: int = SALT_SIZE) -> bytes:
    """Return *size* cryptographically-secure random bytes.

    Args:
        size: Number of random bytes to generate.

    Returns:
        ``bytes`` of length *size* drawn from ``os.urandom``.

    >>> len(generate_salt()) == 16
    True
    """
    if size < 1:
        raise ValueError("salt size must be a positive number of bytes")
    return os.urandom(size)


def generate_secret(size: int = KEY_SIZE) -> bytes:
    """Return a cryptographically-secure random secret (32 bytes by default).

    Used to generate secrets such as the audit HMAC key or the JWT signing key.

    Args:
        size: Number of random bytes to generate.

    Returns:
        ``bytes`` of length *size*.

    >>> len(generate_secret()) == 32
    True
    """
    if size < 1:
        raise ValueError("secret size must be a positive number of bytes")
    return os.urandom(size)


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Derive a 32-byte AES-256 key from *password* using PBKDF2-HMAC-SHA256.

    Args:
        password: The master password (UTF-8 encoded internally).
        salt: Random per-key salt (use :func:`generate_salt`).
        iterations: PBKDF2 iteration count (must match on encrypt/decrypt).

    Returns:
        A 32-byte key suitable for :func:`encrypt` / :func:`decrypt`.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(plaintext: bytes, key: bytes) -> str:
    """Encrypt *plaintext* with AES-256-GCM using *key*.

    Args:
        plaintext: The data to encrypt.
        key: A 32-byte key (see :func:`derive_key`).

    Returns:
        Base64-encoded string of ``nonce + ciphertext + tag``. The result is
        self-contained and safe to store in a file or database column.

    Raises:
        ValueError: If *key* is not 32 bytes long.
    """
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 requires a {KEY_SIZE}-byte key, got {len(key)}")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt(enc_data: Union[str, bytes], key: bytes) -> bytes:
    """Decrypt and authenticate data previously produced by :func:`encrypt`.

    Args:
        enc_data: The base64 string returned by :func:`encrypt`.
        key: The same 32-byte key used to encrypt.

    Returns:
        The original plaintext bytes.

    Raises:
        InvalidTag: If the data was tampered with or the key is wrong.
        ValueError: If the payload is malformed or the key has the wrong size.
    """
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 requires a {KEY_SIZE}-byte key, got {len(key)}")
    payload = base64.b64decode(enc_data)
    if len(payload) < NONCE_SIZE + 16:
        raise ValueError("ciphertext payload is too short")
    nonce = payload[:NONCE_SIZE]
    ciphertext = payload[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def encrypt_text(plaintext: str, key: bytes) -> str:
    """Convenience wrapper: encrypt a ``str`` and return base64 ``str``."""
    return encrypt(plaintext.encode("utf-8"), key)


def decrypt_text(enc_data: Union[str, bytes], key: bytes) -> str:
    """Convenience wrapper: decrypt and return the result as UTF-8 ``str``."""
    return decrypt(enc_data, key).decode("utf-8")


def random_token(length: int = 32) -> str:
    """Return a URL-safe random token (used for session/JWT secrets)."""
    if length < 1:
        raise ValueError("token length must be positive")
    return base64.urlsafe_b64encode(os.urandom(length)).rstrip(b"=").decode("ascii")


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    salt = generate_salt()
    key = derive_key("correct horse battery staple", salt)
    cipher = encrypt(b"Hello, SentinelsX", key)
    print("plaintext:", decrypt(cipher, key).decode())
    print("secret:", random_token())
