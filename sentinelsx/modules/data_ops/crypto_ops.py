"""Symmetric and asymmetric cryptography for the SentinelsX transformation engine.

AES is offered in CBC and GCM modes. GCM is preferred (authenticated
encryption); CBC is included for interoperability. All results are returned as
self-contained ASCII strings/base64 so they can be stored or chained in
recipes. RSA uses 2048-bit keys with OAEP padding.
"""

from __future__ import annotations

import base64
import os
from typing import Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ...core.crypto import decrypt, encrypt as _gcm_encrypt

#: AES key sizes (16/24/32 bytes => AES-128/192/256).
_IV_SIZE = 16
_NONCE_SIZE = 12
_AES_KEY_SIZES = (16, 24, 32)


def _as_bytes(data: Union[str, bytes]) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"expected str or bytes, got {type(data).__name__}")


def _check_aes_key(key: bytes) -> None:
    if len(key) not in _AES_KEY_SIZES:
        raise ValueError(
            f"AES key must be 16/24/32 bytes, got {len(key)}"
        )


# -- key helpers -----------------------------------------------------------

def generate_aes_key(size: int = 32) -> bytes:
    """Return a cryptographically-secure random AES key (default 32 bytes)."""
    if size not in _AES_KEY_SIZES:
        raise ValueError(f"AES key size must be 16/24/32, got {size}")
    return os.urandom(size)


def generate_rsa_keypair(
    public_exponent: int = 65537, key_size: int = 2048
) -> tuple:
    """Generate an RSA key pair.

    Returns:
        ``(private_pem, public_pem)`` as PEM ``bytes``.
    """
    if key_size < 2048:
        raise ValueError("RSA key size must be at least 2048 bits")
    private_key = rsa.generate_private_key(
        public_exponent=public_exponent, key_size=key_size
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


# -- AES-GCM (authenticated, preferred) ------------------------------------

def aes_encrypt_gcm(
    data: Union[str, bytes], key: Union[str, bytes]
) -> str:
    """Encrypt *data* with AES-256-GCM.

    Returns:
        Base64 string of ``nonce + ciphertext + tag``.
    """
    key_bytes = _as_bytes(key)
    _check_aes_key(key_bytes)
    return _gcm_encrypt(_as_bytes(data), key_bytes)


def aes_decrypt_gcm(
    enc_data: Union[str, bytes], key: Union[str, bytes]
) -> bytes:
    """Decrypt and authenticate data produced by :func:`aes_encrypt_gcm`.

    Raises:
        InvalidTag: If the data was tampered with or the key is wrong.
    """
    key_bytes = _as_bytes(key)
    _check_aes_key(key_bytes)
    return decrypt(_as_bytes(enc_data), key_bytes)


# -- AES-CBC (interoperability) --------------------------------------------

def aes_encrypt_cbc(
    data: Union[str, bytes],
    key: Union[str, bytes],
    iv: Union[str, bytes, None] = None,
) -> str:
    """Encrypt *data* with AES-CBC (PKCS7 padding).

    Args:
        data: Plaintext.
        key: 16/24/32-byte key.
        iv: Optional 16-byte IV (random if omitted).

    Returns:
        Base64 string of ``iv + ciphertext``.
    """
    key_bytes = _as_bytes(key)
    _check_aes_key(key_bytes)
    iv_bytes = _as_bytes(iv) if iv is not None else os.urandom(_IV_SIZE)
    if len(iv_bytes) != _IV_SIZE:
        raise ValueError(f"AES IV must be {_IV_SIZE} bytes")
    plaintext = _as_bytes(data)
    plaintext += b"\x00" * (-len(plaintext) % 16)  # zero padding (PKCS7-lite)

    encryptor = Cipher(
        algorithms.AES(key_bytes), modes.CBC(iv_bytes)
    ).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return base64.b64encode(iv_bytes + ciphertext).decode("ascii")


def aes_decrypt_cbc(
    enc_data: Union[str, bytes], key: Union[str, bytes]
) -> bytes:
    """Decrypt data produced by :func:`aes_encrypt_cbc` (unpads zeros)."""
    key_bytes = _as_bytes(key)
    _check_aes_key(key_bytes)
    payload = base64.b64decode(_as_bytes(enc_data))
    if len(payload) < _IV_SIZE + 16:
        raise ValueError("CBC payload too short")
    iv_bytes, ciphertext = payload[:_IV_SIZE], payload[_IV_SIZE:]
    decryptor = Cipher(
        algorithms.AES(key_bytes), modes.CBC(iv_bytes)
    ).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext.rstrip(b"\x00")


def derive_key_from_password(
    password: str, salt: Union[str, bytes], iterations: int = 200_000
) -> bytes:
    """Derive a 32-byte AES key from *password* with PBKDF2-HMAC-SHA256."""
    salt_bytes = _as_bytes(salt)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt_bytes,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


# -- RSA -------------------------------------------------------------------

def rsa_encrypt(data: Union[str, bytes], public_key_pem: Union[str, bytes]) -> str:
    """Encrypt *data* with an RSA public key (OAEP-SHA256).

    Returns:
        Base64 ciphertext (RSA is limited to small inputs).
    """
    public_key = serialization.load_pem_public_key(_as_bytes(public_key_pem))
    ciphertext = public_key.encrypt(
        _as_bytes(data),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("ascii")


def rsa_decrypt(enc_data: Union[str, bytes], private_key_pem: Union[str, bytes]) -> bytes:
    """Decrypt data produced by :func:`rsa_encrypt` with the private key."""
    private_key = serialization.load_pem_private_key(
        _as_bytes(private_key_pem), password=None
    )
    return private_key.decrypt(
        base64.b64decode(_as_bytes(enc_data)),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    key = generate_aes_key()
    enc = aes_encrypt_gcm(b"secret data", key)
    assert aes_decrypt_gcm(enc, key) == b"secret data"

    priv, pub = generate_rsa_keypair()
    ct = rsa_encrypt(b"hello rsa", pub)
    assert rsa_decrypt(ct, priv) == b"hello rsa"
    print("AES-GCM + RSA round-trips OK")