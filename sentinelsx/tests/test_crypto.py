"""Unit tests for sentinelsx.core.crypto."""

import pytest
from cryptography.exceptions import InvalidTag

from sentinelsx.core.crypto import (
    decrypt,
    decrypt_text,
    derive_key,
    encrypt,
    encrypt_text,
    generate_salt,
    generate_secret,
    random_token,
)


def test_generate_salt_size():
    assert len(generate_salt()) == 16
    assert len(generate_salt(32)) == 32


def test_generate_secret_size():
    assert len(generate_secret()) == 32


def test_derive_key_length():
    salt = generate_salt()
    key = derive_key("correct horse battery staple", salt)
    assert len(key) == 32


def test_derive_key_deterministic():
    salt = generate_salt()
    assert derive_key("pw", salt) == derive_key("pw", salt)


def test_derive_key_different_salts():
    assert derive_key("pw", generate_salt()) != derive_key("pw", generate_salt())


def test_encrypt_decrypt_roundtrip():
    salt = generate_salt()
    key = derive_key("s3cret", salt)
    cipher = encrypt(b"Hello, SentinelsX", key)
    assert decrypt(cipher, key) == b"Hello, SentinelsX"


def test_encrypt_text_roundtrip():
    key = generate_secret()
    enc = encrypt_text("secret payload", key)
    assert decrypt_text(enc, key) == "secret payload"


def test_wrong_key_fails():
    key = generate_secret()
    other = generate_secret()
    cipher = encrypt(b"data", key)
    with pytest.raises(InvalidTag):
        decrypt(cipher, other)


def test_tampered_ciphertext_fails():
    key = generate_secret()
    cipher = encrypt(b"authentic", key)
    tampered = cipher[:-4] + ("AAAA" if not cipher.endswith("AAAA") else "BBBB")
    with pytest.raises(InvalidTag):
        decrypt(tampered, key)


def test_encrypt_requires_32_byte_key():
    with pytest.raises(ValueError):
        encrypt(b"data", b"short-key")


def test_random_token_unique_and_safe():
    tokens = {random_token() for _ in range(50)}
    assert len(tokens) == 50
    for token in tokens:
        assert all(c.isalnum() or c in "-_" for c in token)
