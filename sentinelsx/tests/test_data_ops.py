"""Unit tests for the data transformation module (encodings, crypto, recipes)."""

import sys

import pytest
from cryptography.exceptions import InvalidTag

from sentinelsx.modules.data_ops import DataTransformer, Recipe, list_operations
from sentinelsx.modules.data_ops.crypto_ops import (
    aes_decrypt_cbc,
    aes_decrypt_gcm,
    aes_encrypt_cbc,
    aes_encrypt_gcm,
    generate_aes_key,
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
)
from sentinelsx.modules.data_ops.encodings import (
    from_base32,
    from_base64,
    from_binary,
    from_decimal,
    from_hex,
    from_url,
    to_base32,
    to_base64,
    to_binary,
    to_decimal,
    to_hex,
    to_url,
)
from sentinelsx.modules.data_ops.hashing import hmac_sha256, sha256


def test_encoding_round_trips():
    assert from_base64(to_base64(b"hello")) == b"hello"
    assert from_hex(to_hex(b"\x00\x01\xff")) == b"\x00\x01\xff"
    assert from_url(to_url(b"a b&c")) == b"a b&c"
    assert from_base32(to_base32(b"data")) == b"data"
    assert from_binary(to_binary(b"AB")) == b"AB"
    assert from_decimal(to_decimal(b"\x00\x7f\xff")) == b"\x00\x7f\xff"


def test_recipe_chain_from_base64_to_hex():
    recipe = Recipe(["from_base64", "to_hex"])
    assert recipe.apply(b"SGVsbG8=") == b"48656c6c6f"


def test_recipe_unknown_operation_rejected():
    with pytest.raises(ValueError):
        Recipe(["not_an_operation"])


def test_hash_digests():
    assert sha256(b"abc").decode() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert hmac_sha256(b"key", b"data") != sha256(b"key")


def test_aes_gcm_roundtrip():
    key = generate_aes_key()
    enc = aes_encrypt_gcm(b"top secret", key)
    assert aes_decrypt_gcm(enc, key) == b"top secret"


def test_aes_gcm_tamper_detected():
    key = generate_aes_key()
    enc = aes_encrypt_gcm(b"secret", key)
    tampered = enc[:-6] + ("ABCDEF" if not enc.endswith("ABCDEF") else "123456")
    with pytest.raises(InvalidTag):
        aes_decrypt_gcm(tampered, key)


def test_aes_cbc_roundtrip():
    key = generate_aes_key()
    enc = aes_encrypt_cbc(b"block data 12345", key)
    assert aes_decrypt_cbc(enc, key) == b"block data 12345"


def test_aes_cbc_trailing_zeros_roundtrip():
    # Regression test: the previous zero-padding implementation stripped
    # trailing \x00 bytes from the plaintext, silently corrupting messages
    # that happened to end in zero bytes. PKCS#7 preserves all bytes.
    key = generate_aes_key()
    for payload in (
        b"normal data ends with zeros\x00\x00\x00",
        b"\x00" * 1,
        b"\x00" * 15,
        b"\x00" * 16,
        b"\x00" * 17,
        b"\xff" * 16,
        b"",  # empty plaintext (one full pad block)
    ):
        enc = aes_encrypt_cbc(payload, key)
        assert (
            aes_decrypt_cbc(enc, key) == payload
        ), f"round-trip failed for payload of length {len(payload)}"


def test_aes_cbc_trailing_zeros():
    # Lock-in regression test for trailing-zero handling (exact name for CI).
    # Ensures PKCS#7 padding preserves trailing NUL bytes instead of stripping them.
    key = generate_aes_key()
    payloads = [
        b"ends with zeros\x00\x00",
        b"\x00" * 1,
        b"\x00" * 16,
        b"\x00" * 32,
        b"",
    ]
    for p in payloads:
        enc = aes_encrypt_cbc(p, key)
        dec = aes_decrypt_cbc(enc, key)
        assert dec == p, f"trailing zeros lost for payload len={len(p)}"


def test_aes_cbc_tampered_payload_rejected():
    # PKCS#7 must reject a payload whose padding bytes have been altered.
    key = generate_aes_key()
    enc = aes_encrypt_cbc(b"important secret", key)
    # Flip the last base64 char to corrupt the final block.
    tampered = enc[:-1] + ("A" if not enc.endswith("A") else "B")
    with pytest.raises(ValueError):
        aes_decrypt_cbc(tampered, key)


def test_aes_cbc_malformed_length_rejected():
    # Non-block-aligned ciphertext must raise instead of returning garbage.
    import base64 as _b64

    import pytest as _pytest

    key = generate_aes_key()
    bad = _b64.b64encode(b"\x00" * 16 + b"\x01").decode("ascii")  # 1-byte ct
    with _pytest.raises(ValueError):
        aes_decrypt_cbc(bad, key)


def test_rsa_roundtrip():
    private_pem, public_pem = generate_rsa_keypair()
    cipher = rsa_encrypt(b"rsa secret", public_pem)
    assert rsa_decrypt(cipher, private_pem) == b"rsa secret"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows temp directory permission issue with tmp_path fixture",
)
def test_recipe_save_load(tmp_path):
    recipe = Recipe(["from_base64", "to_hex"], name="b64-to-hex")
    path = tmp_path / "recipe.json"
    recipe.save(path)
    loaded = Recipe.load(path)
    assert loaded.name == "b64-to-hex"
    assert loaded.apply(b"SGVsbG8=") == b"48656c6c6f"


def test_transformer_facade():
    transformer = DataTransformer()
    assert (
        transformer.apply_recipe(["from_base64", "to_hex"], "SGVsbG8=") == "48656c6c6f"
    )


def test_list_operations_nonempty():
    ops = list_operations()
    assert len(ops) >= 10
    assert {"name", "description"} <= set(ops[0])
