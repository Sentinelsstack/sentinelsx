"""Unit tests for the data transformation module (encodings, crypto, recipes)."""

import pytest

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
    from_base64,
    from_hex,
    from_url,
    to_base32,
    from_base32,
    to_binary,
    from_binary,
    to_decimal,
    from_decimal,
    to_hex,
    to_base64,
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
    with pytest.raises(Exception):
        aes_decrypt_gcm(tampered, key)


def test_aes_cbc_roundtrip():
    key = generate_aes_key()
    enc = aes_encrypt_cbc(b"block data 12345", key)
    assert aes_decrypt_cbc(enc, key) == b"block data 12345"


def test_rsa_roundtrip():
    private_pem, public_pem = generate_rsa_keypair()
    cipher = rsa_encrypt(b"rsa secret", public_pem)
    assert rsa_decrypt(cipher, private_pem) == b"rsa secret"


def test_recipe_save_load(tmp_path):
    recipe = Recipe(["from_base64", "to_hex"], name="b64-to-hex")
    path = tmp_path / "recipe.json"
    recipe.save(path)
    loaded = Recipe.load(path)
    assert loaded.name == "b64-to-hex"
    assert loaded.apply(b"SGVsbG8=") == b"48656c6c6f"


def test_transformer_facade():
    transformer = DataTransformer()
    assert transformer.apply_recipe(["from_base64", "to_hex"], "SGVsbG8=") == "48656c6c6f"


def test_list_operations_nonempty():
    ops = list_operations()
    assert len(ops) >= 10
    assert {"name", "description"} <= set(ops[0])
