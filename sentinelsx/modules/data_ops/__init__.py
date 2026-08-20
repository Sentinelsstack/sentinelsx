"""Data transformation facade for SentinelsX (CyberChef-like).

The :class:`DataTransformer` wraps the encoding, hashing and crypto
operations behind the :class:`Recipe` engine, and exposes the parameterised
operations (HMAC/AES/RSA) directly.
"""

from __future__ import annotations

from typing import List, Union

from .crypto_ops import (
    aes_decrypt_cbc,
    aes_decrypt_gcm,
    aes_encrypt_cbc,
    aes_encrypt_gcm,
    derive_key_from_password,
    generate_aes_key,
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
)
from .hashing import hmac_sha256
from .recipe_engine import (
    OPERATIONS,
    PARAMETERISED_OPERATIONS,
    Recipe,
    apply_operation,
    list_operations,
)


class DataTransformer:
    """High-level interface to the transformation engine.

    Example::

        dt = DataTransformer()
        dt.apply_recipe(["from_base64", "to_hex"], "SGVsbG8=")
        # -> "48656c6c6f"
    """

    # -- recipes -----------------------------------------------------------

    def apply_recipe(
        self,
        recipe: Union[Recipe, List[str], str],
        input_data: Union[str, bytes],
    ) -> str:
        """Apply a recipe to *input_data* and return the text result.

        Args:
            recipe: A :class:`Recipe`, a list of operation names, or one name.
            input_data: The raw input.

        Returns:
            The transformed output decoded as UTF-8.
        """
        r = recipe if isinstance(recipe, Recipe) else Recipe(recipe)
        return r.apply_text(input_data)

    def make_recipe(self, operations: List[str], name: str = "") -> Recipe:
        """Create and return a named :class:`Recipe`."""
        return Recipe(operations, name=name)

    def operations(self) -> List[dict]:
        """List all recipe-usable operations."""
        return list_operations()

    # -- direct parameterised operations -----------------------------------

    def hmac_sha256(self, key: Union[str, bytes], data: Union[str, bytes]) -> str:
        return hmac_sha256(key, data).decode("ascii")

    def aes_gcm_encrypt(self, data: Union[str, bytes], key: Union[str, bytes]) -> str:
        return aes_encrypt_gcm(data, key)

    def aes_gcm_decrypt(self, enc: Union[str, bytes], key: Union[str, bytes]) -> str:
        return aes_decrypt_gcm(enc, key).decode("utf-8", "replace")

    def aes_cbc_encrypt(self, data: Union[str, bytes], key: Union[str, bytes]) -> str:
        return aes_encrypt_cbc(data, key)

    def aes_cbc_decrypt(self, enc: Union[str, bytes], key: Union[str, bytes]) -> str:
        return aes_decrypt_cbc(enc, key).decode("utf-8", "replace")

    def rsa_encrypt(self, data: Union[str, bytes], public_key: Union[str, bytes]) -> str:
        return rsa_encrypt(data, public_key)

    def rsa_decrypt(self, enc: Union[str, bytes], private_key: Union[str, bytes]) -> str:
        return rsa_decrypt(enc, private_key).decode("utf-8", "replace")

    def generate_aes_key(self) -> str:
        return generate_aes_key().hex()

    def generate_rsa_keypair(self) -> dict:
        private_pem, public_pem = generate_rsa_keypair()
        return {
            "private_key": private_pem.decode("ascii"),
            "public_key": public_pem.decode("ascii"),
        }


__all__ = [
    "DataTransformer",
    "Recipe",
    "list_operations",
    "apply_operation",
    "OPERATIONS",
    "PARAMETERISED_OPERATIONS",
]