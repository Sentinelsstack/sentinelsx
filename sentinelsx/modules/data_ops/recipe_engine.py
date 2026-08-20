"""Recipe engine for the SentinelsX transformation module (CyberChef-like).

A :class:`Recipe` is an ordered list of named operations applied sequentially
to an input. Operations are registered in :data:`OPERATIONS` (name -> callable
taking ``bytes`` and returning ``bytes``). Recipes can be serialised to JSON and
loaded back so transformations are reusable and shareable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Dict, List, Union

from . import encodings, hashing, crypto_ops

#: Registry of operations: name -> (callable, short description).
OPERATIONS: Dict[str, Callable[[bytes], bytes]] = {
    # encodings
    "to_base64": encodings.to_base64,
    "from_base64": encodings.from_base64,
    "to_base64url": encodings.to_base64url,
    "from_base64url": encodings.from_base64url,
    "to_base32": encodings.to_base32,
    "from_base32": encodings.from_base32,
    "to_hex": encodings.to_hex,
    "from_hex": encodings.from_hex,
    "to_url": encodings.to_url,
    "from_url": encodings.from_url,
    "to_html": encodings.to_html,
    "from_html": encodings.from_html,
    "to_binary": encodings.to_binary,
    "from_binary": encodings.from_binary,
    "to_decimal": encodings.to_decimal,
    "from_decimal": encodings.from_decimal,
    # hashing
    "md5": hashing.md5,
    "sha1": hashing.sha1,
    "sha256": hashing.sha256,
    "sha512": hashing.sha512,
}

#: Operations requiring extra arguments (not usable in plain recipes).
PARAMETERISED_OPERATIONS: Dict[str, str] = {
    "hmac_sha256": "secret key + data",
    "aes_encrypt_gcm": "key",
    "aes_decrypt_gcm": "key",
    "aes_encrypt_cbc": "key [+ iv]",
    "aes_decrypt_cbc": "key",
    "rsa_encrypt": "public PEM key",
    "rsa_decrypt": "private PEM key",
}

#: Human-readable descriptions for CLI help.
DESCRIPTIONS: Dict[str, str] = {
    "to_base64": "Encode to standard Base64",
    "from_base64": "Decode standard Base64",
    "to_base64url": "Encode to URL-safe Base64",
    "from_base64url": "Decode URL-safe Base64",
    "to_base32": "Encode to Base32",
    "from_base32": "Decode Base32",
    "to_hex": "Encode to hex",
    "from_hex": "Decode hex",
    "to_url": "Percent-encode (URL)",
    "from_url": "Percent-decode (URL)",
    "to_html": "Escape HTML entities",
    "from_html": "Unescape HTML entities",
    "to_binary": "Encode to binary (8-bit groups)",
    "from_binary": "Decode binary",
    "to_decimal": "Encode to decimal byte values",
    "from_decimal": "Decode decimal byte values",
    "md5": "MD5 digest (hex)",
    "sha1": "SHA-1 digest (hex)",
    "sha256": "SHA-256 digest (hex)",
    "sha512": "SHA-512 digest (hex)",
}


def apply_operation(name: str, data: bytes) -> bytes:
    """Apply the named operation to *data*.

    Raises:
        KeyError: If the operation is unknown or requires parameters.
    """
    if name in PARAMETERISED_OPERATIONS:
        raise KeyError(
            f"operation {name!r} needs parameters "
            f"({PARAMETERISED_OPERATIONS[name]}); not usable in a recipe"
        )
    if name not in OPERATIONS:
        raise KeyError(
            f"unknown operation {name!r}; use list_operations() for choices"
        )
    return OPERATIONS[name](data)


def list_operations() -> List[Dict[str, str]]:
    """Return all recipe-usable operations with descriptions."""
    return [
        {"name": name, "description": DESCRIPTIONS.get(name, "")}
        for name in sorted(OPERATIONS)
    ]


class Recipe:
    """An ordered list of transformation operations.

    Example::

        recipe = Recipe(["from_base64", "to_hex"])
        recipe.apply(b"SGVsbG8=")   # -> b"48656c6c6f"
    """

    def __init__(self, operations: Union[List[str], str, None] = None,
                 name: str = "") -> None:
        self.name = name or ""
        self.operations: List[str] = []
        if operations:
            if isinstance(operations, str):
                operations = [operations]
            for op in operations:
                self.add(op)

    def add(self, operation: str) -> "Recipe":
        """Append *operation* (validating it is recipe-usable)."""
        if operation in PARAMETERISED_OPERATIONS:
            raise ValueError(
                f"{operation!r} requires parameters and cannot be chained"
            )
        if operation not in OPERATIONS:
            raise ValueError(
                f"unknown operation {operation!r}; use list_operations()"
            )
        self.operations.append(operation)
        return self

    def apply(self, input_data: Union[str, bytes]) -> bytes:
        """Run every operation in order over *input_data*.

        Args:
            input_data: The raw input (str is UTF-8 encoded first).

        Returns:
            The transformed ``bytes``.
        """
        if isinstance(input_data, str):
            data: bytes = input_data.encode("utf-8")
        else:
            data = bytes(input_data)
        for op in self.operations:
            data = apply_operation(op, data)
        return data

    def apply_text(self, input_data: Union[str, bytes]) -> str:
        """Convenience: run :meth:`apply` and decode the result as UTF-8."""
        return self.apply(input_data).decode("utf-8", "replace")

    # -- persistence -------------------------------------------------------

    def to_dict(self) -> dict:
        """Return a JSON-serialisable representation."""
        return {"name": self.name, "operations": list(self.operations)}

    @classmethod
    def from_dict(cls, data: dict) -> "Recipe":
        """Build a recipe from :meth:`to_dict` output."""
        recipe = cls(name=str(data.get("name", "")))
        for op in data.get("operations", []):
            recipe.add(op)
        return recipe

    def to_json(self) -> str:
        """Serialise the recipe to a JSON string."""
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, data: Union[str, bytes]) -> "Recipe":
        """Load a recipe from a JSON string."""
        parsed = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
        if not isinstance(parsed, dict):
            raise ValueError("recipe JSON must be an object")
        return cls.from_dict(parsed)

    def save(self, path: Union[str, Path]) -> None:
        """Write the recipe JSON to *path*."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Recipe":
        """Read a recipe previously written with :meth:`save`."""
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Recipe {self.name!r}: {' -> '.join(self.operations)}>"


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    recipe = Recipe(["from_base64", "to_hex"])
    out = recipe.apply(b"SGVsbG8=")
    print("result:", out.decode())
    assert out == b"48656c6c6f"

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "recipe.json"
        recipe.save(p)
        loaded = Recipe.load(p)
        assert loaded.apply(b"SGVsbG8=") == b"48656c6c6f"
        print("recipe save/load OK")