"""Configuration loading and the encrypted secrets vault.

* :class:`Config` loads non-sensitive settings from ``config/settings.yaml``.
* :class:`Vault` stores secrets (API keys, credentials, signing keys) in
  ``config/vault.enc``, encrypted with AES-256-GCM under a key derived from the
  master password with PBKDF2-HMAC-SHA256.

The vault can be created once (``Vault.create``) and unlocked on every run by
typing the master password. While locked, :class:`Vault` refuses every read or
write.
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidTag

from .crypto import PBKDF2_ITERATIONS, decrypt, derive_key, encrypt, generate_salt
from .utils import data_path, resource_path

#: Project root: .../sentinelsx (parent of the core package). Frozen-aware.
PROJECT_ROOT = resource_path()

#: Marker written to the vault so a wrong password never yields valid data.
_VAULT_MAGIC = "SENTINELSX_VAULT_V1"

#: Process-wide configuration override (set by ``--config``).
_CONFIG_DIR_OVERRIDE: Path | None = None
_CONFIG_FILE_OVERRIDE: Path | None = None


def set_config_dir(path: str | Path | None) -> None:
    """Point every :class:`Config` instance at *path*.

    *path* may be a settings **file** (used verbatim) or a **directory**
    (its ``settings.yaml`` is loaded).  ``None`` clears the override and
    restores the bundled ``config/`` folder.
    """
    global _CONFIG_DIR_OVERRIDE, _CONFIG_FILE_OVERRIDE
    if path is None:
        _CONFIG_DIR_OVERRIDE = None
        _CONFIG_FILE_OVERRIDE = None
        return
    candidate = Path(path)
    if candidate.is_dir():
        _CONFIG_DIR_OVERRIDE = candidate
        _CONFIG_FILE_OVERRIDE = None
    else:
        _CONFIG_DIR_OVERRIDE = candidate.parent
        _CONFIG_FILE_OVERRIDE = candidate


def get_config_dir() -> Path | None:
    """Return the active configuration directory override (or ``None``)."""
    return _CONFIG_DIR_OVERRIDE


def get_config_file() -> Path | None:
    """Return the explicit settings-file override (or ``None``)."""
    return _CONFIG_FILE_OVERRIDE


class Config:
    """Loads and exposes ``config/settings.yaml`` values.

    Example::

        cfg = Config()
        cfg.get("network.scan.default_ports")       # "1-1000"
        cfg.get("logging.dir", "logs")              # fallback default

    A process-wide override can be set with :func:`set_config_dir` - the CLI's
    ``--config PATH`` flag uses it so every module picks the same file up.
    """

    def __init__(self, config_dir: Path | None = None) -> None:
        self.config_dir = (
            Path(config_dir)
            if config_dir
            else (_CONFIG_DIR_OVERRIDE or PROJECT_ROOT / "config")
        )
        #: Explicit settings file (from ``--config``); overrides the default
        #: ``<config_dir>/settings.yaml`` name.
        self._file_override = _CONFIG_FILE_OVERRIDE if config_dir is None else None
        self._settings: dict = {}
        self.reload()

    @property
    def settings_path(self) -> Path:
        """Path of the settings file this instance reads."""
        if self._file_override is not None:
            return self._file_override
        return self.config_dir / "settings.yaml"

    def reload(self) -> None:
        """(Re)load settings from the settings file if present."""
        path = self.settings_path
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
                self._settings = loaded if isinstance(loaded, dict) else {}
        else:
            self._settings = {}

    def get(self, key: str, default: Any = None) -> Any:
        """Fetch a dotted setting path, e.g. ``"network.scan.default_ports"``."""
        node: Any = self._settings
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def as_dict(self) -> dict:
        """Return a deep copy of the loaded settings."""
        return copy.deepcopy(self._settings)

    @property
    def vault_path(self) -> Path:
        return data_path("config", "vault.enc")

    @property
    def database_path(self) -> Path:
        return data_path("data", "sentinelsx.db")


class Vault:
    """AES-256-GCM encrypted secrets store backed by a single JSON file.

    Example::

        vault = Vault(Config().vault_path)
        vault.create("master-password", {"jwt_secret": "..."})
        vault.unlock("master-password")
        vault.get("jwt_secret")
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._data: dict = {}
        #: Reason of the last failed :meth:`unlock` (``None`` after success).
        self.last_error: str | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def locked(self) -> bool:
        """``True`` until the vault is unlocked or created."""
        return self._key is None

    def exists(self) -> bool:
        """``True`` if the vault file already exists on disk."""
        return self.path.exists()

    def create(self, master_password: str, secrets: dict | None = None) -> None:
        """Create a new vault file with a fresh salt and key.

        Refuses to overwrite an existing vault.

        Raises:
            FileExistsError: If the vault file already exists.
            ValueError: If the master password is empty.
        """
        if self.path.exists():
            raise FileExistsError(f"vault already exists: {self.path}")
        if not master_password:
            raise ValueError("master password must not be empty")
        self._salt = generate_salt()
        self._key = derive_key(master_password, self._salt)
        self._data = dict(secrets or {})
        self._save()

    def unlock(self, master_password: str) -> bool:
        """Unlock the vault with the master password.

        Returns:
            ``True`` on success, ``False`` if the password is wrong, the file
            is missing, or the file is corrupt/tampered with.  The reason is
            available afterwards as :attr:`last_error`.
        """
        self.last_error = None
        if not self.path.exists():
            self.last_error = "no vault file"
            return False
        try:
            header = json.loads(self.path.read_text(encoding="utf-8"))
            salt = base64.b64decode(header["salt"])
            iterations = int(header.get("iterations", PBKDF2_ITERATIONS))
            key = derive_key(master_password, salt, iterations)
            plaintext = decrypt(header["data"], key)
            payload = json.loads(plaintext.decode("utf-8"))
        except InvalidTag:
            # AES-GCM authentication failed: wrong password or tampered file.
            self.last_error = "wrong master password (or the vault was tampered with)"
            return False
        except (json.JSONDecodeError, KeyError, ValueError, binascii.Error) as exc:
            self.last_error = f"corrupt or unreadable vault ({exc})"
            return False
        if payload.get("magic") != _VAULT_MAGIC:
            self.last_error = "vault header is not a SentinelsX vault"
            return False
        self._key = key
        self._salt = salt
        self._data = payload.get("secrets", {})
        return True

    # -- accessors ---------------------------------------------------------

    def get(self, name: str, default: Any = None) -> Any:
        """Return a stored secret (raises while locked)."""
        self._check_unlocked()
        return self._data.get(name, default)

    def set(self, name: str, value: Any) -> None:
        """Store or overwrite a secret and persist the vault."""
        self._check_unlocked()
        self._data[name] = value
        self._save()

    def delete(self, name: str) -> bool:
        """Remove a secret; returns ``True`` if it existed."""
        self._check_unlocked()
        existed = name in self._data
        self._data.pop(name, None)
        if existed:
            self._save()
        return existed

    def keys(self) -> list:
        """Return the names of stored secrets."""
        self._check_unlocked()
        return list(self._data)

    # -- internals ---------------------------------------------------------

    def _check_unlocked(self) -> None:
        if self.locked:
            raise PermissionError("vault is locked: unlock it with the master password")

    def _save(self) -> None:
        if self._key is None or self._salt is None:
            raise RuntimeError("cannot save a vault that is not initialised")
        payload = {"magic": _VAULT_MAGIC, "secrets": self._data}
        header = {
            "version": 1,
            "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "data": encrypt(json.dumps(payload).encode("utf-8"), self._key),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(header, indent=2), encoding="utf-8")


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        v = Vault(Path(tmp) / "vault.enc")
        v.create("test-password", {"jwt_secret": "topsecret"})
        assert v.locked is False
        assert v.get("jwt_secret") == "topsecret"

        v2 = Vault(v.path)
        assert v2.unlock("wrong") is False
        assert v2.unlock("test-password") is True
        assert v2.get("jwt_secret") == "topsecret"
        print("vault round-trip OK")
