"""Configuration loading and the encrypted secrets vault.

* :class:`Config` loads non-sensitive settings in **layers** (lowest to
  highest priority):

  1. :data:`DEFAULT_SETTINGS` - documented built-in defaults;
  2. the installed ``<project>/config/settings.yaml``;
  3. the *user* ``<runtime>/config/settings.yaml`` (e.g. ``SENTINELSX_DATA_DIR``);
  4. a project file in the current directory (``sentinelsx.yaml`` or
     ``.sentinelsx.yaml``);
  5. environment overrides ``SENTINELSX__section__key=value`` (YAML values);
  6. an explicit ``--config PATH`` file.

  Nested tables are deep-merged, scalars/lists replace, and every layer is
  recorded in :attr:`Config.sources` for ``sentinelsx config sources``.
  :meth:`Config.validate` checks types and unknown keys; loading never raises.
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
import os
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidTag

from .crypto import PBKDF2_ITERATIONS, decrypt, derive_key, encrypt, generate_salt
from .utils import data_path, resource_path, restrict_permissions

#: Project root: .../sentinelsx (parent of the core package). Frozen-aware.
PROJECT_ROOT = resource_path()

#: Marker written to the vault so a wrong password never yields valid data.
_VAULT_MAGIC = "SENTINELSX_VAULT_V1"

#: Environment prefix for configuration overrides (``__`` separates levels).
ENV_PREFIX = "SENTINELSX__"

#: Project-local configuration file names (first match wins).
PROJECT_CONFIG_FILES = ("sentinelsx.yaml", ".sentinelsx.yaml")

#: Documented built-in defaults.  They mirror the shipped
#: ``config/settings.yaml`` template (and the modules' own constants) so the
#: defaults layer never changes behaviour - it just makes the defaults visible
#: (``sentinelsx config show``) and overridable.
DEFAULT_SETTINGS: dict[str, Any] = {
    "general": {"app_name": "SentinelsX", "default_role": "viewer"},
    "logging": {"dir": "logs", "audit_file": "audit.log", "verbose": False},
    "vault": {"file": "vault.enc"},
    "database": {"url": ""},
    "auth": {"token_expiry_hours": 8},
    "network": {
        "scan": {
            "default_ports": "1-1000",
            "connect_timeout": 1.0,
            "max_workers": 100,
            "overall_timeout": 300,
        },
        "recon": {"dns_timeout": 3, "http_timeout": 10, "max_subdomains": 2000},
    },
    "data_ops": {"max_input_size": 10_485_760},
    "defensive": {
        "max_failed_logins_before_alert": 5,
        "severities": ["info", "low", "medium", "high", "critical"],
    },
    "reporting": {"output_dir": "reports"},
    "notifications": {
        "webhook_url": "",
        "min_severity": "high",
        "timeout": 5,
    },
    "web": {"host": "127.0.0.1", "port": 5000},
}

#: Validation schema: dotted key -> ``(accepted types, description)``.
#: Unknown keys are reported as warnings (additive: plugins may add keys).
SETTINGS_SCHEMA: dict[str, tuple[tuple[str, ...], str]] = {
    "general.app_name": (("str",), "product name used in reports/banners"),
    "general.default_role": (("str",), "role given to a newly created user"),
    "logging.dir": (("str",), "directory for log files"),
    "logging.audit_file": (("str",), "audit log file name"),
    "logging.verbose": (("bool",), "default verbose mode"),
    "vault.file": (("str",), "encrypted vault file name"),
    "database.url": (("str",), "SQLAlchemy URL (empty = local SQLite)"),
    "auth.token_expiry_hours": (("int",), "web session token lifetime (hours)"),
    "network.scan.default_ports": (("str",), "default port spec for scans"),
    "network.scan.connect_timeout": (("number",), "TCP connect timeout (seconds)"),
    "network.scan.max_workers": (("int",), "concurrent workers for scans"),
    "network.scan.overall_timeout": (("int",), "timeout for a whole scan (seconds)"),
    "network.recon.dns_timeout": (("number",), "DNS query timeout (seconds)"),
    "network.recon.http_timeout": (("number",), "HTTP probe timeout (seconds)"),
    "network.recon.max_subdomains": (("int",), "subdomain cap per recon run"),
    "data_ops.max_input_size": (("int",), "maximum accepted input size (bytes)"),
    "defensive.max_failed_logins_before_alert": (
        ("int",),
        "failed logins before an alert",
    ),
    "defensive.severities": (("list",), "severity vocabulary (low -> high)"),
    "reporting.output_dir": (("str",), "default directory for generated reports"),
    "notifications.webhook_url": (
        ("str",),
        "default webhook for `sentinelsx notify` (empty = disabled)",
    ),
    "notifications.min_severity": (
        ("str",),
        "minimum severity included in notifications",
    ),
    "notifications.timeout": (
        ("number",),
        "webhook request timeout (seconds)",
    ),
    "web.host": (("str",), "web console bind address"),
    "web.port": (("int",), "web console port"),
}

#: Process-wide configuration override (set by ``--config``).
_CONFIG_DIR_OVERRIDE: Path | None = None
_CONFIG_FILE_OVERRIDE: Path | None = None


def set_config_dir(path: str | Path | None) -> None:
    """Point the configuration at *path* (the highest-priority file layer).

    *path* may be a settings **file** (used verbatim) or a **directory**
    (its ``settings.yaml`` is loaded).  ``None`` clears the override.  The
    override is merged *on top of* the other layers, so a file may contain
    only the keys it wants to change.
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


def deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into a copy of *base*.

    Nested dicts merge key by key; every other value (including lists) in
    *override* replaces the base value.
    """
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _flatten(node: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten a nested settings dict into dotted keys."""
    flat: dict[str, Any] = {}
    for key, value in (node or {}).items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            flat.update(_flatten(value, path))
        else:
            flat[path] = value
    return flat


def _type_name(value: Any) -> str:
    """Name used in validation messages."""
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return type(value).__name__


def _type_ok(value: Any, accepted: tuple[str, ...]) -> bool:
    """True when *value* matches one of the *accepted* type names."""
    if "number" in accepted and isinstance(value, (int, float)) and not isinstance(
        value, bool
    ):
        return True
    if "int" in accepted and isinstance(value, int) and not isinstance(value, bool):
        return True
    if "bool" in accepted and isinstance(value, bool):
        return True
    if "str" in accepted and isinstance(value, str):
        return True
    if "list" in accepted and isinstance(value, list):
        return True
    if "dict" in accepted and isinstance(value, dict):
        return True
    return False


def _read_yaml(path: Path) -> tuple[dict[str, Any], str | None]:
    """Read a YAML settings file; returns ``(data, error)``."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle) or {}
    except OSError as exc:
        return {}, f"cannot read {path}: {exc}"
    except yaml.YAMLError as exc:
        return {}, f"invalid YAML in {path}: {exc}"
    if not isinstance(loaded, dict):
        return {}, f"{path}: the top level must be a mapping"
    return loaded, None


def _env_overrides(environ: dict[str, str] | None = None) -> tuple[dict, list[str]]:
    """Build the env layer from ``SENTINELSX__a__b=value`` variables."""
    source = environ if environ is not None else os.environ
    overrides: dict[str, Any] = {}
    problems: list[str] = []
    for name in sorted(source):
        if not name.startswith(ENV_PREFIX):
            continue
        parts = [p.lower() for p in name[len(ENV_PREFIX) :].split("__") if p]
        if not parts:
            problems.append(f"{name}: empty configuration path")
            continue
        try:
            value = yaml.safe_load(source[name])
        except yaml.YAMLError as exc:
            problems.append(f"{name}: invalid value ({exc})")
            continue
        node: dict[str, Any] = overrides
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                child = {}
                node[part] = child
            node = child
        node[parts[-1]] = value
    return overrides, problems


class Config:
    """Layered, validated access to the non-sensitive settings.

    Example::

        cfg = Config()
        cfg.get("network.scan.default_ports")       # "1-1000"
        cfg.get("logging.dir", "logs")              # fallback default
        cfg.sources                                  # layer provenance
        cfg.validate()                               # [] when clean

    A process-wide override can be set with :func:`set_config_dir` - the CLI's
    ``--config PATH`` flag uses it so every module picks the same file up.
    """

    def __init__(
        self,
        config_dir: Path | None = None,
        *,
        env: dict[str, str] | None = None,
        project_dir: Path | None = None,
    ) -> None:
        self.config_dir = (
            Path(config_dir)
            if config_dir
            else (_CONFIG_DIR_OVERRIDE or PROJECT_ROOT / "config")
        )
        #: Explicit settings file (from ``--config``); overrides the default
        #: ``<config_dir>/settings.yaml`` name.
        self._file_override = _CONFIG_FILE_OVERRIDE if config_dir is None else None
        self._env = env
        self._project_dir = Path(project_dir) if project_dir else Path.cwd()
        self._settings: dict = {}
        #: Layer provenance, lowest priority first.
        self.sources: list[dict[str, Any]] = []
        self.load_errors: list[str] = []
        self.reload()

    @property
    def settings_path(self) -> Path:
        """Path of the explicit/highest-priority settings file."""
        if self._file_override is not None:
            return self._file_override
        return self.config_dir / "settings.yaml"

    # -- layers ------------------------------------------------------------

    def _layer_paths(self) -> list[tuple[str, Path]]:
        """Return the file layers in priority order (lowest first)."""
        layers: list[tuple[str, Path]] = [
            ("install", self.config_dir / "settings.yaml"),
            ("user", data_path("config", "settings.yaml")),
        ]
        for name in PROJECT_CONFIG_FILES:
            candidate = self._project_dir / name
            if candidate.is_file():
                layers.append(("project", candidate))
                break
        return layers

    def reload(self) -> None:
        """Rebuild the merged settings from every layer."""
        self.load_errors = []
        merged: dict[str, Any] = copy.deepcopy(DEFAULT_SETTINGS)
        self.sources = [
            {"layer": "defaults", "path": None, "found": True, "keys": len(
                _flatten(DEFAULT_SETTINGS)
            )}
        ]
        seen: set[Path] = set()
        for layer, path in self._layer_paths():
            try:
                resolved = path.resolve()
            except OSError:  # pragma: no cover - defensive
                resolved = path
            if resolved in seen or not path.is_file():
                continue
            seen.add(resolved)
            data, error = _read_yaml(path)
            if error:
                self.load_errors.append(error)
                self.sources.append(
                    {"layer": layer, "path": str(path), "found": True, "keys": 0}
                )
                continue
            merged = deep_merge(merged, data)
            self.sources.append(
                {
                    "layer": layer,
                    "path": str(path),
                    "found": True,
                    "keys": len(_flatten(data)),
                }
            )
        env_layer, env_problems = _env_overrides(self._env)
        self.load_errors.extend(env_problems)
        if env_layer:
            merged = deep_merge(merged, env_layer)
            self.sources.append(
                {
                    "layer": "env",
                    "path": None,
                    "found": True,
                    "keys": len(_flatten(env_layer)),
                }
            )
        explicit = self._file_override
        if explicit is not None:
            if explicit.is_file():
                data, error = _read_yaml(explicit)
                if error:
                    self.load_errors.append(error)
                else:
                    merged = deep_merge(merged, data)
                self.sources.append(
                    {
                        "layer": "explicit",
                        "path": str(explicit),
                        "found": True,
                        "keys": len(_flatten(data)) if not error else 0,
                    }
                )
            else:
                self.load_errors.append(f"config file not found: {explicit}")
                self.sources.append(
                    {"layer": "explicit", "path": str(explicit), "found": False, "keys": 0}
                )
        self._settings = merged

    # -- accessors ---------------------------------------------------------

    def get(self, key: str, default: Any = None) -> Any:
        """Fetch a dotted setting path, e.g. ``"network.scan.default_ports"``."""
        node: Any = self._settings
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def as_dict(self) -> dict:
        """Return a deep copy of the merged settings."""
        return copy.deepcopy(self._settings)

    def flat(self) -> dict[str, Any]:
        """Return the merged settings as dotted keys."""
        return _flatten(self._settings)

    def validate(self) -> list[str]:
        """Check the merged settings against :data:`SETTINGS_SCHEMA`.

        Returns a list of problems (``"error: ..."`` / ``"warning: ..."``);
        an empty list means the configuration is valid.  Unknown keys are
        warnings so plugins and future modules can add their own.
        """
        problems = [f"error: {message}" for message in self.load_errors]
        flat = self.flat()
        for key, (accepted, description) in SETTINGS_SCHEMA.items():
            if key not in flat:
                continue
            value = flat[key]
            if not _type_ok(value, accepted):
                problems.append(
                    f"error: {key} must be {'/'.join(accepted)} "
                    f"({description}), got {_type_name(value)} {value!r}"
                )
        for key in flat:
            if key not in SETTINGS_SCHEMA:
                problems.append(f"warning: unknown setting {key}")
        return problems

    def errors(self) -> list[str]:
        """Only the ``error:`` entries of :meth:`validate`."""
        return [p for p in self.validate() if p.startswith("error:")]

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
        # The vault holds every signing key; never leave it with inherited
        # (possibly world-readable) permissions - notably on Windows.
        restrict_permissions(self.path)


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
