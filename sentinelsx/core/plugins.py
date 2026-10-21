"""Plugin API for SentinelsX (Phase 5, v2).

Plugins are plain Python modules (``*.py``) in a plugin directory. Each
plugin implements::

    PLUGIN_META = {
        "name": "...",
        "version": "...",
        "description": "...",
        "api_version": 2,          # optional, defaults to 1
    }

    def setup(api):
        api.on("after_recon", my_hook)          # subscribe to events
        api.log("hello from my plugin")         # routed to the audit log
        api.add_finding(title="...", severity="low")   # contribute a finding
        api.config                             # per-plugin configuration dict

Events (payload = deep copy of the module's JSON-serialisable result dict):

* ``after_scan``      - after a network scan completes
* ``after_recon``     - after a recon run completes
* ``after_webapp``    - after a web-app assessment completes
* ``after_password``  - after a password audit completes
* ``after_defensive`` - after a defensive assessment completes

Handler return values are collected and returned by :func:`emit`; a raising
handler is captured (logged) and can never abort the host run.

**API versioning.** ``API_VERSION`` is the API this build implements. A plugin
declaring ``api_version`` 1 keeps working; one declaring a *newer* major
version is refused with a clear error instead of failing mysteriously.

**Findings sink.** ``api.add_finding(**fields)`` queues a canonical finding
(``title`` is required, everything else has the usual defaults). Queued
findings are persisted once the event finishes and are attributed to
``plugin:<name>``; they never carry secrets. A runaway plugin is capped at
:data:`MAX_PLUGIN_FINDINGS` per emit.

**Per-plugin configuration.** ``api.config`` is read from
``<plugin_dir>/<module>.toml`` (or ``.json``) when present. A malformed
config is reported on the plugin entry and does not stop it from loading.
Plugins are *trusted code*: loading executes their module top level, so only
install plugins you would run yourself (there is no sandbox; this is
documented, not pretended).

Discovery: the directory defaults to ``<package>/plugins`` and can be
overridden with the ``SENTINELSX_PLUGIN_DIR`` environment variable or
``sentinelsx plugins --dir PATH``. Loading happens lazily on first
:func:`emit`/:func:`loaded` call; every load starts from a clean registry.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

#: Plugin API implemented by this build.
API_VERSION = 2

#: Plugin API versions this build still loads (older majors stay supported).
SUPPORTED_API_VERSIONS = (1, 2)

#: Events plugins may subscribe to.
EVENTS = (
    "after_scan",
    "after_recon",
    "after_webapp",
    "after_password",
    "after_defensive",
)

#: Safety cap: how many findings one plugin may contribute per emit.
MAX_PLUGIN_FINDINGS = 500

Handler = Callable[[dict], Any]


@dataclass
class Plugin:
    """One loaded (or failed) plugin."""

    name: str
    path: str
    version: str = "0.0.0"
    description: str = ""
    api_version: int = 1
    events: list[str] = field(default_factory=list)
    error: str | None = None
    config_error: str | None = None
    config: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True when the plugin loaded (a config error alone is not fatal)."""
        return self.error is None

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly view (used by ``sentinelsx plugins --json``)."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "api_version": self.api_version,
            "path": self.path,
            "events": list(self.events),
            "error": self.error,
            "config_error": self.config_error,
            "config_keys": sorted(self.config),
        }


class PluginAPI:
    """The object handed to a plugin's ``setup(api)``."""

    def __init__(
        self,
        name: str,
        config: dict[str, Any] | None = None,
        api_version: int = API_VERSION,
    ) -> None:
        self.name = name
        self.events: list[str] = []
        self.config: dict[str, Any] = dict(config or {})
        self.api_version = api_version

    def on(self, event: str, handler: Handler) -> None:
        """Subscribe *handler* to *event* (unknown events are rejected)."""
        if event not in EVENTS:
            raise ValueError(
                f"unknown plugin event {event!r} (choose from {', '.join(EVENTS)})"
            )
        if not callable(handler):
            raise TypeError("plugin handlers must be callable")
        _REGISTRY.setdefault(event, []).append((self.name, handler))
        self.events.append(event)

    def log(self, message: str) -> None:
        """Route a plugin message through the audit log."""
        from .audit import log_event

        log_event("plugin", "message", f"{self.name}: {str(message)[:480]}")

    def get(self, key: str, default: Any = None) -> Any:
        """Read a per-plugin configuration value."""
        return self.config.get(key, default)

    def add_finding(self, finding: Any = None, **fields: Any) -> None:
        """Queue a canonical finding to persist when the event finishes.

        Accepts either a mapping/``Finding`` (*finding*) or keyword fields.
        ``title`` is mandatory; the rest of the canonical model supplies
        defaults. The producing module is always rewritten to
        ``plugin:<name>`` so a finding can be traced back to its source.
        """
        from .findings import Finding

        data: dict[str, Any]
        if finding is None:
            data = dict(fields)
        elif isinstance(finding, dict):
            data = {**finding, **fields}
        else:
            data = {**finding.to_dict(), **fields}
        title = str(data.get("title") or "").strip()
        if not title:
            raise ValueError("plugin findings need a non-empty 'title'")
        data["title"] = title[:256]
        data["module"] = f"plugin:{self.name}"[:32]
        built = Finding.from_dict(data)
        token = _PLUGIN_CONTEXT.get()
        bucket = token if token is not None else _ORPHAN_FINDINGS
        if len(bucket) >= MAX_PLUGIN_FINDINGS:
            from .audit import log_event

            log_event(
                "plugin",
                "findings_cap",
                f"{self.name}: dropped findings beyond {MAX_PLUGIN_FINDINGS}",
            )
            return
        bucket.append(built)

    def emit(self, event: str, payload: dict[str, Any]) -> list[tuple[str, Any]]:
        """Emit a framework event from inside a plugin (same safety rules)."""
        return emit(event, payload)


# module-level registry (rebuilt on every load_all)
_REGISTRY: dict[str, list[tuple[str, Handler]]] = {}
_PLUGINS: list[Plugin] = []


_PLUGIN_CONTEXT: ContextVar[list[Any] | None] = ContextVar(
    "sentinelsx_plugin_findings", default=None
)
_ORPHAN_FINDINGS: list[Any] = []


def plugin_dir(override: str | None = None) -> Path:
    """Resolve the plugin directory (env var beats default).

    The default is the **bundled** plugin folder inside the package (it ships
    the example plugin); a writable runtime folder is used when the package
    has no plugins.  Use ``--dir`` or ``SENTINELSX_PLUGIN_DIR`` to point at
    your own plugins.
    """
    base = override or os.environ.get("SENTINELSX_PLUGIN_DIR") or ""
    if base:
        return Path(base)
    from .utils import data_path, resource_path

    bundled = resource_path("plugins")
    if bundled.is_dir():
        return bundled
    return data_path("plugins")


def _load_config(directory: Path, stem: str) -> tuple[dict[str, Any], str | None]:
    """Load ``<stem>.toml`` or ``<stem>.json`` from *directory*.

    Returns ``(config, error)``.  A missing file is not an error.
    """
    for candidate in (directory / f"{stem}.toml", directory / f"{stem}.json"):
        if not candidate.is_file():
            continue
        try:
            if candidate.suffix == ".toml":
                try:
                    import tomllib
                except ImportError:  # pragma: no cover - Python < 3.11
                    return {}, "TOML config needs Python 3.11+ (tomllib)"
                with candidate.open("rb") as handle:
                    loaded = tomllib.load(handle)
            else:
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - a bad config is isolated
            return {}, f"{candidate.name}: {type(exc).__name__}: {exc}"
        if not isinstance(loaded, dict):
            return {}, f"{candidate.name}: top level must be a table/object"
        return dict(loaded), None
    return {}, None


def load_all(dir_path: str | None = None) -> list[Plugin]:
    """(Re)load every ``*.py`` plugin from *dir_path* into a clean registry.

    Malformed plugins never raise: their error is recorded on the returned
    :class:`Plugin` entry instead.
    """
    _REGISTRY.clear()
    _PLUGINS.clear()
    _ORPHAN_FINDINGS.clear()

    directory = plugin_dir(dir_path)
    if not directory.is_dir():
        return []

    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue  # helper modules are imported by plugins, not plugins
        meta: dict[str, Any] = {}
        config, config_error = _load_config(directory, path.stem)
        plugin = Plugin(
            name=path.stem,
            path=str(path),
            config=config,
            config_error=config_error,
        )
        try:
            spec = importlib.util.spec_from_file_location(
                f"sentinelsx_plugin_{path.stem}", path
            )
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot load {path}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            meta = dict(getattr(module, "PLUGIN_META", {}))
            plugin.name = str(meta.get("name") or path.stem)
            plugin.version = str(meta.get("version") or "0.0.0")
            plugin.description = str(meta.get("description") or "")
            declared = meta.get("api_version", 1)
            try:
                api_version = int(declared)
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"api_version must be an integer, got {declared!r}"
                ) from exc
            plugin.api_version = api_version
            if api_version not in SUPPORTED_API_VERSIONS:
                raise ValueError(
                    f"plugin requires API v{api_version}; this build supports "
                    f"v{', v'.join(str(v) for v in SUPPORTED_API_VERSIONS)}"
                )
            setup = getattr(module, "setup", None)
            if not callable(setup):
                raise TypeError("plugin defines no setup(api) function")
            api = PluginAPI(plugin.name, config=config, api_version=api_version)
            setup(api)
            plugin.events = list(api.events)
        except Exception as exc:  # noqa: BLE001 - one bad plugin never wins
            plugin.error = f"{type(exc).__name__}: {exc}"
        _PLUGINS.append(plugin)
    return _PLUGINS


def _ensure_loaded() -> None:
    if not _PLUGINS and not _REGISTRY:
        load_all()


def emit(event: str, payload: dict[str, Any]) -> list[tuple[str, Any]]:
    """Deliver *payload* (deep-copied) to all handlers subscribed to *event*.

    Returns ``(plugin_name, handler_result)`` pairs. Handler exceptions are
    logged and skipped - emitting can never break the calling command.
    Findings contributed through ``api.add_finding`` are persisted after the
    handlers have run.
    """
    _ensure_loaded()
    results: list[tuple[str, Any]] = []
    bucket: list[Any] = []
    token = _PLUGIN_CONTEXT.set(bucket)
    try:
        for name, handler in _REGISTRY.get(event, []):
            try:
                results.append((name, handler(copy.deepcopy(payload))))
            except Exception as exc:  # noqa: BLE001 - plugins must not abort runs
                from .audit import log_event

                log_event("plugin", "handler_error", f"{name} on {event}: {exc}")
    finally:
        _PLUGIN_CONTEXT.reset(token)
    if bucket:
        _persist(bucket, event)
    return results


def _persist(findings: list[Any], event: str) -> None:
    """Persist plugin-contributed findings (failures are audited, not raised)."""
    from .audit import log_event
    from .findings import last_persistence_error, save_findings

    written = save_findings(findings)
    if written < 0:
        log_event(
            "plugin",
            "findings_error",
            f"{event}: {len(findings)} plugin finding(s) not stored: "
            f"{last_persistence_error()}",
        )


def drain_findings() -> list[Any]:
    """Return and clear findings queued outside an emit (tests/diagnostics)."""
    drained = list(_ORPHAN_FINDINGS)
    _ORPHAN_FINDINGS.clear()
    return drained


def loaded() -> list[Plugin]:
    """Plugins from the last (lazy) load."""
    _ensure_loaded()
    return _PLUGINS


def reset() -> None:
    """Drop the registry and any queued findings (used by tests)."""
    _REGISTRY.clear()
    _PLUGINS.clear()
    _ORPHAN_FINDINGS.clear()


#: Payload keys whose values are credentials and must not reach a plugin.
SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "passwords",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "session",
        "cookie",
    }
)

#: Replacement shown to plugins instead of a live credential.
REDACTED = "<redacted>"


def redact_secrets(value: Any) -> Any:
    """Return a deep copy of *value* with credential values replaced.

    The password module's results legitimately contain plaintext passwords
    (that is the point of a crack), but a plugin has no business receiving
    them: ``after_password`` payloads are passed through this function first.
    Usernames, hashes and statistics stay visible.
    """
    if isinstance(value, dict):
        return {
            key: (
                REDACTED
                if str(key).lower() in SECRET_KEYS and item not in (None, "", [])
                else redact_secrets(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item) for item in value]
    return value


__all__ = [
    "API_VERSION",
    "EVENTS",
    "MAX_PLUGIN_FINDINGS",
    "REDACTED",
    "SECRET_KEYS",
    "SUPPORTED_API_VERSIONS",
    "Plugin",
    "PluginAPI",
    "drain_findings",
    "emit",
    "load_all",
    "loaded",
    "plugin_dir",
    "redact_secrets",
    "reset",
]
