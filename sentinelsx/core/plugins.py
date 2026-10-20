"""Plugin API for SentinelsX (Phase 5).

Plugins are plain Python modules (``*.py``) in a plugin directory. Each
plugin implements::

    PLUGIN_META = {"name": "...", "version": "...", "description": "..."}

    def setup(api):
        api.on("after_recon", my_hook)          # subscribe to events
        api.log("hello from my plugin")         # routed to the audit log

Events (payload = deep copy of the module's JSON-serialisable result dict):

* ``after_scan``    - after a network scan completes
* ``after_recon``   - after a recon run completes
* ``after_webapp``  - after a web-app assessment completes

Handler return values are collected and returned by :func:`emit`; a raising
handler is captured (logged) and can never abort the host run.

Discovery: the directory defaults to ``<package>/plugins`` and can be
overridden with the ``SENTINELSX_PLUGIN_DIR`` environment variable or
``sentinelsx plugins --dir PATH``. Loading happens lazily on first
:func:`emit`/:func:`loaded` call; every load starts from a clean registry.
"""

from __future__ import annotations

import copy
import importlib.util
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

#: Events plugins may subscribe to.
EVENTS = ("after_scan", "after_recon", "after_webapp")

Handler = Callable[[dict], Any]


@dataclass
class Plugin:
    """One loaded (or failed) plugin."""

    name: str
    path: str
    version: str = "0.0.0"
    description: str = ""
    events: list[str] = field(default_factory=list)
    error: str | None = None


class PluginAPI:
    """The object handed to a plugin's ``setup(api)``."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.events: list[str] = []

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


# module-level registry (rebuilt on every load_all)
_REGISTRY: dict[str, list[tuple[str, Handler]]] = {}
_PLUGINS: list[Plugin] = []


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


def load_all(dir_path: str | None = None) -> list[Plugin]:
    """(Re)load every ``*.py`` plugin from *dir_path* into a clean registry.

    Malformed plugins never raise: their error is recorded on the returned
    :class:`Plugin` entry instead.
    """
    _REGISTRY.clear()
    _PLUGINS.clear()

    directory = plugin_dir(dir_path)
    if not directory.is_dir():
        return []

    for path in sorted(directory.glob("*.py")):
        meta: dict[str, Any] = {}
        plugin = Plugin(name=path.stem, path=str(path))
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
            setup = getattr(module, "setup", None)
            if not callable(setup):
                raise TypeError("plugin defines no setup(api) function")
            api = PluginAPI(plugin.name)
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
    """
    _ensure_loaded()
    results: list[tuple[str, Any]] = []
    for name, handler in _REGISTRY.get(event, []):
        try:
            results.append((name, handler(copy.deepcopy(payload))))
        except Exception as exc:  # noqa: BLE001 - plugins must not abort runs
            from .audit import log_event

            log_event("plugin", "handler_error", f"{name} on {event}: {exc}")
    return results


def loaded() -> list[Plugin]:
    """Plugins from the last (lazy) load."""
    _ensure_loaded()
    return _PLUGINS


def reset() -> None:
    """Drop the registry (used by tests)."""
    _REGISTRY.clear()
    _PLUGINS.clear()


__all__ = ["EVENTS", "Plugin", "PluginAPI", "emit", "loaded", "load_all", "plugin_dir", "reset"]
