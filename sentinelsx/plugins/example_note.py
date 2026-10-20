"""Example SentinelsX plugin.

Demonstrates the plugin contract: a ``PLUGIN_META`` dict and a ``setup(api)``
function subscribing to framework events. Enable by leaving it in the plugin
directory (``sentinelsx/plugins`` or ``SENTINELSX_PLUGIN_DIR``); inspect with
``sentinelsx plugins``.

This one annotates recon results with an inventory note - see the return
value in ``sentinelsx recon`` verbose logs / the audit log.
"""

from __future__ import annotations

PLUGIN_META = {
    "name": "example-note",
    "version": "1.0.0",
    "description": "Adds an inventory note to every recon result (example).",
}


def setup(api) -> None:  # noqa: ANN001 - PluginAPI, kept untyped for doc simplicity
    api.on("after_recon", _note)
    api.log("example-note plugin ready")


def _note(result: dict) -> dict:
    """Return a note derived from the recon payload."""
    target = result.get("target", "?")
    subdomains = len(result.get("subdomains") or [])
    return {"plugin": "example-note", "note": f"recon of {target} saw {subdomains} subdomains"}
