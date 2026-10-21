"""Example SentinelsX plugin (API v2).

Demonstrates the plugin contract: a ``PLUGIN_META`` dict and a ``setup(api)``
function subscribing to framework events. Enable by leaving it in the plugin
directory (``sentinelsx/plugins`` or ``SENTINELSX_PLUGIN_DIR``); inspect with
``sentinelsx plugins``.

This one annotates recon results with an inventory note - see the return
value in ``sentinelsx recon`` verbose logs / the audit log.

Optional configuration (``example_note.toml`` next to this file)::

    note_prefix = "recon"

API v2 additions used here: ``api.get(key, default)`` reads the per-plugin
config, and ``api.add_finding(...)`` can contribute canonical findings (see
the commented example inside the hook).
"""

from __future__ import annotations

PLUGIN_META = {
    "name": "example-note",
    "version": "1.0.0",
    "description": "Adds an inventory note to every recon result (example).",
    "api_version": 2,
}


def setup(api) -> None:  # noqa: ANN001 - PluginAPI, kept untyped for doc simplicity
    api.on("after_recon", _note)
    api.log(
        "example-note plugin ready "
        f"(prefix={api.get('note_prefix', 'recon')!r})"
    )


def _note(result: dict) -> dict:
    """Return a note derived from the recon payload."""
    target = result.get("target", "?")
    subdomains = len(result.get("subdomains") or [])
    # Findings are contributed without any secret material; they are stored
    # once the event finishes and attributed to ``plugin:example-note``.
    #
    #     if subdomains > 100:
    #         api.add_finding(
    #             title="Unusually large subdomain set",
    #             severity="low",
    #             target=str(target),
    #             evidence=f"{subdomains} subdomains resolved",
    #             tags=["inventory"],
    #         )
    #
    return {"plugin": "example-note", "note": f"recon of {target} saw {subdomains} subdomains"}
