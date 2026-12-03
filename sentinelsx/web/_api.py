"""Shared JSON API constants and helpers for the web GUI.

Every ``/api`` response that reports an error goes through :func:`api_error`
so the envelope (``api`` version + ``error`` message) is identical everywhere.
"""

from __future__ import annotations

from typing import Any

from flask import jsonify

#: Version of the JSON API served under ``/api/v1``.
API_VERSION = "v1"


def api_error(message: str, code: int) -> tuple[Any, int]:
    """Return a consistent JSON error envelope with HTTP status *code*."""
    return jsonify({"api": API_VERSION, "error": message}), code
