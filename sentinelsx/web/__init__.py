"""SentinelsX local web GUI.

A small Flask application that wraps the CLI so scans, recon, exploits,
password audits, transformations and defensive checks can be driven from a
browser. Binds to 127.0.0.1 by default - do not expose it to untrusted
networks; the endpoints execute security tooling without further auth.
"""

from .server import create_app, run

__all__ = ["create_app", "run"]
