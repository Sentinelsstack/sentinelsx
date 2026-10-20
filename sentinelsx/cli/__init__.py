"""SentinelsX command-line interface.

Exposes the security framework through subcommands: ``recon``, ``scan``,
``exploit``, ``transform``, ``defensive``, ``report`` and ``admin``, each wired
to the corresponding module. Output is rendered with ``rich``.
"""

from .. import __version__  # noqa: F401 - single source of truth

__all__ = ["__version__"]
