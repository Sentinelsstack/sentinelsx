"""SentinelsX functional modules.

Each subpackage (recon, network, exploit, data_ops, defensive, reporting,
automation) is self-contained and importable independently, sharing the
security foundation in :mod:`sentinelsx.core`.
"""

from .. import __version__  # noqa: F401 - single source of truth

__all__ = ["__version__"]
