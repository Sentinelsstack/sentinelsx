"""SentinelsX core package.

The :mod:`sentinelsx.core` package contains the security foundation shared by every
SentinelsX module: cryptography, authentication, configuration, audit logging,
database models, and validation helpers.

Each submodule is self-contained and importable independently so it can be unit
tested in isolation (see the :mod:`sentinelsx.tests` package).
"""

from .. import __version__  # noqa: F401 - single source of truth

__all__ = ["__version__"]
