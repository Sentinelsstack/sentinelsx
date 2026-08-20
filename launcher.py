"""Standalone launcher for the SentinelsX CLI (used by PyInstaller)."""

import sys

from sentinelsx.cli.main import main

if __name__ == "__main__":
    sys.exit(main())