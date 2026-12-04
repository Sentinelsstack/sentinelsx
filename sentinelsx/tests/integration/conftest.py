"""Integration test configuration and fixtures."""

import shutil
import tempfile
from pathlib import Path

import pytest

from sentinelsx.core.database import dispose_engine, init_db


@pytest.fixture(scope="session")
def temp_dir():
    """Create a temporary directory for test artifacts."""
    tmp = Path(tempfile.mkdtemp(prefix="sentinelsx_test_"))
    yield tmp
    shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture(scope="function")
def isolated_db(tmp_path):
    """Create an isolated database file for each test.

    The file lives in the per-test ``tmp_path``: a shared path would let the
    rows of one test survive into the next one, so the assertions would
    depend on the execution order.
    """
    db_path = tmp_path / "test.db"
    init_db(f"sqlite:///{db_path.as_posix()}")
    yield
    dispose_engine()


@pytest.fixture
def cli_runner():
    """Helper to run CLI commands programmatically."""
    import sys
    from contextlib import redirect_stderr, redirect_stdout
    from io import StringIO

    from sentinelsx.cli.main import main

    def run(args: list[str], capture=True):
        """Run CLI with args, return (exit_code, stdout, stderr)."""
        old_argv = sys.argv
        old_stdout = sys.stdout
        old_stderr = sys.stderr
        stdout_buf = StringIO()
        stderr_buf = StringIO()
        exit_code: int | None
        try:
            sys.argv = ["sentinelsx"] + args
            if capture:
                with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                    try:
                        exit_code = main()
                    except SystemExit as e:
                        exit_code = e.code if isinstance(e.code, int) else 1
            else:
                try:
                    exit_code = main()
                except SystemExit as e:
                    exit_code = e.code if isinstance(e.code, int) else 1
            return exit_code, stdout_buf.getvalue(), stderr_buf.getvalue()
        finally:
            sys.argv = old_argv
            sys.stdout = old_stdout
            sys.stderr = old_stderr

    return run


@pytest.fixture
def sample_scan_result(temp_dir):
    """Create a sample scan result JSON for testing."""
    import json

    scan_data = {
        "target": "127.0.0.1",
        "scan_type": "connect",
        "hosts": [
            {
                "address": "127.0.0.1",
                "ports": [
                    {
                        "port": 22,
                        "state": "open",
                        "service": "ssh",
                        "banner": "SSH-2.0-OpenSSH_8.9",
                    },
                    {
                        "port": 80,
                        "state": "open",
                        "service": "http",
                        "banner": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49",
                    },
                    {"port": 443, "state": "open", "service": "https", "banner": ""},
                ],
            }
        ],
    }
    path = temp_dir / "scan.json"
    path.write_text(json.dumps(scan_data))
    return path


@pytest.fixture
def sample_hashes():
    """Sample hashes for password testing."""
    import hashlib

    return {
        "md5": hashlib.md5(b"password").hexdigest(),
        "sha256": hashlib.sha256(b"password123").hexdigest(),
    }
