"""Web GUI CLI command (``sentinelsx web``)."""

from __future__ import annotations


def add_parser(subparsers) -> None:
    """Register the ``web`` subcommand."""
    parser = subparsers.add_parser(
        "web",
        help="launch the local web GUI",
        description=(
            "Start a small local web application that drives the SentinelsX "
            "CLI from a browser. Binds to 127.0.0.1 by default. Without "
            "--auth the console executes security tooling without "
            "authentication - do not expose it to untrusted networks. "
            "With --auth every action requires a logged-in account and "
            "mutating requests carry CSRF tokens; role policies apply "
            "(viewers may only use password/transform tools)."
        ),
    )
    parser.add_argument(
        "--host",
        default=None,
        help="bind address (default: web.host from the configuration, or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="bind port (default: web.port from the configuration, or 5000)",
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="do not open a browser tab"
    )
    parser.add_argument(
        "--auth",
        action="store_true",
        help="require JWT-authenticated login; enables RBAC + CSRF protection",
    )
    parser.add_argument(
        "--admin-password",
        default=None,
        help=(
            "bootstrap password for the first admin account "
            "(a random one is generated and printed when omitted)"
        ),
    )
    parser.add_argument(
        "--vault-password",
        default=None,
        help="master password to read jwt_secret from the encrypted vault",
    )
    parser.add_argument("--tls-cert", default=None, help="serve HTTPS (certificate PEM)")
    parser.add_argument("--tls-key", default=None, help="serve HTTPS (private key PEM)")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the web command. Returns exit code."""
    try:
        from ...web import run as run_web
    except ImportError as exc:  # Flask missing
        from .._console import error

        error(f"Flask is required for the web GUI: {exc}")
        return 1
    if bool(args.tls_cert) != bool(args.tls_key):
        from .._console import error

        error("--tls-cert and --tls-key must be given together")
        return 1
    from ...core.config import Config

    cfg = Config()
    host = args.host if args.host is not None else str(cfg.get("web.host", "127.0.0.1"))
    port = args.port if args.port is not None else int(cfg.get("web.port", 5000))
    try:
        run_web(
            host=host,
            port=port,
            open_browser=not args.no_browser,
            auth=args.auth,
            admin_password=args.admin_password,
            vault_password=args.vault_password,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
        )
    except KeyboardInterrupt:
        return 130
    return 0
