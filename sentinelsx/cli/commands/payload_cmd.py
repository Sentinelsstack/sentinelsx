"""Payload generation CLI command (``sentinelsx payload``) - msfvenom-style."""

from __future__ import annotations

from ...modules.exploit import ExploitManager  # facade for API parity
from .._console import console, error, print_json, print_table, section


def add_parser(subparsers) -> None:
    """Register the ``payload`` subcommand."""
    parser = subparsers.add_parser(
        "payload",
        help="generate msfvenom-style payloads (scripts natively, binaries via msfvenom)",
        description=(
            "Generate reverse/bind payloads. Native (no binary needed): "
            "windows/powershell_reverse_tcp, linux/python_reverse_tcp, "
            "linux/python_bind_tcp, linux/bash_reverse_tcp, "
            "linux/x64/shell_reverse_tcp - with layered encoders "
            "sentinelsx/base64, sentinelsx/xor, sentinelsx/chr. Any other "
            "payload type (exe/dll/elf/apk) delegates to the msfvenom "
            "binary when Metasploit is installed."
        ),
    )
    parser.add_argument(
        "-p",
        "--payload",
        help="payload type, e.g. windows/powershell_reverse_tcp",
    )
    parser.add_argument("--lhost", default="0.0.0.0", help="callback address")
    parser.add_argument("--lport", type=int, default=4444, help="callback/bind port")
    parser.add_argument(
        "-f",
        "--format",
        dest="fmt",
        help="output format (ps1/py/sh/bin natives; exe/dll/elf/apk via msfvenom)",
    )
    parser.add_argument(
        "-e",
        "--encoder",
        help="encoder: sentinelsx/base64|sentinelsx/xor|sentinelsx/chr (scripts) "
        "or msfvenom encoder names (backend)",
    )
    parser.add_argument(
        "-i",
        "--iterations",
        type=int,
        default=1,
        help="encoding layers (default 1)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="output file (default: data/payloads/<name>.<ext>)",
    )
    parser.add_argument(
        "--list", action="store_true", help="list natively supported payloads"
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the payload command. Returns exit code."""
    manager = ExploitManager()
    if args.list:
        section("Native payloads")
        _print_payloads(manager.list_payloads(), args.json)
        return 0
    if not args.payload:
        error("--payload is required (or use --list)")
        return 1
    try:
        result = manager.payload(
            args.payload,
            args.lhost,
            args.lport,
            output_file=args.output,
            format=args.fmt,
            encoder=args.encoder,
            iterations=args.iterations,
        )
    except Exception as exc:  # noqa: BLE001 - surface validation/backend errors
        error(str(exc))
        return 1

    if args.json:
        print_json(result)
        return 0
    section("Payload generated")
    print_table(
        ["Field", "Value"],
        [
            ("payload", result["payload"]),
            ("backend", result["backend"]),
            ("format", result["format"]),
            ("encoder", result["encoder"] or "-"),
            ("iterations", result["iterations"] or 1),
            ("size", f"{result['size']} bytes"),
            ("sha256", result["sha256"][:32] + "…"),
            ("path", result["path"]),
        ],
    )
    console.print(
        "[dim]handler:[/dim] sentinelsx handler --lhost %s --lport %s"
        % (args.lhost, args.lport)
    )
    return 0


def _print_payloads(payloads: list, as_json: bool) -> None:
    if as_json:
        print_json(payloads)
        return
    print_table(
        ["Name", "Format", "Description"],
        [(p["name"], p["format"], p["description"]) for p in payloads],
        title="Native payloads",
    )
