"""Password auditing CLI command (``sentinelsx password``).

Provides offline hash cracking, online credential brute-force, wordlist
inspection and password generation. Authorised use only.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from ...modules.password import PasswordManager
from .._console import console, error, print_json, print_table, section, warn
from .._errors import exit_code_for


def add_parser(subparsers) -> None:
    """Register the ``password`` subcommand."""
    parser = subparsers.add_parser(
        "password", help="password auditing: hash cracking, brute force, generation"
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    crack = action.add_parser("crack", help="crack a hash from a wordlist")
    crack.add_argument("--hash", help="hash to crack (or use --hash-file)")
    crack.add_argument(
        "--hash-file",
        metavar="PATH",
        help="file of hashes, one per line (optionally user:hash)",
    )
    crack.add_argument(
        "--algorithm",
        choices=["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "bcrypt"],
        help="hash algorithm (auto-detected when omitted)",
    )
    crack.add_argument(
        "--wordlist",
        default="10k",
        help="wordlist key or path (see 'sentinelsx password lists')",
    )
    crack.add_argument(
        "--mutations",
        action="store_true",
        help="also try leet/digit mutations of each candidate",
    )
    crack.add_argument(
        "--max-attempts", type=int, default=None, help="stop after this many candidates"
    )
    crack.add_argument(
        "--save",
        action="store_true",
        help="persist cracked hashes into the findings table (hash prefixes only)",
    )
    crack.add_argument("--json", action="store_true", help="print raw JSON output")
    crack.set_defaults(func=crack_cmd)

    brute = action.add_parser("brute", help="online credential brute force")
    brute.add_argument(
        "--target",
        required=True,
        help="IP address or hostname (a URL is stripped to its host)",
    )
    brute.add_argument(
        "--service",
        default="http-basic",
        choices=["http-basic", "http-form", "ssh", "tcp"],
        help="service to attack",
    )
    brute.add_argument("--port", type=int, default=None, help="service port")
    brute.add_argument("--wordlist", default="10k", help="wordlist key or path")
    brute.add_argument(
        "--save",
        action="store_true",
        help=(
            "persist valid credentials into the findings table "
            "(usernames only, never passwords)"
        ),
    )
    brute.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML: refuse to run unless the target is authorised",
    )
    brute.add_argument(
        "--username",
        action="append",
        default=[],
        metavar="USER",
        help="username to try (repeatable; defaults to admin set)",
    )
    brute.add_argument("--path", default="/", help="URL path for HTTP services")
    brute.add_argument("--ssl", action="store_true", help="use https")
    brute.add_argument(
        "--username-field",
        default="username",
        help="form username field name (http-form)",
    )
    brute.add_argument(
        "--password-field",
        default="password",
        help="form password field name (http-form)",
    )
    brute.add_argument(
        "--timeout", type=float, default=None, help="per-attempt timeout in seconds"
    )
    brute.add_argument(
        "--delay", type=float, default=0.0, help="seconds between sequential attempts"
    )
    brute.add_argument(
        "--max-attempts", type=int, default=None, help="stop after this many attempts"
    )
    brute.add_argument(
        "--max-workers",
        type=int,
        default=1,
        help="parallel workers (>1 disables --delay)",
    )
    brute.add_argument(
        "--proxy",
        metavar="URL",
        help="outbound HTTP/SOCKS proxy for HTTP service checks",
    )
    brute.add_argument("--json", action="store_true", help="print raw JSON output")
    brute.set_defaults(func=brute_cmd)

    lists = action.add_parser("lists", help="list bundled SecLists password wordlists")
    lists.set_defaults(func=lists_cmd)

    gen = action.add_parser("generate", help="generate password mutations from words")
    gen.add_argument(
        "--word",
        action="append",
        default=[],
        metavar="WORD",
        help="base word (repeatable)",
    )
    gen.add_argument(
        "--wordlist", metavar="PATH", help="file of base words (one per line)"
    )
    gen.add_argument("--output", metavar="PATH", help="write candidates to a file")
    gen.add_argument(
        "--years",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="append years (use --no-years to disable)",
    )
    gen.add_argument(
        "--suffixes",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="append common suffixes (use --no-suffixes to disable)",
    )
    gen.add_argument(
        "--leet",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="apply leet substitutions (use --no-leet to disable)",
    )
    gen.add_argument("--json", action="store_true", help="print raw JSON output")
    gen.set_defaults(func=generate_cmd)


def run(args) -> int:
    """Dispatch to the chosen password sub-action. Returns exit code."""
    return args.func(args)


# -- actions ---------------------------------------------------------------


def crack_cmd(args) -> int:
    """Crack a hash (or a file of hashes) from a wordlist. Returns exit code."""
    pm = PasswordManager()
    try:
        if args.hash_file:
            hashes = _read_hash_lines(args.hash_file)
            result = pm.crack_batch(
                hashes,
                algorithm=args.algorithm,
                wordlist=args.wordlist,
                mutations=args.mutations,
                max_attempts=args.max_attempts,
            )
            if args.json:
                print_json(result)
                return 0
            section("Hash cracking")
            for entry in result["cracked"]:
                console.print(
                    f"[green][+][/green] {entry['hash']} -> [bold]{entry['password']}[/bold]"
                )
            console.print(
                f"[bold]{result['found']}[/bold] of {result['total']} cracked "
                f"in {result['attempts']} attempts"
            )
            return 0

        if not args.hash:
            error("--hash or --hash-file is required")
            return 1
        detected = pm.detect(args.hash)
        algorithm = args.algorithm or detected
        if algorithm == "unknown":
            error(
                f"could not auto-detect algorithm for {args.hash[:32]!r}; use --algorithm"
            )
            return 1
        if not args.json:
            console.print(
                f"[bold cyan]Cracking[/bold cyan] {args.hash[:48]}{'...' if len(args.hash) > 48 else ''} "
                f"[dim]({algorithm})[/dim]"
            )
        result = pm.crack(
            args.hash,
            algorithm=args.algorithm,
            wordlist=args.wordlist,
            mutations=args.mutations,
            max_attempts=args.max_attempts,
        )
        if getattr(args, "save", False) and result.get("found"):
            from ...core.finding_map import persist_results

            saved = persist_results("password", {**result, "algorithm": algorithm})
            if saved < 0:
                from ...core.findings import last_persistence_error

                warn(
                    "could not persist the findings: "
                    + (last_persistence_error() or "unknown error")
                )
                return 1
        if args.json:
            print_json(result)
            return 0
        if result["found"]:
            console.print(
                f"[green][+] cracked:[/green] [bold]{result['password']}[/bold] "
                f"({result['attempts']} attempts)"
            )
        else:
            console.print(
                f"[yellow][-] not found[/yellow] in wordlist "
                f"[dim]({result['attempts']} attempts)[/dim]"
            )
        return 0
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return 1


def brute_cmd(args) -> int:
    """Run online credential brute force against a target. Returns exit code."""
    pm = PasswordManager()
    try:
        from ...core.http_proxy import set_proxy
        from ...core.scope import enforce_scope
        from ...core.utils import normalize_target

        set_proxy(getattr(args, "proxy", None))
        args.target = normalize_target(args.target)
        enforce_scope(getattr(args, "scope", None), args.target)
        result = pm.brute(
            args.target,
            service=args.service,
            port=args.port,
            wordlist=args.wordlist,
            usernames=args.username,
            path=args.path,
            ssl=args.ssl,
            username_field=args.username_field,
            password_field=args.password_field,
            timeout=args.timeout,
            delay=args.delay,
            max_attempts=args.max_attempts,
            max_workers=args.max_workers,
        )
    except Exception as exc:  # noqa: BLE001
        error(str(exc))
        return exit_code_for(exc)

    if getattr(args, "save", False):
        from ...core.finding_map import persist_results

        saved = persist_results("password", result)
        if saved < 0:
            from ...core.findings import last_persistence_error

            warn(
                "could not persist the findings: "
                + (last_persistence_error() or "unknown error")
            )
            return 1

    from ...core.plugins import emit, redact_secrets

    emit("after_password", redact_secrets(result))

    if args.json:
        print_json(result)
        return 0

    section(
        f"Brute force against {result['host']}:{result['port']} ({result['service']})"
    )
    if result.get("banner"):
        console.print(f"[dim]banner:[/dim] {result['banner']}")
    if result.get("note"):
        console.print(f"[yellow]note:[/yellow] {result['note']}")
        return 0
    print_table(
        ["Username", "Password"],
        [(c["username"], c["password"]) for c in result["credentials"]],
        title=f"Credentials ({result['attempts']} attempts)",
    )
    if not result["credentials"]:
        console.print(
            f"[yellow]no valid credentials found[/yellow] ({result['attempts']} attempts)"
        )
    return 0


def lists_cmd(args) -> int:
    """List the bundled SecLists password wordlists. Returns exit code."""
    lists = PasswordManager().wordlists()
    print_table(
        ["Key", "File", "Present", "Size"],
        [
            (
                wl["key"],
                wl["file"],
                "yes" if wl["present"] else "no",
                f"{wl['bytes']:,} bytes" if wl["present"] else "-",
            )
            for wl in lists
        ],
        title="Bundled password wordlists",
    )
    return 0


def generate_cmd(args) -> int:
    """Generate password mutations from base words. Returns exit code."""
    pm = PasswordManager()
    words = list(args.word)
    if args.wordlist:
        words.extend(_read_word_lines(args.wordlist))
    if not words:
        error("--word or --wordlist is required")
        return 1
    try:
        candidates = []
        for base in words:
            for candidate in pm.generate(
                base,
                years=args.years,
                suffixes=args.suffixes,
                leet=args.leet,
            ):
                if candidate not in candidates:
                    candidates.append(candidate)
        if args.json:
            print_json(candidates)
            return 0
        if args.output:
            path = Path(args.output)
            path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
            console.print(f"[green]wrote {path}[/green]")
            return 0
        console.print("\n".join(candidates))
        return 0
    except Exception as exc:  # noqa: BLE001
        error(str(exc))
        return 1


# -- helpers ---------------------------------------------------------------


def _read_hash_lines(path: str) -> list:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _read_word_lines(path: str) -> list:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    ]
