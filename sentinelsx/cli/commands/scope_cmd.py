"""Scope CLI command (``sentinelsx scope``).

``check`` verifies one or more targets against an engagement scope file;
``template`` writes a starter scope file. Commands enforce scopes themselves
with ``--scope``; this command exists to validate a file *before* a run.
"""

from __future__ import annotations

from pathlib import Path

from ...core.scope import (
    TEMPLATE,
    Scope,
    ScopeError,
)
from .._console import console, error, print_table, section, success


def add_parser(subparsers) -> None:
    """Register the ``scope`` subcommand."""
    parser = subparsers.add_parser(
        "scope",
        help="engagement scope: verify targets before a run",
        description=(
            "Manage engagement scope files (include/exclude of hosts, CIDRs "
            "and domains). Pass `--scope PATH` to recon, scan, webapp and "
            "password brute force to enforce it."
        ),
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    check = action.add_parser(
        "check", help="check one or more targets against a scope file"
    )
    check.add_argument(
        "--target",
        required=True,
        action="append",
        help="IP, CIDR, hostname or URL (repeatable)",
    )
    check.add_argument("--scope", required=True, help="scope YAML file to check against")
    check.add_argument("--json", action="store_true", help="print machine-readable JSON")
    check.set_defaults(func=check_cmd)

    template = action.add_parser(
        "template", help="write a starter scope file (stdout by default)"
    )
    template.add_argument(
        "--output",
        help="write the template to this file instead of stdout",
    )
    template.set_defaults(func=template_cmd)

    sign = action.add_parser(
        "sign",
        help="sign a scope file into a tamper-evident engagement (.sx)",
        description=(
            "Sign a scope YAML into a signed engagement: the file gains an "
            "operator block and an HMAC signature keyed with the audit-log "
            "secret, so edits to the scope (includes, excludes, expiry) are "
            "detectable. Required in hardened mode "
            "(SENTINELSX_REQUIRE_ENGAGEMENT=1)."
        ),
    )
    sign.add_argument("--file", required=True, help="scope YAML file to sign")
    sign.add_argument(
        "--operator", required=True, help="accountable operator name"
    )
    sign.add_argument(
        "--days", type=int, default=30, help="engagement lifetime (default: 30)"
    )
    sign.add_argument("--out", required=True, help="output engagement file (.sx)")
    sign.set_defaults(func=sign_cmd)

    verify = action.add_parser(
        "verify", help="verify a signed engagement file (.sx)"
    )
    verify.add_argument("--file", required=True, help="signed engagement file")
    verify.add_argument("--json", action="store_true", help="print machine-readable JSON")
    verify.set_defaults(func=verify_cmd)


def run(args) -> int:
    """Dispatch to the chosen scope sub-action. Returns exit code."""
    return args.func(args)


def check_cmd(args) -> int:
    """Evaluate targets against the scope file. Returns exit code."""
    try:
        scope = Scope.load(args.scope)
    except ScopeError as exc:
        error(f"scope file error: {exc}")
        return 1

    results: list[tuple[str, bool, str]] = []
    for target in args.target:
        allowed, reason = scope.allows(target)
        results.append((target, allowed, reason))

    if args.json:
        import json

        print(
            json.dumps(
                {
                    "scope": args.scope,
                    "project": scope.project,
                    "results": [
                        {
                            "target": target,
                            "allowed": allowed,
                            "reason": reason,
                        }
                        for target, allowed, reason in results
                    ],
                },
                indent=2,
            )
        )
    else:
        section(f"Scope check ({scope.path or args.scope})")
        print_table(
            ["Target", "Allowed", "Reason"],
            [
                (target, "yes" if allowed else "NO", reason)
                for target, allowed, reason in results
            ],
            title=f"project: {scope.project or '-'}",
        )

    if not all(allowed for _, allowed, _ in results):
        console.print("[red]refusing: one or more targets are out of scope[/red]")
        return 2
    if not args.json:
        success("all targets are in scope")
    return 0


def template_cmd(args) -> int:
    """Write the starter scope template. Returns exit code."""
    if args.output:
        try:
            from pathlib import Path

            Path(args.output).write_text(TEMPLATE, encoding="utf-8")
        except OSError as exc:
            error(f"could not write {args.output}: {exc}")
            return 1
        success(f"starter scope written to {args.output}")
        return 0
    console.print(TEMPLATE)
    return 0


def sign_cmd(args) -> int:
    """Sign a scope file into a signed engagement. Returns exit code."""
    from ...core.engagement import sign_engagement
    from ...core.scope import ScopeError

    try:
        data = sign_engagement(
            args.file, operator=args.operator, days=args.days, out_path=args.out
        )
    except ScopeError as exc:
        error(f"could not sign: {exc}")
        return 1
    scope_project = data.get("project") or "(no project)"
    success(
        f"signed engagement for {scope_project!r} "
        f"(operator {args.operator}, {args.days} days) written to {args.out}"
    )
    success("pass it to commands with: sentinelsx ... --scope " + str(args.out))
    return 0


def verify_cmd(args) -> int:
    """Verify a signed engagement file. Returns exit code (0 ok / 1 rejected)."""
    import yaml

    from ...core.engagement import engagement_summary

    try:
        data = yaml.safe_load(
            Path(args.file).read_text(encoding="utf-8")
        ) or {}
    except (OSError, yaml.YAMLError) as exc:
        error(f"could not read engagement file {args.file}: {exc}")
        return 1

    summary = engagement_summary(data)
    if args.json:
        import json

        print(json.dumps(summary, indent=2))
        return 0 if summary["signature_valid"] else 1

    section(f"Engagement {args.file}")
    print_table(
        ["Field", "Value"],
        [
            ("project", summary["project"] or "-"),
            ("operator", summary["operator"] or "-"),
            ("issued", summary["issued"] or "-"),
            ("expires", summary["expires"] or "-"),
            ("includes", ", ".join(summary["include"]) or "-"),
            ("excludes", ", ".join(summary["exclude"]) or "-"),
            ("signature", summary["reason"]),
        ],
    )
    if not summary["signature_valid"]:
        console.print("[red]refusing: engagement signature invalid[/red]")
        return 1
    success("signature valid")
    return 0


__all__ = ["add_parser", "run", "check_cmd", "template_cmd"]
