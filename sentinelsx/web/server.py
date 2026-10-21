"""Flask application powering the SentinelsX web GUI.

Every tool action is executed by invoking the in-process CLI (``cli.main``)
with captured stdout, so the GUI always stays in sync with the command line.
Commands that support ``--json`` return structured data; everything else is
shown as preformatted text.
"""

from __future__ import annotations

import shlex
from typing import Any

from flask import Flask, g, jsonify, render_template, request

from ..core.utils import resource_path
from ..modules.exploit import get_exploit_manager
from ._runner import ALLOWED_COMMANDS, run_cli_args
from .jobs import get_job_manager

#: Curated form fields per command. Each entry: flag, label, kind, extra opts.
FORMS: dict[str, list[dict[str, Any]]] = {
    "recon": [
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "required": True,
            "placeholder": "example.com",
        },
        {"flag": "--passive", "label": "Passive subdomains", "kind": "bool"},
        {"flag": "--active", "label": "Active subdomain brute force", "kind": "bool"},
        {"flag": "--dns", "label": "DNS records", "kind": "bool"},
        {"flag": "--whois", "label": "WHOIS", "kind": "bool"},
        {"flag": "--zone-transfer", "label": "Zone transfer attempt", "kind": "bool"},
    ],
    "scan": [
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "required": True,
            "placeholder": "127.0.0.1",
        },
        {"flag": "--ports", "label": "Ports", "kind": "text", "default": "1-1000"},
        {
            "flag": "--scan-type",
            "label": "Technique",
            "kind": "select",
            "options": ["connect", "syn", "ack", "udp"],
            "default": "connect",
        },
        {"flag": "--version-detect", "label": "Version detection", "kind": "bool"},
        {
            "flag": "--scripts",
            "label": "Service probes / NSE scripts",
            "kind": "text",
            "placeholder": "default, or http,ssh,redis",
        },
        {"flag": "--os-fingerprint", "label": "OS fingerprint", "kind": "bool"},
        {
            "flag": "--timing",
            "label": "Timing template (0-5)",
            "kind": "select",
            "options": ["", "0", "1", "2", "3", "4", "5"],
        },
        {"flag": "--discover", "label": "Host discovery sweep (CIDR)", "kind": "bool"},
        {"flag": "--use-nmap", "label": "Use nmap binary (advanced)", "kind": "bool"},
        {"flag": "--aggressive", "label": "Aggressive (-A)", "kind": "bool"},
        {"flag": "--traceroute", "label": "Traceroute (nmap)", "kind": "bool"},
        {"flag": "--no-persist", "label": "Do not save to database", "kind": "bool"},
    ],
    "webapp": [
        {
            "flag": "--target",
            "label": "Target URL",
            "kind": "text",
            "required": True,
            "placeholder": "http://127.0.0.1:8080",
        },
        {"flag": "--crawl", "label": "Crawl pages and forms", "kind": "bool"},
        {"flag": "--dirs", "label": "Enumerate directories", "kind": "bool"},
        {"flag": "--waf", "label": "Fingerprint WAF", "kind": "bool"},
        {
            "flag": "--max-pages",
            "label": "Max crawl pages",
            "kind": "number",
            "default": "30",
        },
        {"flag": "--delay", "label": "Delay between requests (s)", "kind": "number"},
        {"flag": "--wordlist", "label": "Wordlist (dirs)", "kind": "text"},
        {
            "flag": "--allow-subdomains",
            "label": "Also crawl subdomains",
            "kind": "bool",
        },
    ],
    "exploit": [
        {"flag": "--list", "label": "List built-in exploits only", "kind": "bool"},
        {"flag": "--search", "label": "Search exploits", "kind": "text"},
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "placeholder": "10.0.0.5",
        },
        {
            "flag": "--exploit",
            "label": "Exploit name",
            "kind": "text",
            "placeholder": "http_command_injection",
        },
        {"flag": "--reverse-shell", "label": "Spawn reverse shell", "kind": "bool"},
        {"flag": "--lhost", "label": "LHOST (callback)", "kind": "text"},
        {"flag": "--lport", "label": "LPORT", "kind": "number"},
    ],
    "payload": [
        {
            "flag": "__payload",
            "label": "Payload",
            "kind": "select",
            "options": [
                "windows/powershell_reverse_tcp",
                "linux/python_reverse_tcp",
                "linux/python_bind_tcp",
                "linux/bash_reverse_tcp",
                "linux/x64/shell_reverse_tcp",
            ],
            "positional": True,
            "required": True,
        },
        {"flag": "--lhost", "label": "LHOST (callback)", "kind": "text"},
        {"flag": "--lport", "label": "LPORT", "kind": "number"},
        {
            "flag": "--format",
            "label": "Format (msfvenom backends: exe/dll/elf/apk)",
            "kind": "text",
            "placeholder": "ps1, py, sh, bin",
        },
        {
            "flag": "--encoder",
            "label": "Encoder",
            "kind": "select",
            "options": [
                "",
                "sentinelsx/base64",
                "sentinelsx/xor",
                "sentinelsx/chr",
            ],
        },
        {"flag": "--iterations", "label": "Encoder layers", "kind": "number"},
        {"flag": "--output", "label": "Output file", "kind": "text"},
    ],
    "handler": [
        {"flag": "--lhost", "label": "Listen address", "kind": "text"},
        {"flag": "--lport", "label": "Listen port", "kind": "number"},
        {
            "flag": "--duration",
            "label": "Auto-stop after (seconds)",
            "kind": "number",
            "placeholder": "run until you cancel or Ctrl+C",
        },
    ],
    "password": [
        {
            "flag": "__action",
            "label": "Action",
            "kind": "select",
            "options": ["lists", "generate", "crack", "brute"],
            "default": "lists",
            "positional": True,
        },
        {
            "flag": "--word",
            "label": "Words (generate)",
            "kind": "text",
            "split": True,
            "placeholder": "summer river 2026",
        },
    ],
    "transform": [
        {
            "flag": "__input",
            "label": "Input text",
            "kind": "textarea",
            "placeholder": "SGVsbG8=",
            "positional": True,
        },
        {
            "flag": "--recipe",
            "label": "Recipe (comma-separated ops)",
            "kind": "text",
            "placeholder": "from_base64,to_hex",
        },
        {"flag": "--list", "label": "List available operations", "kind": "bool"},
    ],
    "defensive": [
        {
            "flag": "--action",
            "label": "Action",
            "kind": "select",
            "options": ["assess", "harden", "analyze-log", "detect"],
            "default": "detect",
            "required": True,
        },
        {"flag": "--data", "label": "Data to scan (detect)", "kind": "textarea"},
        {"flag": "--scan-result", "label": "Scan result JSON path", "kind": "text"},
        {"flag": "--log-file", "label": "Log file path", "kind": "text"},
    ],
}


def _dispatch_allowed(command: str) -> str | None:
    """Role policy for tool dispatch (``None`` = allowed, else the error)."""
    from .auth import command_allowed

    role = getattr(g, "sx_role", None)
    if role is None or command_allowed(role, command):
        return None
    return (
        f"role '{role}' may only invoke "
        f"{', '.join(['password', 'transform'])} tool commands"
    )


def create_app(auth: Any = None) -> Flask:
    """Create the SentinelsX web GUI application.

    Args:
        auth: Optional :class:`sentinelsx.web.auth.AuthConfig`; when given the
            app is instrumented with the JWT/RBAC/CSRF guard
            (:mod:`sentinelsx.web.auth`) and tool dispatch honours the
            authenticated role. ``None`` keeps the historical unauthenticated
            local-console behaviour.
    """
    base = resource_path("web")
    app = Flask(
        "sentinelsx_web",
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    if auth is not None:
        from .auth import attach

        attach(app, auth)

    def _role() -> str | None:
        """Authenticated role name for this request (None = auth disabled)."""
        return getattr(g, "sx_role", None) if auth is not None else None

    @app.get("/")
    def index() -> str:
        from .auth import visible_forms

        role = _role()
        return render_template(
            "index.html",
            forms=visible_forms(role, FORMS),
            auth_role=role,
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/api/exploits")
    def api_exploits() -> Any:
        code, out = run_cli_args(["exploit", "--list", "--json"])
        payload = _maybe_json(out)
        if payload is None:
            return jsonify({"exit_code": code, "output": out})
        return jsonify({"exit_code": code, "result": payload})

    @app.post("/api/run")
    def api_run() -> Any:
        body = request.get_json(silent=True) or {}
        command = str(body.get("command", ""))
        if command not in ALLOWED_COMMANDS:
            return jsonify({"error": f"unknown command '{command}'"}), 400
        denied = _dispatch_allowed(command)
        if denied:
            return jsonify({"error": denied}), 403
        try:
            argv = prepare_argv(
                command,
                body.get("options") or {},
                str(body.get("extra_args") or ""),
                _role(),
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        code, out = run_cli_args(argv)
        payload = _maybe_json(out)
        response: dict[str, Any] = {
            "command": command,
            "argv": argv,
            "exit_code": code,
            "output": out,
        }
        if payload is not None and isinstance(payload, dict):
            response["result"] = payload
        return jsonify(response)

    @app.post("/api/jobs")
    def api_job_start() -> Any:
        """Submit a whitelisted CLI action as a background job."""
        body = request.get_json(silent=True) or {}
        command = str(body.get("command", ""))
        if command not in ALLOWED_COMMANDS:
            return jsonify({"error": f"unknown command '{command}'"}), 400
        denied = _dispatch_allowed(command)
        if denied:
            return jsonify({"error": denied}), 403
        try:
            argv = prepare_argv(
                command,
                body.get("options") or {},
                str(body.get("extra_args") or ""),
                _role(),
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        job = get_job_manager().start(command, argv)
        return jsonify(job.snapshot()), 202

    @app.get("/api/jobs")
    def api_job_list() -> Any:
        """List recent jobs (newest first, compact view)."""
        return jsonify([job.snapshot() for job in get_job_manager().list()])

    @app.get("/api/jobs/<job_id>")
    def api_job_get(job_id: str) -> Any:
        """Full snapshot of one job (for polling live output)."""
        job = get_job_manager().get(job_id)
        if job is None:
            return jsonify({"error": f"no such job '{job_id}'"}), 404
        return jsonify(job.snapshot())

    @app.post("/api/jobs/<job_id>/cancel")
    def api_job_cancel(job_id: str) -> Any:
        """Cancel a queued job or flag a running one for abort."""
        job = get_job_manager().get(job_id)
        if job is None:
            return jsonify({"error": f"no such job '{job_id}'"}), 404
        cancelled = get_job_manager().cancel(job_id)
        return jsonify({"id": job_id, "cancelled": bool(cancelled)})

    # -- multi-handler sessions (interactive) ------------------------------------

    @app.get("/api/listener")
    def api_listener_status() -> Any:
        """Current multi-handler state."""
        return jsonify(get_exploit_manager().listener_status())

    @app.post("/api/listener")
    def api_listener_start() -> Any:
        """Start (or rebind) the process-wide reverse-shell handler."""
        body = request.get_json(silent=True) or {}
        raw = body.get("lport")
        if raw in (None, ""):
            raw = 4444
        try:
            lport = int(raw)
        except (TypeError, ValueError):
            return jsonify({"error": "lport must be a number 1-65535"}), 400
        if not (1 <= lport <= 65535):
            return jsonify({"error": "lport must be 1-65535"}), 400
        lhost = str(body.get("lhost") or "0.0.0.0")
        manager = get_exploit_manager()
        sessions = manager.sessions
        if (sessions.lhost, sessions.lport) != (lhost, lport):
            manager = get_exploit_manager(lhost, lport, force_new=True)
        try:
            return jsonify(manager.start_listener())
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.delete("/api/listener")
    def api_listener_stop() -> Any:
        """Stop the handler and close every session."""
        get_exploit_manager().stop_listener()
        return jsonify({"stopped": True})

    @app.get("/api/sessions")
    def api_sessions_list() -> Any:
        """List sessions (include closed ones with ?include_closed=1)."""
        include_closed = request.args.get("include_closed", "") in ("1", "true", "yes")
        return jsonify(get_exploit_manager().list_sessions(include_closed))

    @app.post("/api/sessions")
    def api_sessions_bind_connect() -> Any:
        """Attach a session to a bind shell on a target (bind payloads)."""
        body = request.get_json(silent=True) or {}
        host = str(body.get("host") or "")
        try:
            port = int(body.get("port") or 0)
        except (TypeError, ValueError):
            return jsonify({"error": "port must be a number 1-65535"}), 400
        if not host:
            return jsonify({"error": "host is required"}), 400
        try:
            session = get_exploit_manager().connect_bind(host, port)
        except (ConnectionError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(session.snapshot()), 201

    @app.get("/api/session/<int:session_id>")
    def api_session_detail(session_id: int) -> Any:
        """One session's snapshot plus its recent I/O transcript."""
        manager = get_exploit_manager()
        session = manager.sessions.get_session(session_id)
        if session is None:
            return jsonify({"error": f"no such session '{session_id}'"}), 404
        data = session.snapshot()
        data["transcript"] = session.transcript()
        return jsonify(data)

    @app.post("/api/session/<int:session_id>/run")
    def api_session_run(session_id: int) -> Any:
        """Send one command to a session and return its output."""
        body = request.get_json(silent=True) or {}
        command = str(body.get("command") or "").strip()
        if not command:
            return jsonify({"error": "command is required"}), 400
        try:
            timeout = float(body.get("timeout") or 5.0)
        except (TypeError, ValueError):
            return jsonify({"error": "timeout must be a number"}), 400
        try:
            output = get_exploit_manager().interact(
                session_id, command, timeout=timeout
            )
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404
        except ConnectionError as exc:
            return jsonify({"error": str(exc), "session_alive": False}), 409
        return jsonify({"session_id": session_id, "command": command, "output": output})

    @app.post("/api/session/<int:session_id>/close")
    def api_session_close(session_id: int) -> Any:
        """Close one session."""
        closed = get_exploit_manager().close_session(session_id)
        return jsonify({"session_id": session_id, "closed": closed})

    return app


def build_argv(command: str, options: dict[str, Any]) -> list[str]:
    """Translate form *options* into CLI arguments for *command*.

    Positional values (subcommand names, primary inputs) are placed directly
    after the command so argparse subparsers accept them.

    ``select`` fields are validated against their declared options and empty
    values fall back to the field default, so a hand-crafted request cannot
    inject an arbitrary sub-command.
    """
    argv: list[str] = []
    positional: list[str] = []
    spec = {field["flag"]: field for field in FORMS[command]}

    # Fail fast on missing required fields so the GUI reports a clear 400
    # instead of a confusing CLI error inside a 202-accepted job.
    for flag, field in spec.items():
        key = flag.lstrip("-_").replace("-", "_")
        if field.get("required") and not str(options.get(key) or "").strip():
            raise ValueError(f"missing required option '{flag}' ({field['label']})")

    for flag, field in spec.items():
        key = flag.lstrip("-_").replace("-", "_")
        value = options.get(key)
        if field["kind"] == "bool":
            if value:
                argv.append(flag)
            continue
        if value in (None, ""):
            default = field.get("default")
            if default in (None, ""):
                continue
            value = default
        text_value = str(value).strip()
        if field["kind"] == "select":
            options_list = field.get("options") or []
            if options_list and text_value not in options_list:
                raise ValueError(
                    f"invalid value for '{field['label']}': {text_value!r} "
                    f"(allowed: {', '.join(str(o) for o in options_list)})"
                )
        if field.get("positional"):
            positional.append(text_value)
        elif field.get("split"):
            # repeatable option: one flag per whitespace-separated value
            for part in text_value.split():
                argv.extend([flag, part])
        else:
            argv.extend([flag, text_value])

    return [command, *positional, *argv]


def allowed_flags(command: str) -> set[str]:
    """Return the option strings the CLI accepts for *command*.

    Used to validate free-text "extra args" so a request cannot smuggle
    options the command does not support.
    """
    import argparse

    from ..cli.main import build_parser

    try:
        parser = build_parser()
    except Exception:  # noqa: BLE001 - defensive: no parser, no extra flags
        return set()

    sub = None
    flags: set[str] = set()
    for action in parser._actions:  # noqa: SLF001 - argparse has no public API
        if isinstance(action, argparse._SubParsersAction):
            sub = action.choices.get(command)
            if sub is not None:
                break
    # global flags (--verbose, --config, ...) apply to every command
    for act in parser._actions:  # noqa: SLF001
        flags.update(getattr(act, "option_strings", []))
    if sub is None:
        return flags

    def collect(target: Any) -> None:
        for act in target._actions:  # noqa: SLF001
            flags.update(getattr(act, "option_strings", []))
            if isinstance(act, argparse._SubParsersAction):
                for sub_parser in act.choices.values():
                    collect(sub_parser)

    collect(sub)
    return flags


def validate_extra_args(command: str, extra: str) -> list[str]:
    """Validate free-text extra arguments against the command's own flags.

    Only flags the CLI actually defines for *command* are accepted, so a
    request cannot smuggle in options the command does not support.  Values
    are passed through unchanged (the CLI validates them again).
    """
    tokens = shlex.split(extra)
    if not tokens:
        return []
    allowed = allowed_flags(command)
    for token in tokens:
        if not token.startswith("-"):
            continue
        name = token.split("=", 1)[0]
        if allowed and name not in allowed:
            raise ValueError(f"unsupported option '{name}' for '{command}'")
    return tokens


def prepare_argv(
    command: str,
    options: dict[str, Any],
    extra_args: str = "",
    role: str | None = None,
) -> list[str]:
    """Build the CLI argv for a GUI request, applying the role policy.

    * ``select`` values are validated against their declared options.
    * free-text ``extra_args`` are only accepted for operator/admin and only
      when every flag is one the CLI actually defines for the command - a
      viewer therefore cannot turn the console into a file-read or
      brute-force primitive.
    * a viewer may only use the offline ``password`` sub-actions.

    Raises:
        ValueError: when the request is not allowed; the caller answers 400
            (bad input) or 403 (not permitted).
    """
    argv = build_argv(command, options)

    if role is not None and role not in ("admin", "operator"):
        if extra_args and extra_args.strip():
            raise PermissionError("extra arguments are not available for this role")
        _check_viewer_subaction(role, command, argv)

    extra = str(extra_args or "").strip()
    if extra:
        argv.extend(validate_extra_args(command, extra))
    return argv


def _check_viewer_subaction(role: str, command: str, argv: list[str]) -> None:
    """Restrict a viewer to the offline sub-actions of a command."""
    from .auth import viewer_subactions

    allowed = viewer_subactions(command)
    if allowed is None:
        return  # no sub-action policy for this command
    action = argv[1] if len(argv) > 1 else ""
    if action and action not in allowed:
        raise PermissionError(
            f"role '{role}' may not use '{command} {action}'; "
            f"allowed actions: {', '.join(sorted(allowed))}"
        )


def run(
    host: str = "127.0.0.1",
    port: int = 5000,
    open_browser: bool = True,
    auth: bool = False,
    admin_password: str | None = None,
    vault_password: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> None:
    """Start the web GUI server (blocking).

    Args:
        auth: Enable JWT/RBAC login + CSRF protection (see
            :mod:`sentinelsx.web.auth`).
        admin_password: Bootstrap password for the first admin account
            (a random one is generated and printed when omitted).
        vault_password: Master password to read ``jwt_secret`` from the vault
            (falls back to the local ``config/jwt.key`` key file).
        tls_cert/tls_key: Serve HTTPS with this certificate/key pair.
    """
    import threading
    import webbrowser

    scheme = "https" if tls_cert and tls_key else "http"
    url = f"{scheme}://{host}:{port}"
    print(f"SentinelsX web GUI running at {url}  (Ctrl+C to stop)")
    if open_browser:

        def _open() -> None:
            try:
                webbrowser.open(url)
            except Exception:  # noqa: BLE001 - browser is best-effort
                pass

        threading.Timer(1.0, _open).start()

    ssl_context = (tls_cert, tls_key) if (tls_cert and tls_key) else None
    if auth:
        from .auth import AuthConfig, resolve_jwt_secret

        secret = resolve_jwt_secret(vault_password)
        app = create_app(
            auth=AuthConfig(jwt_secret=secret, admin_password=admin_password)
        )
    else:
        app = create_app()
    if ssl_context is not None:
        app.run(host=host, port=port, debug=False, ssl_context=ssl_context)
    else:
        app.run(host=host, port=port, debug=False)


def _maybe_json(text: str) -> Any:
    """Parse *text* as JSON, returning ``None`` when it is not JSON."""
    import json

    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None
