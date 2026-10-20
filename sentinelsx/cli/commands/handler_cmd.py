"""Multi-handler CLI command (``sentinelsx handler``).

Metasploit's ``exploit/multi/handler`` equivalent: a blocking threaded
listener that accepts reverse-shell callbacks and prints lifecycle events
as they happen. In the web GUI the same flow runs as a background job
(jobs stream the event output live), or via the dedicated listener/sessions
API endpoints.
"""

from __future__ import annotations

import time

from ...core.audit import log_event
from ...modules.exploit.session_manager import SessionManager
from .._console import console, error, print_json

#: Seconds between heartbeat lines while waiting for callbacks.
HEARTBEAT = 30.0


def add_parser(subparsers) -> None:
    """Register the ``handler`` subcommand."""
    parser = subparsers.add_parser(
        "handler",
        help="run a blocking multi-handler listener ( Metasploit-style)",
        description=(
            "Start a threaded multi-handler that accepts reverse-shell "
            "callbacks on LHOST:LPORT, printing every session event. "
            "Useful standalone, or as a background job from the web GUI. "
            "Stop with Ctrl+C."
        ),
    )
    parser.add_argument("--lhost", default="0.0.0.0", help="listen address")
    parser.add_argument("--lport", type=int, default=4444, help="listen port")
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="auto-stop after N seconds (default: run until Ctrl+C)",
    )
    parser.add_argument("--json", action="store_true", help="print events as JSON")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the handler command (blocking). Returns exit code."""
    if not (1 <= int(args.lport) <= 65535):
        error("--lport must be 1-65535")
        return 1

    manager = SessionManager(args.lhost, args.lport)
    try:
        status = manager.start_listener()
    except RuntimeError as exc:
        error(str(exc))
        return 1

    console.print(
        f"[bold cyan]Handler listening[/bold cyan] on {status['address']} "
        "- waiting for callbacks (Ctrl+C to stop)"
    )
    started = time.time()
    last_heartbeat = started
    try:
        while manager.listener_status()["listening"]:
            for event in manager.drain_events():
                _print_event(event, args.json)
            now = time.time()
            if args.duration is not None and now - started >= args.duration:
                console.print("[dim]--duration reached; stopping[/dim]")
                break
            if now - last_heartbeat >= HEARTBEAT:
                console.print(
                    f"[dim]handler alive, {manager.listener_status()['active_sessions']} "
                    f"active session(s) ({status['address']})[/dim]"
                )
                last_heartbeat = now
            time.sleep(0.3)
    except KeyboardInterrupt:
        console.print("\n[yellow]handler stopped by user[/yellow]")
        log_event("operator", "listener.stop", f"{args.lhost}:{args.lport} (ctrl-c)")
    finally:
        manager.stop_listener()
        final = manager.listener_status()
        console.print(
            f"[dim]closed handler; handled {final['sessions_opened_total']} "
            "session(s) in total[/dim]"
        )
    return 0


def _print_event(event: dict, as_json: bool) -> None:
    if as_json:
        print_json(event)
        return
    kind = event["type"]
    if kind == "session_opened":
        origin = event.get("origin", "reverse")
        console.print(
            f"[green][+][/green] session {event.get('session_id')} opened "
            f"from {event['detail']} ({origin})"
        )
    elif kind == "session_closed":
        console.print(
            f"[red][-][/red] session {event.get('session_id')} closed ({event['detail']})"
        )
    elif kind == "listener_stopped":
        console.print("[dim]listener stopped[/dim]")
