"""JWT + RBAC authentication layer for the SentinelsX web GUI.

Enabled by ``sentinelsx web --auth``; :func:`attach` instruments the Flask
app created in :mod:`sentinelsx.web.server`:

* browser sessions use a signed JWT (HS256, ``core.auth``) carried in an
  ``HttpOnly`` ``SameSite=Lax`` cookie (never ``localStorage``);
* mutations are CSRF-protected with the double-submit cookie pattern: a
  readable ``sx_csrf`` cookie set at login must be echoed in an
  ``X-SX-CSRF`` header on every mutating request;
* roles drive two policies: which **CLI commands** a role may invoke through
  ``/api/run`` / ``/api/jobs`` (the mapping in
  :data:`sentinelsx.core.auth.COMMAND_MIN_ROLE` - viewers may only use
  offline helpers such as ``password`` and ``transform``) and which
  **interactive endpoints** require an operator (listener/session control,
  job cancellation);
* all login attempts and logouts are appended to the tamper-evident audit log
  (``core.audit``).

Every policy lives in code (not config) so auditors can read it in one place.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from flask import g, jsonify, render_template, request

from ..core.auth import can_run_command, revoke_session
from ._api import api_error

#: Offline-only sub-actions a ``viewer`` may use per command.  Online
#: actions (``password brute``) reach out to other systems and therefore
#: require the ``operator`` role.  Commands that are absent from this map
#: have no sub-action restriction.
_VIEWER_SUBACTIONS: dict[str, frozenset[str]] = {
    "password": frozenset({"lists", "generate", "crack"}),
}

#: Interactive endpoints that mutate tool state and require ``operator``.
_OPERATOR_PREFIXES = (
    "/api/listener",      # start/stop the process-wide handler
    "/api/sessions",      # bind-shell connects
    "/api/session/",      # interactive command runs / session close
    "/api/jobs/",         # job cancel
    "/api/v1/findings/",  # triage mutations (reads stay open to viewers)
    "/api/v1/schedules",  # schedule create/update/delete/run
    "/api/v1/targets",  # target inventory create/update/delete
    "/api/v1/workflows/", # workflow execution
)

#: Methods considered CSRF-relevant (cookies ride along on any of them).
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

#: Cookie names.
SESSION_COOKIE = "sx_session"
CSRF_COOKIE = "sx_csrf"

#: CSRF header the double-submit pattern expects.
CSRF_HEADER = "X-SX-CSRF"

#: JWT lifetime for web sessions (hours).
TOKEN_EXPIRY_HOURS = 8


@dataclass
class AuthConfig:
    """Runtime configuration for the web auth layer."""

    jwt_secret: str
    admin_password: str | None = None  # bootstrap admin (used once at startup)
    #: Mark the session/CSRF cookies ``Secure`` (set when served over TLS).
    secure_cookies: bool = False
    exempt_paths: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "/login",
                "/api/login",
                # probes: aggregate-only, no findings or credentials
                "/healthz",
                "/metrics",
            }
        )
    )


# ``resolve_jwt_secret`` now lives in :mod:`sentinelsx.core.auth` so the CLI
# and the web console share one signing-key resolution path (the server imports
# it from there directly).


# -- user bootstrap -------------------------------------------------------------


def _ensure_admin(admin_password: str | None) -> None:
    """Create the first ``admin`` user when the database has none.

    With *admin_password* unset a strong random password is generated and
    printed once to the console (never stored or logged).
    """
    from ..core.auth import create_user
    from ..core.crypto import random_token
    from ..core.database import User, get_session

    session = get_session()
    try:
        if session.query(User).first() is not None:
            return
    finally:
        session.close()

    password = admin_password or random_token(16)
    create_user("admin", password, role="admin")
    if admin_password is None:
        print("=" * 62)
        print("  first-run admin account created: user 'admin'")
        print(f"  password: {password}")
        print("  Save it now - it is shown only once. Change it after the")
        print("  first login (`sentinelsx admin user-pass` or via the CLI).")
        print("=" * 62)


# -- request-level helpers -------------------------------------------------------


def _current_db_user(payload: dict[str, Any]) -> Any:
    """Load the active :class:`User` for a decoded JWT *payload*.

    Re-checks the account on every request (deactivations take effect
    immediately) and exposes the user to the CLI RBAC decorator.
    """
    from ..core.auth import set_current_user
    from ..core.database import User, get_session

    try:
        user_id = int(str(payload.get("sub", "")))
    except (TypeError, ValueError):
        return None
    session = get_session()
    try:
        user = session.query(User).filter_by(id=user_id).first()
        if user is not None and user.is_active:
            set_current_user(user)
            return user
        return None
    finally:
        session.close()


def command_allowed(role: str, command: str) -> bool:
    """May *role* run *command* through the GUI tool forms?

    Delegates to :func:`sentinelsx.core.auth.can_run_command` so the CLI and
    the web console enforce exactly the same policy.
    """
    return can_run_command(role, command)


def viewer_subactions(command: str) -> frozenset[str] | None:
    """Sub-actions a ``viewer`` may use for *command*.

    ``password`` exposes offline helpers (``lists``, ``generate``,
    ``crack``) but its online ``brute`` action requires ``operator``.
    ``None`` means "no sub-action restriction for this command".
    """
    return _VIEWER_SUBACTIONS.get(command)


def visible_forms(role: str | None, forms: dict[str, Any]) -> dict[str, Any]:
    """Filter the template form catalogue for *role* (``None`` = auth disabled)."""
    if role is None:
        return forms
    return {name: spec for name, spec in forms.items() if command_allowed(role, name)}


def _csrf_ok() -> bool:
    """Double-submit check: header must match the readable CSRF cookie."""
    cookie = request.cookies.get(CSRF_COOKIE, "")
    header = request.headers.get(CSRF_HEADER, "")
    return bool(cookie) and secrets.compare_digest(cookie, header)


# -- login throttling ------------------------------------------------------

#: Failed login attempts allowed per :data:`LOGIN_WINDOW_SECONDS` per account.
LOGIN_MAX_ATTEMPTS = 5
#: Failed attempts per client IP across all usernames (stops spraying many
#: account names from one host; higher to tolerate shared/NAT addresses).
LOGIN_MAX_IP_ATTEMPTS = 20
LOGIN_WINDOW_SECONDS = 60.0

_login_attempts: dict[str, list[float]] = {}
_login_lock = threading.Lock()


def reset_login_throttle() -> None:
    """Clear the login throttle state (used by tests)."""
    with _login_lock:
        _login_attempts.clear()


def _login_key(username: str) -> str:
    """Throttle bucket for a client IP + username pair."""
    ip = request.remote_addr or "unknown"
    return f"{ip}|{username.strip().lower()}"


def _login_ip_key() -> str:
    """Throttle bucket for a client IP across every username."""
    return f"ip|{request.remote_addr or 'unknown'}"


def _prune_login_attempts(now: float) -> None:
    """Drop buckets whose most recent attempt is outside the window."""
    cutoff = now - LOGIN_WINDOW_SECONDS
    for key in [
        key
        for key, stamps in _login_attempts.items()
        if not stamps or max(stamps) < cutoff
    ]:
        _login_attempts.pop(key, None)


def _login_throttled(key: str, limit: int = LOGIN_MAX_ATTEMPTS) -> bool:
    """True when *key* has exhausted its failed-attempt budget."""
    now = time.time()
    with _login_lock:
        _prune_login_attempts(now)
        return len(_login_attempts.get(key, [])) >= limit


def _record_login_failure(key: str) -> None:
    """Record one failed attempt for *key* (window-limited)."""
    now = time.time()
    with _login_lock:
        _prune_login_attempts(now)
        bucket = _login_attempts.setdefault(key, [])
        bucket.append(now)
        cutoff = now - LOGIN_WINDOW_SECONDS
        _login_attempts[key] = [stamp for stamp in bucket if stamp >= cutoff]


def _clear_login_failures(key: str) -> None:
    """Forget failed attempts for *key* after a successful login."""
    with _login_lock:
        _login_attempts.pop(key, None)


def _unauthorized(message: str = "authentication required") -> Any:
    """401 JSON for APIs, login-page redirect for browser paths."""
    if request.path.startswith("/api/"):
        return api_error(message, 401)
    return render_template("login.html", error=message)


def _deny_viewer_mutation(user: Any) -> Any:
    """403 when a viewer (cookie or token) tries an operator-only mutation."""
    if user.role in ("admin", "operator"):
        return None
    if (
        request.method.upper() in _MUTATING_METHODS
        and request.path.startswith(_OPERATOR_PREFIXES)
    ):
        _audit_safe(
            "auth.rbac.denied",
            f"user={user.username} role={user.role} "
            f"method={request.method} path={request.path}",
        )
        return api_error(
            f"role '{user.role}' requires operator privileges for this action", 403
        )
    return None


def attach(app: Any, config: AuthConfig) -> None:
    """Register login/logout endpoints and the request guard on *app*."""
    from ..core.auth import (
        authenticate,
        generate_token,
        record_session,
        session_is_active,
        verify_token,
    )
    from ..core.database import SessionLocal, init_db

    if SessionLocal is None:
        init_db()
    _ensure_admin(config.admin_password)

    @app.route("/login")
    def login_page() -> Any:
        """Serve the login page (the guard redirects unauthenticated users)."""
        return render_template("login.html", error="")

    @app.post("/api/login")
    def api_login() -> Any:
        """Authenticate, set JWT + CSRF cookies, return role/username."""
        body = request.get_json(silent=True) or {}
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")
        account_key = _login_key(username)
        ip_key = _login_ip_key()
        if _login_throttled(account_key) or _login_throttled(
            ip_key, LOGIN_MAX_IP_ATTEMPTS
        ):
            _audit_safe("auth.login.throttled", f"user={username!r}")
            return api_error("too many failed attempts; try again later", 429)
        user = authenticate(username, password)
        if user is None:
            _record_login_failure(account_key)
            _record_login_failure(ip_key)
            _audit_safe("auth.login.failed", f"user={username!r}")
            return api_error("invalid credentials", 401)
        _clear_login_failures(account_key)
        _clear_login_failures(ip_key)

        token = generate_token(
            int(user.id), str(user.role), config.jwt_secret,
            expires_hours=TOKEN_EXPIRY_HOURS,
        )
        csrf = secrets.token_urlsafe(24)
        try:
            import datetime

            expires_at = datetime.datetime.now(datetime.timezone.utc) + (
                datetime.timedelta(hours=TOKEN_EXPIRY_HOURS)
            )
            record_session(int(user.id), token, expires_at)
        except Exception:  # noqa: BLE001 - session persistence is best effort
            pass
        _audit_safe("auth.login.ok", f"user={user.username} role={user.role}")
        response = jsonify(
            {
                "username": user.username,
                "role": user.role,
                "csrf_token": csrf,
                "expires_hours": TOKEN_EXPIRY_HOURS,
            }
        )
        _set_auth_cookies(
            response, token, csrf, secure=config.secure_cookies
        )
        return response

    @app.post("/api/logout")
    def api_logout() -> Any:
        """Revoke the session, clear cookies and append the logout audit event."""
        token = request.cookies.get(SESSION_COOKIE, "")
        username = getattr(g, "sx_username", None)
        if username is None and token:
            try:
                payload = verify_token(token, config.jwt_secret)
                session_user = _current_db_user(payload)
                username = session_user.username if session_user else None
            except Exception:  # noqa: BLE001 - logout must always succeed
                username = None
        _audit_safe("auth.logout", f"user={username or 'anonymous'}")
        if token:
            try:
                revoke_session(token)
            except Exception:  # noqa: BLE001 - logout must always succeed
                pass
        response = jsonify({"logged_out": True})
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return response

    # -- the request guard ----------------------------------------------------

    @app.before_request
    def _guard() -> Any:
        """Authenticate every request, enforce CSRF + role policies."""
        if request.path.startswith("/static/"):
            return None
        if request.path in config.exempt_paths:
            return None
        if request.path == "/api/logout":
            # Logout must work even with an expired/revoked token (the handler
            # clears the cookies and revokes the row itself), but it still
            # needs the double-submit CSRF proof so another site cannot force
            # a logout.
            if request.method.upper() in _MUTATING_METHODS and not _csrf_ok():
                return api_error("CSRF token missing or invalid", 403)
            return None

        header = request.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            from ..core.tokens import resolve_token, touch_token

            resolved = resolve_token(header[7:].strip())
            if resolved is None:
                return _unauthorized("invalid, expired or revoked API token")
            token_user, api_token = resolved
            g.sx_user_id = token_user.id
            g.sx_username = token_user.username
            g.sx_role = token_user.role
            g.sx_auth_via = "token"
            touch_token(int(api_token.id))
            # Bearer credentials travel in a header, so CSRF does not apply.
            return _deny_viewer_mutation(token_user)

        token = request.cookies.get(SESSION_COOKIE, "")
        if not token:
            return _unauthorized()
        try:
            payload = verify_token(token, config.jwt_secret)
        except Exception:  # noqa: BLE001 - any JWT problem is just "denied"
            return _unauthorized("invalid or expired session")
        user = _current_db_user(payload)
        if user is None:
            return _unauthorized("account disabled or missing")
        if not session_is_active(token):
            return _unauthorized("session revoked")
        g.sx_user_id = user.id
        g.sx_username = user.username
        g.sx_role = user.role

        method = request.method.upper()
        if method in _MUTATING_METHODS and not _csrf_ok():
            return api_error("CSRF token missing or invalid", 403)

        return _deny_viewer_mutation(user)

    app.config["SENTINELSX_AUTH"] = config


# -- small helpers ----------------------------------------------------------------


def _set_auth_cookies(
    response: Any, token: str, csrf: str, secure: bool = False
) -> None:
    """Attach the HttpOnly session cookie and readable CSRF double-submit cookie.

    ``secure`` marks both cookies ``Secure`` and must only be set when the GUI
    is served over TLS (plain-HTTP clients would otherwise drop the cookies).
    """

    max_age = TOKEN_EXPIRY_HOURS * 3600
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        samesite="Lax",
        secure=secure,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf,
        max_age=max_age,
        httponly=False,  # must be readable so JS can echo the double-submit header
        samesite="Lax",
        secure=secure,
        path="/",
    )


def _audit_safe(action: str, details: str) -> None:
    """Audit-log helper that never breaks the request (logging is best effort)."""
    try:
        from ..core.audit import log_event

        log_event(
            user=getattr(g, "sx_username", "anonymous"),
            action=action,
            details=details,
            ip=request.remote_addr or "0.0.0.0",
        )
    except Exception:  # noqa: BLE001
        pass
