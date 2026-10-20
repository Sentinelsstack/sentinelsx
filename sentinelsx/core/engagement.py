"""Signed engagement files (``<project>.sx``, Phase 3 of the roadmap).

A plain scope file describes *what* may be touched. Signing it into an
**engagement** adds operator accountability and tamper evidence: an
HMAC-SHA256 signature over the canonical scope payload (include / exclude /
project / expires) plus engagement metadata (operator, issue date, lifetime),
keyed with the same secret that signs the audit log (vault
``audit_hmac_key``, or the local ``config/audit_hmac.key`` fallback used
before the vault is provisioned).

Threat model: signatures defend against *accidental or careless editing* of a
scope file (raising the include list, removing excludes, extending the expiry)
and tie every run to a named operator. They are not a defence against an
attacker who already controls the local machine - such an attacker can read
the signing key. For distributed teams, provision the vault and share the key
out-of-band.

File format (YAML)::

    project: client-x internal audit
    expires: "2026-11-18"          # issued + days
    include: [...]
    exclude: [...]
    engagement:
      operator: alice
      issued: "2026-10-19T09:30:00+00:00"
      days: 30
      tool: SentinelsX
    signature: <hex>               # over everything above, sorted canonical JSON

**Hardened mode**: set ``SENTINELSX_REQUIRE_ENGAGEMENT=1`` to make every
target-taking command refuse to run without a *signed* engagement passed via
``--scope`` (plain/unsigned scope files are rejected; see
:meth:`sentinelsx.core.scope.enforce_scope`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from .scope import Scope, ScopeError

#: Metadata key holding the signed-engagement block inside the YAML.
ENGAGEMENT_KEY = "engagement"

#: Signature key inside the YAML.
SIGNATURE_KEY = "signature"


def _signing_key() -> bytes:
    """Return the signing key: the audit-log HMAC key."""
    from .audit import _resolve_hmac_key  # same key, one secret per install

    return _resolve_hmac_key()


def _canonical(data: dict[str, Any]) -> str:
    """Deterministic JSON of *data* without its signature."""
    payload = {k: v for k, v in data.items() if k != SIGNATURE_KEY}
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


def signature_for(data: dict[str, Any]) -> str:
    """Compute the HMAC signature for engagement *data* (no ``signature`` key)."""
    return hmac.new(
        _signing_key(), _canonical(data).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def is_engagement(data: dict[str, Any]) -> bool:
    """Return ``True`` when the YAML mapping looks like a signed engagement."""
    return isinstance(data, dict) and ENGAGEMENT_KEY in data


def sign_engagement(
    scope_path: str | Path,
    operator: str,
    days: int = 30,
    out_path: str | Path | None = None,
) -> dict[str, Any]:
    """Sign a scope file and write (or return) a signed engagement.

    Args:
        scope_path: Existing scope YAML (validated first - the engagement only
            carries valid include entries).
        operator: Name of the accountable operator (stored in the signature).
        days: Engagement lifetime; ``expires`` is set to today + *days*.
        out_path: Where to write the YAML; ``None`` returns the mapping only
            (useful for tests).

    Returns:
        The signed engagement mapping.

    Raises:
        ScopeError: If the scope file is missing/invalid/expired or the
            arguments are unusable.
    """
    scope = Scope.load(scope_path)  # validates inclusion + expiry up front
    operator = (operator or "").strip()
    if not operator:
        raise ScopeError("operator name is required to sign an engagement")
    try:
        days = int(days)
    except (TypeError, ValueError) as exc:
        raise ScopeError(f"days must be a number: {days!r}") from exc
    if days <= 0:
        raise ScopeError("days must be positive")

    expires = date.today() + timedelta(days=days)
    data: dict[str, Any] = {
        "project": scope.project,
        "expires": expires.isoformat(),
        "include": list(scope.include),
        "exclude": list(scope.exclude),
        ENGAGEMENT_KEY: {
            "operator": operator,
            "issued": datetime.now(timezone.utc).isoformat(),
            "days": days,
            "tool": "SentinelsX",
        },
    }
    data[SIGNATURE_KEY] = signature_for(data)
    if out_path is not None:
        try:
            Path(out_path).write_text(
                yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
        except OSError as exc:
            raise ScopeError(f"could not write engagement file: {exc}") from exc
    return data


def verify_engagement(data: dict[str, Any]) -> tuple[bool, str]:
    """Check the HMAC signature of a parsed engagement mapping.

    Returns:
        ``(True, reason)`` when the signature is present and valid,
        ``(False, reason)`` otherwise (missing, malformed or tampered).
    """
    if not isinstance(data, dict):
        return False, "engagement file must be a YAML mapping"
    signature = data.get(SIGNATURE_KEY)
    if not signature or not isinstance(signature, str):
        return False, "missing engagement signature - this is a plain scope file"
    if not is_engagement(data):
        return False, "no engagement metadata block"
    expected = signature_for(data)
    if not hmac.compare_digest(expected, signature.strip()):
        return False, "signature mismatch - the engagement file was modified"
    return True, "signature valid"


def load_signed_scope(path: str | Path) -> Scope:
    """Load a *signed* engagement and return its :class:`~sentinelsx.core.scope.Scope`.

    Plain scope files (without a signature) are rejected here - used by
    hardened mode. Signature verification happens before any parsing of the
    scope body beyond the YAML load, and all failures raise
    :class:`sentinelsx.core.scope.ScopeError` so CLI callers keep their
    existing exit-code handling.
    """
    engagement_path = Path(path)
    try:
        text = engagement_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScopeError(
            f"engagement file not readable: {engagement_path} ({exc})"
        ) from exc
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ScopeError(f"engagement file is not valid YAML: {exc}") from exc

    ok, reason = verify_engagement(data)
    if not ok:
        raise ScopeError(f"engagement rejected: {reason}")
    scope = Scope.from_dict(data)
    scope.path = engagement_path
    return scope


def engagement_summary(data: dict[str, Any]) -> dict[str, Any]:
    """Compact JSON-serialisable summary of a signed engagement."""
    sig_ok, reason = verify_engagement(data)
    engagement = data.get(ENGAGEMENT_KEY) or {}
    return {
        "project": data.get("project", ""),
        "expires": str(data.get("expires", "")),
        "operator": engagement.get("operator", ""),
        "issued": engagement.get("issued", ""),
        "days": engagement.get("days", ""),
        "include": data.get("include", []),
        "exclude": data.get("exclude", []),
        "signature_valid": sig_ok,
        "reason": reason,
    }
