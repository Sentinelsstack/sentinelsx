# Security Policy

SentinelsX is a penetration-testing and security-audit framework. Security is
taken seriously in both the tool's *own* code and in how it is used.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, email the maintainers privately with:

- The affected module/command and SentinelsX version.
- A minimal reproducer (targets must be ones you own or are authorised to test).
- Impact and any proposed fix.

You will receive an acknowledgement within 3 business days. We will work with
you to validate, fix and responsibly disclose the issue.

## Responsible use

- Only test systems you own or have explicit written authorisation to assess.
- Respect the "Authorized use only" notice in the README and CLI epilog.
- Unauthorised scanning, exploitation or credential attacks are illegal in
  most jurisdictions. The operator is solely responsible for compliance.

## Security foundations

- Secrets are stored in an encrypted vault (`config/vault.enc`) using
  AES-256-GCM under a PBKDF2-HMAC-SHA256 derived key.
- Passwords are hashed with bcrypt; sessions use HS256 JWTs with RBAC.
- Sessions are revocable: `revoke_session()` marks a stored session as
  revoked and `session_is_active()` reports whether a token is still live, so
  a leaked cookie cannot be replayed.
- One RBAC policy (`core.auth.COMMAND_MIN_ROLE`) governs both the web console
  and the CLI; a local CLI session (`sentinelsx auth login`) is enforced for
  every command and refusals are audited.
- `/api/login` is rate limited per account (5 failures / 60 s) and per client
  IP across all accounts (20 failures / 60 s).
- Session and CSRF cookies are `HttpOnly` / `SameSite=Lax` and carry `Secure`
  whenever the console is served over TLS.
- Key material is owner-only: POSIX uses `chmod 0600`, Windows replaces the
  inherited DACL with a single grant for the current account (`icacls`).
- The audit log is tamper-evident (HMAC-SHA256 chaining) and every event is
  mirrored into the `audit_log` table for querying.
- Input validation and shell-sanitisation prevent command injection/SSRF.
- All SQL is executed through the SQLAlchemy ORM or bound parameters; the
  only interpolated identifiers (migration DDL) are validated against an
  allowlist.

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 0.1.x   | Active development |