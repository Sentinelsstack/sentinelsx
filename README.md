# SentinelsX

A comprehensive, secure penetration-testing framework CLI — reconnaissance,
network scanning, exploitation, password auditing, CyberChef-style data
transformation and defensive tooling in one extensible package.

> **Warning:** SentinelsX is a dual-use security tool. Only use it against
> systems you own or have explicit written authorisation to test.

## Features

- **Recon** — DNS records, subdomain enumeration, WHOIS, technology detection
- **Network scanning** — fully native (no external binaries required):
  TCP connect/SYN/ACK/UDP scans, banner version detection, OS fingerprint,
  **timing templates T0–T5**, **host discovery sweeps** (`--target` accepts
  CIDR; TCP-ping + ICMP + ARP), **service probes** equivalent to default
  NSE scripts (http/https/ssh/ftp-anon/smtp/redis/mysql/vnc) and native
  **traceroute**. Optional `--use-nmap` delegates to the nmap binary when
  installed (NSE scripts, decoys, aggressive mode).
- **Web app testing** — crawler, reflected XSS / SQLi / LFI / open-redirect
  probes, security header audit, directory enumeration, WAF fingerprinting
- **Exploitation** — payload generation, exploit engine, session management

  - **Payload factory, no binary needed** (`sentinelsx payload`):
    `windows/powershell_reverse_tcp`, `linux/python_reverse_tcp`,
    `linux/python_bind_tcp`, `linux/bash_reverse_tcp` and raw
    `linux/x64/shell_reverse_tcp` shellcode, layered through the bundled
    encoders `sentinelsx/base64`, `sentinelsx/xor`, `sentinelsx/chr`
    (`-i N` iterations). Any other payload/format (exe/dll/elf/apk)
    delegates to the `msfvenom` binary when Metasploit is installed.
  - **Multi-handler** (`sentinelsx handler`): Metasploit-style threaded
    reverse-shell listener with lifecycle events, passive peer-death
    detection, bind-shell connect, per-session transcripts and an
    interactive "Live handler sessions" panel in the web GUI
    (start/stop, session list, run commands, close).
- **Password audit** — offline hash cracking (MD5/SHA-*/bcrypt), online brute
  force (HTTP Basic/form, SSH, TCP), wordlists, mutation-based generation
- **Data transformation** — encodings, hashing, crypto operations, recipe engine
- **Defensive** — vulnerability assessment, threat detection, hardening checks,
  incident response
- **Security foundation** — AES-256-GCM encrypted vault, bcrypt authentication,
  JWT sessions with RBAC (enforced by both the web console and the CLI),
  revocable sessions, rate-limited logins, owner-only key files,
  tamper-evident HMAC-chained audit log mirrored into the database

## Installation

### Standalone executable (Windows)

Download `SentinelsX-Setup-*.exe` (or the portable `sentinelsx.exe`) from the
[Releases](../../releases) page. Runtime state (database, vault, keys) is
generated next to the executable on first run.

### From source

```bash
pip install .
```

This installs the `sentinelsx` console command. Optional extras:

```bash
pip install ".[ssh]"   # paramiko backend for SSH brute force
pip install ".[dev]"   # test/lint toolchain
```

Python 3.11+ is required.

## Quick start

```bash
sentinelsx --help

# Reconnaissance
sentinelsx recon dns example.com
sentinelsx recon subdomains example.com

# Scanning (fully native - no nmap install needed)
sentinelsx scan tcp 127.0.0.1 --ports 1-1024
sentinelsx scan --target 192.168.1.10 --version-detect --timing 4
sentinelsx scan --target 192.168.1.0/24 --discover --timing 5
sentinelsx scan --target 10.0.0.5 --traceroute

# Payloads (native - no compiler/binary needed)
sentinelsx payload -p windows/powershell_reverse_tcp --lhost 10.0.0.5 --lport 4444
sentinelsx payload -p linux/python_reverse_tcp --lhost 10.0.0.5 -e sentinelsx/xor -i 3 -o rev.py

# Multi-handler (blocking listener; session events as they connect)
sentinelsx handler --lhost 0.0.0.0 --lport 4444

# Advanced nmap scanning (only if you have the nmap binary)
sentinelsx scan --target 192.168.1.10 --use-nmap --timing 4 --version-detect
sentinelsx scan --target 10.0.0.5 --use-nmap --scripts vuln,safe --traceroute

# Web application testing (authorised targets only)
sentinelsx webapp --target http://127.0.0.1:8080 --crawl --waf
sentinelsx webapp --target http://127.0.0.1:8080 --dirs --extensions ".php,.bak"

# Password auditing (authorised engagements only)
sentinelsx password lists
sentinelsx password crack <hash> --wordlist 10k
sentinelsx password generate --words 3

# Reporting / data ops
sentinelsx transform encode base64 "hello"
sentinelsx report summary
```

See `--help` on each command group for full usage examples.

### Role-aware CLI sessions

By default the CLI behaves like the rest of your shell: local access to the
tool already implies full control over its own database. Log in to make the CLI
enforce the same role policy as the web console:

```bash
sentinelsx auth login --username alice   # password is prompted if omitted
sentinelsx auth whoami                    # shows the current identity/role
sentinelsx auth logout                    # revokes the token
```

While a session exists every command is checked against the role policy
(`viewer` < `operator` < `admin`) and a refusal is written to the audit log.
The session lives in `config/cli_session.json` with owner-only permissions; an
invalid or expired session is refused instead of silently falling back to
local-admin access.

## Web GUI

```bash
sentinelsx web                # opens http://127.0.0.1:5000 in your browser
sentinelsx web --port 8080 --no-browser
```

A local browser console for recon, scanning, exploitation, password audits,
transformations and defensive checks — each module gets a form and the raw
CLI output is shown underneath. Every form also has a **Background run**
button: the action executes as a background *job* (`POST /api/jobs`), so
long scans and listeners never block the browser; the GUI polls live output
as it streams and shows progress, exit codes and cancellations
(`GET /api/jobs/<id>`, `POST /api/jobs/<id>/cancel`). It binds to
`127.0.0.1` only and executes security tooling without authentication;
never expose it to untrusted networks.

The **Appearance** button in the bottom-right corner of every page switches the
interface between six color schemes (auto/system, GitHub Dark, Midnight, Ocean,
Light, High contrast) and lets you pick a custom accent color. The choice is
stored in your browser (`localStorage`) and never sent to the server.

## Development

```bash
pip install -e ".[dev]"            # the package + dev tooling (single source of truth)

ruff check .                       # lint (config in pyproject.toml)
python -m mypy sentinelsx          # types
python -m pytest sentinelsx/tests -q   # test suite
```

For reproducible builds, install the fully pinned lock file instead:
`pip install -r requirements.lock`.

### User guide

The full user guide ships as a PDF: `docs/SentinelsX_User_Guide.pdf`
(9 pages: every module, the web console, background jobs, the sessions API
and troubleshooting). Regenerate it after documentation changes with:

```bash
python docs/build_user_guide.py
```

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities. Runtime secrets
(vault, HMAC keys) are generated locally on first run and are never bundled or
committed; if you find them in your working tree, delete them and let
SentinelsX regenerate them. Key material is kept owner-only on every platform
(POSIX `chmod 0600`, Windows owner-only DACL via `icacls`), logins are rate
limited, sessions are revocable on logout, and the audit trail is both
HMAC-chained on disk and mirrored into the `audit_log` table.

## License

[MIT](LICENSE)
