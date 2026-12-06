# SentinelsX

[![CI](https://github.com/Sentinelsstack/sentinelsx/actions/workflows/ci.yml/badge.svg)](https://github.com/Sentinelsstack/sentinelsx/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)

A comprehensive, secure penetration-testing framework: reconnaissance, network
scanning, exploitation, password auditing, CyberChef-style data transformation,
reporting and defensive tooling in one extensible Python package — with a CLI,
an interactive REPL and a local web console.

> **Warning — authorised use only.**
> SentinelsX is a dual-use security tool. Only use it against systems you own
> or have explicit written authorisation to test. You are responsible for
> complying with the law in your jurisdiction.

---

## Contents

- [Why SentinelsX](#why-sentinelsx)
- [Feature overview](#feature-overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Modules in depth](#modules-in-depth)
- [Web console](#web-console)
- [Security model](#security-model)
- [Configuration](#configuration)
- [Runtime data locations](#runtime-data-locations)
- [Project layout](#project-layout)
- [Development](#development)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Why SentinelsX

Most assessment toolchains are a pile of separate binaries with separate
configuration. SentinelsX is a single, pip-installable package that works
**offline-first** and needs no external scanner, compiler or runtime for its
core features:

- **Native network scanning** — TCP connect/SYN/ACK/UDP scans, timing
  templates, service/version probes, OS fingerprinting, traceroute and host
  discovery (TCP-ping + ICMP + ARP) without nmap. nmap can still be used as an
  optional backend (`--use-nmap`).
- **Native payload generation** — reverse/bind scripts and shellcode without
  Metasploit; msfvenom remains an optional backend for exotic formats.
- **One data model** — recon, scan, webapp and defensive results map to the
  same persisted *findings* table, which powers history, diffing, triage,
  SARIF, reports and CI gating.
- **Secure-by-default internals** — encrypted vault, bcrypt, revocable JWT
  sessions, one RBAC policy shared by the CLI and the web console, rate-limited
  logins, tamper-evident audit chain, owner-only key files and fully
  parameterised SQL.

## Feature overview

| Area | What you get |
| --- | --- |
| **Recon** | DNS records (A/AAAA/MX/NS/TXT/SOA/CNAME), passive subdomain enumeration (crt.sh, HackerTarget), active DNS brute force, zone-transfer attempts, WHOIS with RDAP fallback, technology fingerprinting, SPF/DMARC/DNSSEC/DNSBL checks |
| **Network scanning** | TCP connect/SYN/ACK/UDP, banner and version detection, service probes (HTTP/S, SSH, FTP-anon, SMTP, Redis, MySQL, VNC), OS fingerprinting, timing templates T0–T5, CIDR sweeps, native traceroute, optional nmap backend |
| **Web app testing** | Crawler, reflected XSS / SQLi / LFI / open-redirect probes, security-header audit, directory/file enumeration, WAF fingerprinting |
| **Exploitation** | Built-in exploit catalogue, native payload factory, encoder layering (base64/xor/chr), multi-handler reverse-shell listener, bind shells, session transcripts and an interactive web panel |
| **Password auditing** | Offline hash cracking (MD5/SHA-*/bcrypt), online brute force (HTTP Basic/form, SSH, raw TCP), bundled wordlists, mutation-based candidate generation |
| **Data transformation** | Encodings, hashing, crypto operations and a composable recipe engine (`from_base64,to_hex,…`) |
| **Defensive** | Vulnerability assessment, threat detection, hardening checks, incident-response playbooks |
| **Findings & assets** | Persisted findings, severity/status aggregation, per-finding history, triage, target/asset inventory, drift and stale-target detection, trend profiles |
| **Runs & workflows** | Run history with raw archives, retention/pruning, multi-step workflow profiles, recurring schedules |
| **Automation & CI** | `diff` of consecutive scans, `ci` pipeline gate, SARIF export, webhook notifications, API tokens |
| **Reporting** | HTML/PDF reports, JSON/CSV/SARIF exports |
| **Interfaces** | CLI, interactive REPL, local web console with background jobs and live output |
| **Security** | AES-256-GCM vault, bcrypt, JWT + RBAC (CLI and web), revocable sessions, CSRF, login throttling, audit chain mirrored to SQLite, owner-only keys on Windows and POSIX |

## Requirements

- **Python 3.11, 3.12 or 3.13**
- Windows 10/11, Linux or macOS
- No external binaries required for the core feature set
- Optional: `nmap` (`--use-nmap`), `msfvenom` (binary payload formats),
  `paramiko` (`pip install ".[ssh]"` for SSH brute force)
- Some raw-socket features (SYN/ACK/UDP scans, ICMP, ARP) need administrator /
  root privileges; every module degrades gracefully with a clear note instead
  of crashing.

## Installation

### From PyPI / source

```bash
pip install .            # installs the `sentinelsx` console command

# or, for development:
pip install -e ".[dev]"
```

Optional extras:

```bash
pip install ".[ssh]"     # paramiko backend for SSH password auditing
pip install ".[dev]"     # pytest, ruff, mypy, coverage, pip-audit …
```

For reproducible environments, install the fully pinned lock file instead of
the loose constraints:

```bash
pip install -r sentinelsx/requirements.lock
```

### Standalone executable (Windows)

Download `SentinelsX-Setup-*.exe` (installer) or the portable
`sentinelsx.exe` from the [Releases](https://github.com/Sentinelsstack/sentinelsx/releases)
page. The release workflow builds both with PyInstaller and Inno Setup.
Runtime state (database, vault, keys, logs, reports) is created next to the
executable on first run, so the portable build can live on a USB stick.

### Verify the installation

```bash
sentinelsx --version
sentinelsx plugins --json
sentinelsx password lists
```

## Quick start

```bash
# Help and version
sentinelsx --help
sentinelsx --version

# Reconnaissance
sentinelsx recon --target example.com --passive --dns --whois --json

# Network scanning (fully native)
sentinelsx scan --target 192.168.1.10 --ports 1-1024 --version-detect --timing 4
sentinelsx scan --target 192.168.1.0/24 --discover --timing 5
sentinelsx scan --target 10.0.0.5 --traceroute
sentinelsx scan --target 10.0.0.5 --scan-type syn --ports 22,80,443

# Web application testing (authorised targets only)
sentinelsx webapp --target http://127.0.0.1:8080 --crawl --waf
sentinelsx webapp --target http://127.0.0.1:8080 --dirs --extensions ".php,.bak"

# Exploitation
sentinelsx exploit --list
sentinelsx payload -p windows/powershell_reverse_tcp --lhost 10.0.0.5 --lport 4444
sentinelsx payload -p linux/python_reverse_tcp --lhost 10.0.0.5 \
    -e sentinelsx/xor -i 3 -o rev.py
sentinelsx handler --lhost 0.0.0.0 --lport 4444

# Password auditing
sentinelsx password lists
sentinelsx password crack --hash <hash> --wordlist 10k
sentinelsx password generate --word alice --word bob --leet

# Data operations and reporting
sentinelsx transform "SGVsbG8=" --recipe from_base64,to_hex
sentinelsx findings --severity high
sentinelsx report --input scan.json --format html --output report.html

# Local web console
sentinelsx web
sentinelsx web --auth --port 8080 --no-browser
```

Run `sentinelsx <command> --help` for every subcommand and its examples.

### First-run setup

SentinelsX works without configuration, but a production-style setup looks
like this:

```bash
# 1. Create the encrypted vault and signing keys
sentinelsx admin init-vault --master-password 'change-me'
sentinelsx admin generate-keys

# 2. Create accounts (viewer < operator < admin)
sentinelsx admin create-user --username alice --password 'S3cret!' --role admin

# 3. Optional: log the CLI into a role-aware session
sentinelsx auth login --username alice
sentinelsx auth whoami
sentinelsx auth logout

# 4. Optional: restrict an engagement to an authorised scope
sentinelsx scope template --output scope.yaml
# edit scope.yaml to list the authorised include/exclude ranges
sentinelsx scope check --target 10.10.0.10 --scope scope.yaml
```

## Command reference

| Command | Purpose |
| --- | --- |
| `auth` | Log in/out of the local CLI session; `whoami` shows identity and role |
| `recon` | DNS, subdomains, WHOIS, zone transfer, technology detection, DNS security |
| `scan` | Native network scan with timing, discovery, version/OS detection, traceroute |
| `webapp` | Crawl, vulnerability probes, directory enumeration and WAF fingerprinting |
| `exploit` | Search and run built-in exploit modules |
| `payload` | Generate native scripts/shellcode or delegate binary formats to msfvenom |
| `handler` | Blocking multi-session reverse-shell / bind-shell listener |
| `password` | Hash cracking, online brute force, wordlists and candidate generation |
| `transform` | Encoding/hashing/crypto operations and named recipes |
| `defensive` | Assessment, hardening checks, threat detection and incident response |
| `report` | Render HTML/PDF/JSON/CSV reports from module results |
| `findings` | Query, filter, triage and export persisted findings |
| `runs` | List the generic run ledger (which module ran, target, status) |
| `workflow` | List, validate and run multi-step workflow profiles |
| `schedule` | Manage recurring workflow schedules |
| `targets` | Asset inventory, profiles, trends, changes, drift and stale targets |
| `notify` | Send high-severity findings to a webhook |
| `diff` | Compare consecutive scans (new/resolved/escalated findings) |
| `ci` | Map a results file to findings and fail a pipeline on a threshold |
| `config` | Show, validate and trace the layered configuration |
| `scope` | Template, check, sign and verify engagement scopes |
| `admin` | Users, vault, key rotation, audit verification, pruning, API tokens |
| `web` | Start the local web console (optionally with auth/TLS) |
| `plugins` | List discovered plugins and their event subscriptions |
| `topology` | Render an attack-surface topology graph (Mermaid or DOT) |
| `repl` | Interactive console with the same commands in one persistent session |

### Role-aware CLI sessions

By default the CLI behaves like the rest of your shell: local access already
implies control over the tool's own data. `sentinelsx auth login` makes the CLI
enforce the same role policy as the web console.

```bash
sentinelsx auth login --username alice   # password prompted if omitted
sentinelsx auth whoami
sentinelsx auth logout
```

While a session exists, every command is checked against
`sentinelsx.core.auth.COMMAND_MIN_ROLE` (`viewer` < `operator` < `admin`) and
refusals are written to the audit log. The session is stored in
`config/cli_session.json` with owner-only permissions; an invalid or expired
session fails **closed** instead of silently restoring local-admin access.

### Scope enforcement

Scopes are declarative YAML files so they can be reviewed, versioned and
signed:

```bash
sentinelsx scope template --output scope.yaml
# edit: includes (CIDR/host/URL), excludes and expiry

sentinelsx scope check --target 10.10.0.10 --scope scope.yaml
sentinelsx scope check --target 10.10.0.10 --target 10.10.0.11 --scope scope.yaml

# Tamper-evident engagement file (HMAC-signed with the audit key)
sentinelsx scope sign --file scope.yaml --operator alice --days 30 \
    --out engagement.sx
sentinelsx scope verify --file engagement.sx
```

`recon`, `scan`, `webapp` and `password brute` accept `--scope PATH`; they
refuse out-of-scope targets. CIDR ranges must be fully contained in an
authorised range (no widening), and excludes are honoured.
Scope refusals exit **2** (a documented contract) so CI can distinguish
"not authorised — stop" from "tool error". Set
`SENTINELSX_REQUIRE_ENGAGEMENT=1` to reject unsigned scopes entirely.

## Modules in depth

### Reconnaissance

```bash
sentinelsx recon --target example.com --passive --dns --whois \
    --tech http://example.com
sentinelsx recon --target example.com --active --wordlist subdomains.txt
sentinelsx recon --target example.com --zone-transfer
sentinelsx recon --target example.com --dns-security
```

- Passive enumeration queries crt.sh and HackerTarget; active brute force uses
  a wordlist and DNS queries.
- WHOIS tries port 43 first and falls back to RDAP over HTTPS, including
  registrable-domain suffixes (`example.co.uk`).
- `--dns-security` checks SPF/DMARC, DNSSEC and DNSBL reputation.
- Results can be persisted as findings (`--save`) and exported as JSON.

### Network scanning

```bash
sentinelsx scan --target 192.168.1.10 --ports 1-1000 --version-detect
sentinelsx scan --target 10.0.0.0/24 --discover
sentinelsx scan --target 10.0.0.5 --scan-type syn --timing 4
sentinelsx scan --target 10.0.0.5 --traceroute
sentinelsx scan --target 10.0.0.5 --use-nmap --scripts vuln,safe
```

- Scan types: `connect`, `syn`, `ack`, `udp`.
- Timing templates `--timing 0..5` control parallelism and probe timeouts.
- Service probes identify common protocols and versions without NSE.
- `--discover` accepts a CIDR and uses TCP-ping, ICMP and ARP (when
  privileged) to find live hosts.
- `--use-nmap` delegates to the nmap binary for NSE scripts, decoys and
  aggressive modes when installed.

### Web application testing

```bash
sentinelsx webapp --target http://127.0.0.1:8080 --crawl --waf
sentinelsx webapp --target http://127.0.0.1:8080 --dirs --extensions ".php,.bak"
```

Crawls links and forms, runs reflected XSS, error-based SQLi, LFI and
open-redirect probes, audits security headers, enumerates common paths and
fingerprints WAFs. Findings are persisted with request/response evidence.

### Exploitation, payloads and handlers

```bash
sentinelsx exploit --list
sentinelsx exploit --search cve-2021
sentinelsx exploit --exploit <name> --target 10.0.0.5 \
    --option RPORT=8080 --lhost 10.0.0.5 --lport 4444

sentinelsx payload -p linux/python_reverse_tcp --lhost 10.0.0.5 --lport 4444
sentinelsx payload -p linux/x64/shell_reverse_tcp -f bin -o shell.bin
sentinelsx payload -p windows/powershell_reverse_tcp \
    -e sentinelsx/base64 -e sentinelsx/xor -i 3 -o rev.ps1

sentinelsx handler --lhost 0.0.0.0 --lport 4444
```

- Native payloads: PowerShell, Python and Bash reverse/bind scripts and x64
  shellcode.
- Encoders: `sentinelsx/base64`, `sentinelsx/xor`, `sentinelsx/chr`
  (`-i N` iterations).
- Any other payload/format (exe/dll/elf/apk) delegates to `msfvenom` when
  Metasploit is installed.
- The handler supports reverse and bind sessions, lifecycle events, passive
  peer-death detection, per-session transcripts and graceful shutdown
  (`--duration`).

### Password auditing

```bash
sentinelsx password lists
sentinelsx password crack --hash <hash> --wordlist 10k --mutations
sentinelsx password generate --word alice --leet --years
sentinelsx password brute --target 127.0.0.1 --service ssh \
    --username root --wordlist 10k
sentinelsx password brute --target http://127.0.0.1 --service http-form \
    --path /login --username-field user --password-field pass
```

Offline cracking covers MD5/SHA-* and bcrypt. Online brute force supports HTTP
Basic/form, SSH (with the `ssh` extra) and raw TCP. Wordlists ship with the
package; mutation rules generate capitalisation, leet and suffix variants.

### Data transformation

```bash
sentinelsx transform "hello" --recipe to_base64
sentinelsx transform "SGVsbG8=" --recipe from_base64,to_hex
sentinelsx transform --list
```

The recipe engine composes encodings, hashes, compression and crypto steps;
input size is bounded by `data_ops.max_input_size` (10 MiB by default).

### Defensive tooling

```bash
sentinelsx defensive --action assess --scan-result scan.json
sentinelsx defensive --action harden
sentinelsx defensive --action analyze-log --log-file auth.log
sentinelsx defensive --action detect --data "suspicious input"
```

Maps observations to vulnerabilities, checks host/application hardening,
detects suspicious log patterns (e.g. repeated failed logins) and flags
malicious-looking input. Add `--save` to persist assessment findings.

### Findings, runs and the asset inventory

```bash
# Query and filter
sentinelsx findings --severity high --status new --limit 50
sentinelsx findings --summary
sentinelsx findings --json

# Triage (repeatable --id; --all applies the action to every filtered row)
sentinelsx findings --id <uuid> --set-status accepted --note "risk owned"
sentinelsx findings --severity low --all --add-tag reviewed

# Export (jsonl, csv or CI-ready SARIF)
sentinelsx findings --export findings.sarif --format sarif

# Run ledger
sentinelsx runs
sentinelsx runs --module scan --status failed --limit 20
sentinelsx runs --json

# Asset inventory
sentinelsx targets list
sentinelsx targets summary
sentinelsx targets show --host example.com
sentinelsx targets trend --id <target-id>
sentinelsx targets changes --id <target-id>
sentinelsx targets drift
sentinelsx targets stale --days 30
sentinelsx targets export --format csv --output inventory.csv
```

Findings are deduplicated by fingerprint *within a run* and merged across
observations (worst severity, union of tags/references, newest `last_seen_at`,
`occurrence_count`). Triage states (`new`, `triaged`, `confirmed`,
`in_remediation`, `accepted`, `false_positive`, `closed`) are respected by
`diff` and `ci` so an accepted risk does not fail a pipeline repeatedly.
Run storage and retention live under `admin`:

```bash
sentinelsx admin storage
sentinelsx admin prune --older-than 90 --only-dismissed --yes
sentinelsx admin prune-runs --older-than 30 --yes
```

### Workflows and schedules

```bash
sentinelsx workflow list
sentinelsx workflow show recon-then-scan
sentinelsx workflow validate recon-then-scan
sentinelsx workflow run --profile recon-then-scan --target example.com --persist

sentinelsx schedule list
sentinelsx schedule add --profile recon-then-scan --name nightly \
    --target example.com --daily 02:00
sentinelsx schedule run --id <schedule-id>
sentinelsx schedule disable --id <schedule-id>
sentinelsx schedule remove --id <schedule-id>
sentinelsx schedule daemon          # run the scheduler in the foreground
```

Workflow profiles live in `sentinelsx/data/profiles/`; schedules are persisted
in the database and executed by APScheduler (`--daily HH:MM` or
`--interval MINUTES`). Every target-taking step can be checked against a
scope (`--scope scope.yaml`).

### Diffing, CI gating and notifications

```bash
sentinelsx diff --target example.com --fail-on high
sentinelsx diff --old scan-a.json --new scan-b.json --fail-on critical

sentinelsx ci --input results.json --fail-on high --respect-triage
sentinelsx ci --input results.json --format sarif --output results.sarif
sentinelsx notify --min-severity high --webhook https://hooks.example.com/…

sentinelsx topology --input scan.json --format mermaid --output attack-surface.md
```

- `diff` reports new, resolved and severity-escalated findings and can gate on
  them.
- `ci` maps any supported results file to findings, applies the threshold and
  exits non-zero on failure.
- SARIF export uses real CVSS scores for `security-severity`, carries CWE/tags
  in properties and marks triaged findings as suppressions.
- `notify` posts high-severity findings to Slack/Teams/generic webhooks.

### Configuration, plugins and administration

```bash
sentinelsx config show
sentinelsx config sources
sentinelsx config validate
sentinelsx config get network.scan.default_ports

sentinelsx plugins --json
sentinelsx plugins --check        # exit 1 when a plugin fails to load

sentinelsx admin create-user --username bob --password 'S3cret!' --role operator
sentinelsx admin init-vault --master-password 'change-me'
sentinelsx admin generate-keys
sentinelsx admin verify-audit
sentinelsx admin rotate-audit-key
sentinelsx admin storage
sentinelsx admin create-token --username ci --name "ci pipeline" --days 90
sentinelsx admin revoke-token --id <token-id>
```

Plugins are discovered from `sentinelsx/plugins/` and from the user plugin
directory; they subscribe to lifecycle events (`before_recon`,
`after_scan`, …) and emit additional findings.

### Interactive REPL

```bash
sentinelsx repl
```

The REPL exposes the same command tree in one persistent session, keeps the
current config and database handle, and prints compact help.

## Web console

```bash
sentinelsx web                 # http://127.0.0.1:5000
sentinelsx web --port 8080 --no-browser

# Authenticated, role-aware mode (recommended if anything but localhost):
sentinelsx web --auth --admin-password 'change-me' \
    --tls-cert cert.pem --tls-key key.pem
```

The console drives the same modules as the CLI:

- **Forms per module** with live output underneath.
- **Background jobs** — long scans and listeners run as jobs
  (`POST /api/v1/jobs`), stream output over SSE with a polling fallback, and
  can be cancelled (`POST /api/v1/jobs/{id}/cancel`). Finished jobs only are
  evicted from history; a running job is never dropped.
- **Findings, runs, targets, workflows, schedules and audit** pages backed by
  the same database as the CLI.
- **RBAC** — with `--auth`, `viewer` accounts can only use password/transform
  tools, `operator` accounts can run assessments and `admin` accounts manage
  users, tokens, pruning and key rotation. Every mutating request carries a
  CSRF token.
- **Six themes** (auto/system, GitHub Dark, Midnight, Ocean, Light, High
  contrast) plus a custom accent colour, stored in `localStorage`.
- **Operations endpoints** — `GET /healthz`, `GET /metrics`, and a versioned
  JSON API under `/api/v1` (`version`, `findings`, `findings/summary`,
  `findings/export`, `findings/triage`, `runs`, `runs/storage`, `runs/prune`,
  `workflows`, `schedules`, `targets`, `jobs`, `audit`).

> By default the console binds to `127.0.0.1` and, **without `--auth`**,
> executes tooling without authentication. Never expose that mode to an
> untrusted network.

### API at a glance

| Method & path | Description |
| --- | --- |
| `GET /healthz` | Liveness probe |
| `GET /metrics` | Prometheus-style counters |
| `GET /api/v1/version` | API/version information |
| `GET /api/v1/findings` | Filter, sort and paginate findings |
| `GET /api/v1/findings/summary` | Severity/status aggregation (cache keyed on the active DB) |
| `GET /api/v1/findings/export` | JSON/CSV/SARIF export |
| `POST /api/v1/findings/{id}/triage` | Triage a finding |
| `GET /api/v1/runs` | Run history |
| `POST /api/v1/runs/prune` | Retention pruning (admin) |
| `GET /api/v1/targets` | Asset inventory, trends, drift and stale targets |
| `GET/POST /api/v1/workflows` | List and run workflow profiles |
| `GET/POST/DELETE /api/v1/schedules` | Manage recurring schedules |
| `GET/POST /api/v1/jobs` | Submit, list and cancel background jobs |
| `GET /api/v1/jobs/{id}/stream` | Server-sent events for job output |
| `GET /api/v1/audit` | Audit events and chain verification |
| `POST /api/logout` | Revoke the current session (CSRF-protected) |

Legacy `/api/run`, `/api/jobs`, `/api/listener` and `/api/sessions` endpoints
remain for the interactive console panels.

## Security model

SentinelsX is built to be safe to run on an operator workstation:

- **Encrypted vault** — secrets are stored in `config/vault.enc` with
  AES-256-GCM under a PBKDF2-HMAC-SHA256 key derived from the master password.
  The vault refuses every read/write while locked. The project ships only a
  template; keys and the vault are generated locally and are git-ignored.
- **Passwords and sessions** — bcrypt password hashes; HS256 JWT sessions with
  an 8-hour default lifetime. Logout revokes the stored session and every
  request re-checks `session_is_active()`, so a leaked cookie cannot be
  replayed.
- **One RBAC policy** — `core.auth.COMMAND_MIN_ROLE` / `can_run_command()` is
  the single source of truth for both the CLI and the web console.
- **Login throttling** — failed logins are limited per account + client IP
  (5 / 60 s) and per client IP across all accounts (20 / 60 s); a successful
  login clears the budget. Secure cookies are enabled automatically behind TLS
  (`--tls-cert`/`--tls-key`).
- **CSRF** — every mutating web endpoint (including logout) requires a
  double-submit token when auth is enabled.
- **Tamper-evident audit trail** — events form an HMAC-chained file
  (`logs/audit.log`, key in `config/audit_hmac.key`) and are mirrored into the
  `audit_log` table. `admin verify-audit` validates the chain; rotation
  archives the old key next to the log so history stays verifiable.
- **Owner-only key files** — POSIX `chmod 0600` and, on Windows, an explicit
  owner-only DACL applied with `icacls` for the vault and signing keys.
- **SQL safety** — every query is parameterised through SQLAlchemy; the only
  interpolated identifiers are migration DDL names validated against an
  allowlist.
- **Scope containment** — CIDR scope checks require full containment, prevent
  range widening and honour exclusions.
- **Bounded network work** — every HTTP/DNS/WHOIS operation has a timeout and
  input validation; invalid targets are rejected before a socket is opened.

See [SECURITY.md](SECURITY.md) for the vulnerability-disclosure process.

## Configuration

Configuration is layered, lowest priority first:

1. built-in defaults (`core/config.DEFAULT_SETTINGS`);
2. the installed `config/settings.yaml` (shipped template);
3. the user file `<runtime>/config/settings.yaml`;
4. `sentinelsx.yaml` or `.sentinelsx.yaml` in the current directory;
5. environment overrides `SENTINELSX__section__key=value` (YAML values);
6. an explicit `--config PATH`.

Nested tables are deep-merged, scalars/lists replace, and every layer is
recorded for `sentinelsx config sources`. Validation checks types and unknown
keys and never raises while loading.

```bash
sentinelsx config show
sentinelsx config sources
sentinelsx config validate
sentinelsx config get web.port

# Example override
$env:SENTINELSX__WEB__PORT = "8080"
```

The main knobs are network scan defaults (`ports`, timeouts, workers), recon
timeouts and limits, the transformation input cap, report output directory and
the web bind address/port. Sensitive values belong in the vault, never in
`settings.yaml`.

## Runtime data locations

Paths are relative to the project root (or next to the executable when frozen).
`SENTINELSX_DATA_DIR` relocates all mutable state — useful for tests, demos and
portable installations.

| Path | Contents |
| --- | --- |
| `data/sentinelsx.db` | SQLite database: findings, runs, targets, users, sessions, schedules, audit mirror |
| `config/settings.yaml` | Layered configuration template |
| `config/vault.enc` | Encrypted secrets vault |
| `config/jwt.key` | JWT signing key (generated, git-ignored) |
| `config/audit_hmac.key` | Audit-chain HMAC key (generated, git-ignored) |
| `config/cli_session.json` | Local CLI session (owner-only, git-ignored) |
| `logs/audit.log` | Tamper-evident audit chain |
| `reports/` | Generated reports |
| `data/payloads/` | Generated payloads (git-ignored) |

Back up the database, vault and keys together — without the keys, old audit
logs and encrypted secrets cannot be recovered.

## Project layout

```
SentinelsX/
├── sentinelsx/
│   ├── core/        # crypto, vault, config, auth/RBAC, database, audit,
│   │                # findings, runs, targets, workflows, diffing, SARIF, …
│   ├── modules/     # recon, network, web, exploit, password, data_ops,
│   │                # defensive, reporting, automation
│   ├── cli/         # argparse entry point + one module per command
│   ├── web/         # Flask app, templates, static assets, REST API
│   ├── plugins/     # plugin discovery and lifecycle events
│   ├── data/        # wordlists, workflow profiles, CVE map
│   ├── config/      # settings template
│   └── tests/       # unit + integration suite
├── docs/            # user-guide generator and generated PDF
├── installer/       # Inno Setup script for the Windows installer
├── .github/         # CI (lint, types, audit, tests, packaging) and releases
├── pyproject.toml   # package metadata, deps, ruff/mypy/pytest config
└── sentinelsx.spec  # PyInstaller build
```

The layer boundaries are deliberate: `core` owns persistence and security,
`modules` own feature logic (no CLI or Flask imports), `cli` and `web` are thin
front ends over the same module facades.

## Development

```bash
git clone https://github.com/Sentinelsstack/sentinelsx.git
cd sentinelsx

python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# POSIX:   source .venv/bin/activate

pip install -e ".[dev]"
```

Run the quality gates exactly as CI does:

```bash
ruff check .                          # lint
python -m mypy sentinelsx             # static types (183 modules)
python -m pytest sentinelsx/tests -q  # full suite (800+ tests)
python -m compileall -q sentinelsx    # syntax/bytecode check
```

Useful test commands:

```bash
python -m pytest sentinelsx/tests -q -x                 # stop at first failure
python -m pytest sentinelsx/tests/test_web_auth.py -v   # one module
python -m pytest sentinelsx/tests --cov=sentinelsx \
    --cov-report=term-missing --cov-fail-under=60
```

The suite isolates runtime state in a temporary `SENTINELSX_DATA_DIR`, empties
the fallback database between tests and stubs live network calls, so it is
deterministic and takes only a few minutes.

CI (`.github/workflows/ci.yml`) runs lint, mypy, `pip-audit` and the test suite
with a 60 % coverage floor on **Linux and Windows × Python 3.11/3.12/3.13**,
then builds/installs the wheel and smoke-tests a PyInstaller executable.

## Documentation

- **User guide (PDF)** — `docs/SentinelsX_User_Guide.pdf`: every module, the
  web console, background jobs, the sessions API and troubleshooting.
- Regenerate it after documentation changes:

  ```bash
  python docs/generate_user_guide.py
  ```

- **Changelog** — [CHANGELOG.md](CHANGELOG.md) (Keep a Changelog format).
- **Security policy** — [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the
workflow, coding conventions and how to add a module. In short:

1. Fork, branch (`feat/name`), make focused changes.
2. Add tests under `sentinelsx/tests/` for every behaviour change.
3. Keep the gates green: `ruff`, `mypy`, `pytest`.
4. Open a pull request describing the change and its risk.

Never include real credentials, customer data or generated runtime keys in a
pull request.

## Licence

[MIT](LICENSE) © SentinelsX contributors.

By using SentinelsX you agree to use it only for lawful, authorised security
testing. The authors accept no liability for misuse or damage caused by this
software.
