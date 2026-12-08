# Changelog

All notable changes to SentinelsX are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- **`password brute --service ssh` (and `--service tcp`) always crashed**: the
  engine built the HTTP URL unconditionally and asserted that it was set, so
  every non-HTTP run exited with "url must be set for HTTP services" as soon as
  the target answered. The URL is now built lazily, the SSH banner probe
  returns the banner text that the report shows, and a host that closes the
  connection during the handshake (a bare `EOFError` from `paramiko` on Linux)
  counts as a failed attempt instead of aborting the run.
- **Stopping a handler did not free its port**: `stop_listener()` closed the
  listening socket but returned before the accept and health threads had
  exited, so immediately rebinding the same port (a restart, or a test that
  reuses it) failed with "address already in use". The threads are joined and
  their references cleared before the call returns.
- **The CLI tests depended on the machine**: they used a hardcoded checkout
  path and a set of fixed ports, and the SSH short-circuit test assumed that
  nothing was listening on port 22 (CI runners run `sshd` there). The tests now
  derive the checkout from `__file__`, take ephemeral ports, and probe a port
  that is known to be closed, so they pass on Linux and Windows runners alike.
- **The test suite failed without the optional SSH extra**: `password brute
  --service ssh` needs `paramiko`; without it the command reports the missing
  backend and exits non-zero, so the integration test failed in every
  environment that did not install the extra. The test is now skipped when
  `paramiko` is missing, and CI installs the `ssh` extra so the backend stays
  covered.
- **The GitHub workflows could not go green**: the release workflow was an
  invalid file (`secrets` is not available in an `if:` expression, so every
  push failed before the first step), the actions were pinned to majors
  without SHA-256 repository support, and the dependency audit scanned the
  whole runner environment instead of the project's dependencies. The optional
  code-signing step is now guarded inside the script, the actions are up to
  date, and the audit covers the resolved dependency set of the project (with
  one retry for a flaky advisory service).
- **The type checker failed against current dependency releases**: `mypy`
  rejected the grouped summary columns (SQLAlchemy now types a mapped
  attribute as `InstrumentedAttribute` instead of `Column`) and the `dns.zone`
  submodule (dnspython 2.9 no longer re-exports it from `dns`). The columns
  are annotated explicitly and `dns.zone` is imported directly, so
  `mypy sentinelsx` is clean against the newest SQLAlchemy and dnspython.
- **The test suite scanned 1000 ports four times on loopback**: the scan
  integration tests relied on the default `1-1000` range, so they spent over
  two minutes proving that a flag was accepted, the ARP-note test made a real
  round trip to 8.8.8.8, the recon tests waited on live crt.sh/WHOIS calls and
  the handler end-to-end test waited 12 s for a timeout it did not need. They
  now use a two-port spec, a loopback target, stubbed recon backends and a 4 s
  window, which removes minutes from the suite without dropping an assertion.
- **The findings summary could be served stale**: the console caches the
  severity/status aggregation and invalidated that cache by fingerprinting
  the *default* database file - even when the engine was bound to a different
  database. The cache is now keyed on the database actually in use (path plus
  mtime/size), so two databases can never share an aggregation and a write is
  always picked up.
- **The test suite shared one database between tests**: `init_db()` without an
  explicit URL opened the session-wide runtime database, so rows written by
  one test were still there for the next one and the assertions became
  order-dependent (the same test could pass or fail depending on what ran
  before it). The fallback database is now emptied between tests, and the
  integration tests no longer reuse one file.
- **Logging out did not invalidate the session**: the JWT stayed valid for its
  full 8-hour lifetime after `/api/logout`, so a stolen cookie could still be
  replayed. Logout now revokes the stored session row and every request
  re-checks that the session is still live (`session_is_active`).
- **Cancelling a queued job did not stop it**: only a *running* job honoured
  the cancel flag, so a job cancelled while still queued executed anyway a
  moment later. The pool future is now cancelled, and the worker skips a job
  whose cancel was requested before it started.
- **Job history could evict a running job**: `MAX_HISTORY` trimmed the oldest
  entry unconditionally, which could drop a live job and make its status
  endpoint answer 404 mid-run. Eviction now only removes *finished* jobs.
- **`/api/login` had no rate limit**: credential stuffing and password
  spraying were unrestricted. Failed attempts are now throttled per
  client-IP + account (5 per 60 s) and per client IP across all accounts
  (20 per 60 s); a successful login clears the budget.
- **The local signing keys were readable by other users on Windows**:
  `restrict_permissions()` was a POSIX-only no-op there, leaving
  `config/jwt.key`, `config/audit_hmac.key` and `config/vault.enc` exposed to
  the inherited ACL of the profile directory (a leak would allow forging JWTs
  and breaking the audit chain). On Windows the inherited DACL is now removed
  and replaced with a single full-control grant for the current account.
- **Role checks were advisory only**: the web console used one hard-coded
  viewer list and the CLI ignored roles entirely, so a viewer could escalate
  by invoking the CLI directly. `core.auth.COMMAND_MIN_ROLE` /
  `can_run_command()` are now the single source of truth for both, and
  `sentinelsx auth login|logout|whoami` manages a local CLI session
  (`config/cli_session.json`, owner-only) whose denials are audited. A stored
  session that cannot be verified fails closed instead of silently restoring
  local-admin access.
- **The `audit_log` table was never written**: audit events only reached the
  signed file chain, so the database schema for audit records was dead code.
  Every event is now mirrored into `audit_log` (best effort, joined to the
  user) while the file chain stays the authoritative record.
- **Audit events recorded the wrong actor on logout**: the handler read the
  request-scoped user, which was already cleared, and logged `anonymous`. The
  username is now resolved from the token before it is cleared.
- **Logout could be triggered cross-site**: `/api/logout` was exempt from the
  CSRF check, so any page could force a logout. It now requires the
  double-submit CSRF proof like every other mutating endpoint.
- **API errors used three different envelopes**: some endpoints returned
  `{"error": ...}`, others `{"api": "v1", "error": ...}`, others a bare
  message. Every error response now goes through one helper
  (`web/_api.api_error`) and carries the same `api` + `error` shape.
- **SQL identifiers in migrations were interpolated unchecked**: the two
  `ALTER TABLE ... ADD COLUMN` sites built the statement with an f-string.
  Column names are now validated against an identifier allowlist (SQLite
  cannot bind identifiers as parameters).
- **Console background jobs never started**: the click handler set
  `bgBtn.disabled`, but its parameter is `btn`; the resulting
  `ReferenceError` aborted the request before it was sent. The handler now
  disables the right button, and background output follows SSE with a polling
  fallback (see Added).
- **Report-diff gating was inert**: `diff --old/--new --fail-on` always exited
  0 (the flag only worked in run-diff mode). It now fails on new *and*
  severity-escalated findings, and the JSON output includes the gate verdict.
- **Duplicate observations inflated every count**: one run could persist the
  same issue several times (same fingerprint), so summaries, diffs and
  dashboards counted it twice. `save_findings` now merges identical
  fingerprints *within a call* - worst severity, union of tags/references,
  newest `last_seen_at`, `occurrence_count` records how many observations were
  folded in. Rows from different runs are still kept separately for diffing.
- **Triaged findings re-failed CI pipelines**: `ci` gated on every mapped
  finding and `diff --fail-on` on every new one, including issues an operator
  had already marked `false_positive`/`accepted`/`closed`. `ci
  --respect-triage` and run-mode `diff` now suppress them by fingerprint
  (`diff --include-triaged` opts out); re-observing an issue in a later run
  does not resurrect it, and re-opening it does.
- **SARIF advertised invented severity values**: `security-severity` carried
  a 0-100 severity-derived percentage (GitHub expects a 0-10 CVSS score).
  It is now only emitted from a real CVSS (worst score per rule); severity,
  confidence, triage state, CWE and tags travel in `properties`, `helpUri`
  comes from the finding's first reference, and triaged findings are exported
  as SARIF suppressions instead of fresh alerts.
- **Key rotation destroyed the key of the archived chain**, so an old audit
  log could never be verified again. Rotation now archives the old key next
  to the log (`audit_hmac.key.<stamp>.bak`).
- **Malformed audit lines crashed forensic reading**: `read_entries()` now
  skips unparsable lines (verify still reports the corruption) instead of
  raising.

- **Report findings were unreadable**: the HTML/PDF tables read only the
  defensive dialect (`name`, `host`, `description`), so a canonical finding
  (scan/webapp) rendered with blank target and title columns.
- **Concurrent web-console jobs mixed their output**: the job runner swapped
  the process-global `sys.stdout`, so two overlapping jobs interleaved (and
  lost) their output; output now routes through a per-context sink.
- **Scope containment bug**: a CIDR *target* was reduced to its base IP, so a
  scope including `10.0.0.0/25` authorised a scan of `10.0.0.0/16` (65 536
  hosts instead of 128). Ranges are now only authorised when they are fully
  contained in an authorised range, and exclude entries match by overlap.
- **Scope refusals now exit 2** (documented contract) instead of 1, and usage
  errors (e.g. an invalid port spec) exit 2 as well - a CI pipeline can tell
  "not authorised - stop" from "tool error".
- **`sentinelsx findings --limit N` returned the N *oldest* rows**; it now
  returns the newest ones.
- **`Vault.unlock()` raised `InvalidTag`** instead of returning `False`, so
  `admin unlock-vault` printed an empty error and `web --auth --vault-password`
  crashed with a bare traceback. It now returns `False` and reports the
  reason; a wrong vault password no longer silently falls back to a different
  signing key.
- **`admin` failures exited 0** ("wrong password", "user exists" looked like
  success); every admin sub-action now returns a proper exit code.
- **The GUI password tool was broken** (the form sent `--words`, the CLI
  expects `--word`); the form now uses the real flag, honours field defaults
  and rejects select values outside their declared options.
- **`--config PATH` was a no-op** (the file was only checked for existence);
  it now actually loads the given settings file for every module.
- **The audit chain could not be verified** after the key source changed
  (vault key vs. local file). The key is now resolved from one source and
  mirrored into the vault, and `admin rotate-audit-key` archives the old
  chain and starts a new one (the exposed key was rotated).
- **The HTML report was vulnerable to stored XSS**: scan banners collected
  from hostile hosts were rendered unescaped. The Jinja template now uses
  autoescape, and the CDN scripts carry integrity hashes.
- **A broken findings adapter made the CI gate pass**; `sentinelsx ci` now
  exits 2 when the mapping fails instead of reporting "no findings".
- **A failed exploit exited 0**; `sentinelsx exploit` now returns 1 when the
  engine reports no success.
- **The payload output directory was the read-only package folder** (lost on
  exit in a frozen build) and could be pointed at the plugin directory
  (arbitrary code execution through the plugin loader). Payloads now go to
  the writable runtime directory and protected directories are refused.
- **A failed findings write looked like "0 findings found"**: `save_findings`
  swallowed every database error and returned 0, so a locked/full database was
  indistinguishable from a clean target. It now returns -1 with a reason, and
  the commands warn and exit non-zero.
- **The test suite wrote into the developer's runtime state** (findings
  table, vault, signing keys, audit chain). The suite now runs against a
  temporary `SENTINELSX_DATA_DIR`.

### Security

- The web console no longer accepts arbitrary free-form flags from a
  request: extra arguments are validated against the flags the command
  actually defines, `select` values are checked against their options, and a
  `viewer` may not pass extra arguments at all nor run the online
  `password brute` action.
- Audit writes are serialised with a lock, so concurrent jobs can no longer
  produce a false "tampered" chain, and the local signing keys are created
  with owner-only permissions.
- The signed engagement is enforced from the same object that was verified
  (no file re-read in between).

### Changed

- **Session and CSRF cookies are marked `Secure` when served over TLS**
  (`AuthConfig.secure_cookies`, enabled automatically when a TLS certificate
  is configured). Plain-HTTP deployments keep working, so the default
  `http://127.0.0.1` console is unaffected.
- **`DEFAULT_CVSS` is gone**: findings used to get a severity-derived score
  (a missing `Referrer-Policy` header was reported as "CVSS 8.2"). A score is
  now only present when it can be computed from a vector, and the source is
  recorded. The v4 migration clears the legacy fabricated scores so no
  existing row keeps one. Consumers that read `finding.cvss` must handle
  `None`.

### Added

- **Role-aware CLI sessions**: `sentinelsx auth login --username USER` stores a
  local session (`config/cli_session.json`, owner-only permissions),
  `sentinelsx auth whoami` reports the current identity and role, and
  `sentinelsx auth logout` revokes the token so it cannot be replayed. While a
  session exists every CLI command is checked against the role policy and a
  refusal is audited as `auth.rbac.denied`. Without a session the CLI keeps its
  historical behaviour (local shell access is already equivalent to admin).
- **Web console accessibility**: every color scheme now meets WCAG 2.1/2.2 AA
  contrast (4.5:1 for text and 3:1 for control boundaries and focus rings),
  including the high-contrast theme. The Appearance panel is a labelled radio
  group with roving focus and Arrow/Home/End keys, announces changes through a
  polite live region, shows the accent as a hex value, restores focus when
  closed, and supports `prefers-contrast: more` and forced-colors mode. All
  pages gained a "Skip to content" link (focus is applied on activation so
  `<main>` stays out of the static tab order), a labelled primary nav,
  `aria-current` on the active tab, visible focus indicators, programmatic
  labels for every console form control, 24px checkboxes and handler inputs
  with accessible names, and larger reset/close targets.
- **Interface color selection**: every web console page now has a floating
  **Appearance** panel that switches between six color schemes (`auto` follows
  the system preference, plus GitHub Dark, Midnight, Ocean, Light and High
  contrast) and lets the user pick a custom accent color. The choice is stored
  per browser in `localStorage` (`sx_theme`, `sx_accent`), applied before first
  paint, and never sent to the server; severity badges, chips, links and hover
  states follow the selected scheme through CSS custom properties.
- **Portfolio drift overview**: `sentinelsx targets drift [--include-retired]
  [--include-unchanged] [--limit 100]` compares every non-retired asset's two
  latest runs and ranks the estate by new criticals, new highs, total new
  findings and current risk. `GET /api/v1/targets/drift` serves the same JSON,
  and the inventory page shows the top ten with new/resolved/net counts and
  baseline badges. Per-asset change summaries now include `net` and
  new/resolved severity breakdowns. The table is capped at `--limit` (max 500)
  while the summary keeps the whole-portfolio totals; no schema change was
  needed.
- **Per-asset change feed**: `sentinelsx targets changes --id ID [--limit 100]`
  names the findings that are new or resolved between an asset's two most
  recent exact-host runs, using fingerprints as the comparison key (finding ids
  when a fingerprint is unavailable). Lists are severity-first and capped at
  `--limit` (max 500) while the summary keeps the full totals plus a
  `truncated` flag. A single recorded run is treated as a baseline: all of its
  findings are new. `GET /api/v1/targets/<id>/changes` serves the same JSON and
  the asset page renders new/resolved tables with a baseline note. No schema
  change was needed.
- **Asset freshness and per-asset finding trends**: `sentinelsx targets stale
  [--days 30] [--include-retired]` lists non-retired assets whose last run is
  older than the threshold, or that never ran, ordered by criticality and
  current risk; `GET /api/v1/targets/stale` serves the same worklist. Inventory
  summaries and report inventory sections now classify coverage as fresh
  (<=7 days), aging (<=30 days), stale (>30 days) or never, and report
  `needs_scan`. `sentinelsx targets trend --id ID [--limit 20]` and
  `GET /api/v1/targets/<id>/trend` build a chronological per-run series from
  the run ledger with severity counts and new/resolved fingerprints relative
  to the previous run (the first run in a window is the baseline). The asset
  page renders the series next to its freshness and risk metadata. Both views
  use exact-host matching, so look-alike hosts never share history; readers
  stay viewer-accessible and no schema change was needed.
- **Asset coverage, risk ranking and target drill-down**: `sentinelsx targets
  summary [--json]` and `GET /api/v1/targets/summary` report how many inventory
  assets have been scanned at least once, how many active assets never have,
  the lifecycle/criticality mix, open findings by severity across the whole
  findings table, and hosts with findings but no inventory row. A documented
  risk score weights open findings (critical 10, high 5, medium 2, low 1,
  info 0) by asset criticality (1/1/2/3/5) and ranks the top assets; closed and
  false-positive findings do not contribute. `report --from-db --inventory`
  embeds the same summary in JSON/HTML/PDF (opt-in, so existing report output
  is unchanged). The console links each inventory host to `/targets/<id>`
  (`GET /api/v1/targets/<id>/profile`), which lists the asset's exact findings,
  runs and schedules - `app.example.com` never mixes in
  `app.example.com.evil`. Reads stay available to viewers; no new mutations.
- **Target and asset inventory** (schema v9): the `targets` table is now a
  curated inventory rather than an internal parent for scan rows. Rows carry
  tags (lower-cased, sorted, de-duplicated, max 20), a business criticality
  (the shared severity vocabulary), a lifecycle status (`active`, `monitoring`
  or `retired`), an owner and an update timestamp; scans still create rows
  automatically. `sentinelsx targets list|show|add|update|remove|import|export`
  manages them, with `--status`/`--criticality`/`--tag`/`--search` filters,
  exact host canonicalisation (URLs reduced to the bare host; CIDR refused),
  and per-row rollups of open/total findings, severity breakdown, runs, last
  run time/status and schedule count computed from the canonical tables. CSV
  and JSON import upsert by host, update only non-empty fields and report
  skipped rows; export omits the statistics. Deleting a target detaches its
  runs (`target_id` becomes NULL) and never deletes findings. The web console
  adds `/targets`, `GET/POST /api/v1/targets` and
  `GET/PATCH/DELETE /api/v1/targets/<id>`; reads stay available to viewers
  while mutations require operator or admin, and every mutation/import/export
  is audited. The v8->v9 migration is additive and backfills `updated_at` for
  existing rows.
- **Workflow automation and persisted schedules** (schema v8): the workflow
  engine is now reachable without writing Python. `sentinelsx workflow
  list|show|validate|run` lists/validates YAML profiles under `data/profiles`,
  executes one with an optional `--target` override and records a
  `module="workflow"` run in the ledger; `--persist` saves each step's findings
  through the existing per-module adapters, and `--scope PATH` checks every
  target-bearing step before the first probe (scope refusal exits 2). A new
  `workflow_schedules` table stores recurring runs with a validated workflow
  snapshot, trigger (daily HH:MM or interval minutes), target override, scope
  file, persist flag and last-run metadata, so schedules survive restarts and
  later profile edits cannot change them silently. `sentinelsx schedule
  list|show|add|remove|enable|disable|run|daemon` manages the rows and hosts
  the APScheduler-backed execution; the web console starts the same scheduler
  and exposes `/workflows`, `/schedules`, `GET/POST /api/v1/workflows[/run]`
  and `GET/POST/PATCH/DELETE /api/v1/schedules[/<id>][/run]`. Scheduled runs
  persist findings by default, manual runs do not, and schedule/workflow
  mutations require operator or admin while reads stay available to viewers.
- **Run storage accounting and retention**: `sentinelsx admin storage [--json]`
  reports the database size, run/finding counts, linked findings, raw-archive
  size and oldest/newest run; `GET /api/v1/runs/storage` exposes the same
  numbers, and `/runs` renders a storage panel. Run lists no longer load the
  potentially huge `raw_result` blob just to show metadata; each run reports
  `raw_bytes` instead, and the page/detail view formats it. Retention is
  opt-in and dry-run by default: `admin prune-runs --older-than DAYS
  [--raw-only] [--module M] [--target PREFIX] [--vacuum] [--yes] [--json]`
  clears old raw archives (keeping run rows and finding links) or deletes
  completed run rows and detaches their findings (`run_id=NULL`, findings are
  never deleted). Running/pending runs are always skipped, legacy child
  vulnerability rows are removed with their run, and real changes append a
  `runs.prune` audit event. The admin-only `POST /api/v1/runs/prune` accepts
  the same policy; it is a dry run unless `dry_run=false` and `confirm=true`.
- **Generic run history** (schema v7): the write-only `scans` archive is now
  the run ledger for every finding-producing module. Scans, webapp, recon,
  password and defensive runs record module, target, status, timestamps,
  options and an error field; clean runs with zero findings are recorded too,
  and a failed mapping/write is visible as a `failed` run. Existing scan rows
  are migrated in place (`module=scan`, target backfilled from `targets.host`).
  Query them with `sentinelsx runs [--module M] [--target P] [--status S]
  [--limit N] [--json]`, filter findings with `findings --run ID` /
  `?run_id=ID`, or browse `/runs` and `/runs/<id>`; the JSON API exposes
  `GET /api/v1/runs` and `GET /api/v1/runs/<id>` (metadata + produced findings).
  `diff` reads the same ledger, so a clean run is a real baseline (everything
  from the previous run is reported as resolved).
- **Alerts**: `sentinelsx notify --webhook URL [--min-severity high]
  [--status S] [--module M] [--target PREFIX] [--limit N] [--timeout S]
  [--dry-run] [--json]` POSTs a compact JSON envelope of actionable findings
  (worst first). Triaged-away findings are skipped unless `--status` names a
  state; evidence and raw module payloads are never included. Defaults live
  under `notifications.*` (`webhook_url`, `min_severity`, `timeout`), redirects
  are refused, and successful deliveries append a `findings.notify` audit
  event. Missing/invalid webhooks exit 2, delivery failures exit 1.
- **Live background jobs in the console**: job output and status now follow
  `GET /api/jobs/<id>/stream` via `EventSource`, with an automatic polling
  fallback when the stream fails or a proxy buffers it. The final snapshot
  still supplies argv, errors and the exit code.
- **API tokens for automation** (schema v6): `sentinelsx admin create-token
  --username USER [--name ci] [--days 30]` issues a high-entropy `sx_...`
  credential shown once; only its SHA-256 digest is stored. Tokens inherit the
  user's role, respect account deactivation, expiry and revocation
  (`admin list-tokens`, `admin revoke-token --id N`), authenticate with
  `Authorization: Bearer ...` and - because the credential travels in a header
  rather than a cookie - do not need the CSRF token. Creation/revocation are
  audited (`auth.token.create` / `auth.token.revoke`) without the secret.
- **Triage notes**: `findings --id ID --set-status ... --note TEXT` and the
  `note` field on both triage APIs record operator justification in the
  `findings.triage` audit event (max 2000 chars); a note on its own is a valid,
  audited comment. The finding detail form gained the same field.
- **Assignee filtering**: `findings --assignee OPERATOR`,
  `GET /api/v1/findings?assignee=...`, the summary/export endpoints and the
  `/findings` filter form all narrow the table to one owner.
- **Findings dashboard**: `GET /api/v1/findings/summary` returns `total`,
  `dismissed` and per-severity/status/module/confidence counts for the same
  filters as the listing; `/findings` renders them as clickable chips (a chip
  applies that filter to the table).
- **Audit viewer**: `/audit` (operator/admin) lists the newest audit events
  with action/user filters and a live HMAC-chain verdict; viewers get 403.
  `GET /api/v1/audit` exposes the same entries plus the `verify` object
  (`ok`, `message`, `entries`).
- **Retention**: `sentinelsx admin prune --older-than DAYS [--target PREFIX]
  [--only-dismissed] [--vacuum] [--json]` removes findings last seen before
  the cutoff (falling back to `discovered_at` for legacy rows). It is a dry
  run unless `--yes` is given, and real deletions append a `findings.prune`
  audit event with the count, cutoff, scope and actor.
- **Finding detail view**: `/findings/<id>` shows the full record (evidence,
  remediation, references, CWE, CVSS vector/source, raw module data) plus a
  triage form and the audited triage timeline for that finding. Titles in the
  findings table now link to it, and unknown ids get a proper 404 page.
- **Triage history API**: `GET /api/v1/findings/<id>/history` returns the
  `findings.triage` audit events for one finding, newest first (+ `limit`).
- **Bulk triage API**: `POST /api/v1/findings/triage` takes `{ids, ...}` (up
  to 500) and applies the same status/tag/assignee changes, returning
  `updated` and per-id `errors`; it is operator-only like the single-id route.
- **Finding exports from the console**: `GET /api/v1/findings/export?format=`
  renders the current filters as a CSV, JSONL or SARIF download (attachment
  headers, `include_triaged=0` drops dismissed findings). The findings page
  links csv/jsonl/sarif directly, and `findings --export --format sarif`
  brings the CLI to parity.
- **Findings browser in the console**: `/findings` lists the persisted table
  with severity/status/module/target-prefix/tag filters and newest-first
  paging. Viewers get a read-only table; operators and admins also get an
  inline status control that posts to the triage API (reading the `sx_csrf`
  cookie for the CSRF header).
- **Triage API**: `POST /api/v1/findings/<id>/triage` accepts `status`,
  `add_tags`, `remove_tags`, `assignee` and `clear_assignee`; it validates
  workflow transitions (illegal move = 409), rejects unknown statuses and
  malformed payloads (400), requires operator/admin under `--auth` (403 for
  viewers, CSRF enforced) and returns the updated finding.
- **Audited triage**: every effective triage change - CLI or API - is written
  to the HMAC-chained audit log as `findings.triage` with the actor, finding
  id, old -> new status and tag/assignee deltas. Auditing is best effort and
  never blocks the mutation.
- **Database-backed reports** (`report --from-db`): render JSON/HTML/PDF from
  the persisted findings with `--target/--module/--severity/--status/--tag/
  --limit/--title`, excluding findings an operator dismissed unless
  `--include-triaged`. The report meta records the filters and
  `excluded_triaged`, and each rendered finding carries its `id` and
  `fingerprint` so the report traces back to the table.
- **Job event stream**: `/api/jobs/<id>/stream` (also versioned at
  `/api/v1/jobs/<id>/stream`) is a Server-Sent Events feed that replays
  captured output, emits status changes and ends when the job finishes or the
  follow timeout hits; dashboards no longer need to poll.
- **API pagination**: `/api/v1/findings` accepts `offset` (pages walk newest
  to oldest), returns `total`/`count`/`offset`/`limit` plus an `X-Total-Count`
  header, and pushes status/confidence/tag filters into SQL so `total` is
  accurate. `load_findings` gained `offset` and the same filters;
  `count_findings` does the counting.
- **Findings export and audit verification**: `findings --export PATH
  --format jsonl|csv` writes the current selection (stable CSV columns,
  joined list fields) for spreadsheets and downstream tooling, and `admin
  verify-audit [--log P] [--key-file P] [--json]` proves an audit chain
  (exit 1 plus the offending line when tampered with) including archived
  chains after a key rotation.
- **Schema v5 indexes**: composite indexes on `findings(target, module,
  status)`, `findings(fingerprint, discovered_at)` and `findings(severity,
  status)` for run diffing, triage lookups, metrics and the JSON API; the
  migration is idempotent and also runs on fresh databases.
- **Web console operations**: `/healthz` (liveness/readiness: status, version,
  uptime, database, job counters), `/metrics` (Prometheus text: job
  started/finished/failed/cancelled/running counters, findings by severity and
  status, cache invalidated by the database file so it never serves stale
  counts) and a stable `/api/v1` JSON API (`version`, `findings` with the CLI
  filters plus `limit`, single finding, jobs). `/healthz` and `/metrics` stay
  reachable without a login and expose aggregate state only; the findings API
  follows the auth guard. `JobManager` gained lifetime counters (`stats()`).
- **Layered configuration** (`core/config.py`, `sentinelsx config`): settings
  merge from built-in documented defaults, the installed
  `config/settings.yaml`, the user settings file, a project `sentinelsx.yaml`
  (or `.sentinelsx.yaml`) in the current directory, `SENTINELSX__a__b`
  environment overrides (YAML values, case-insensitive) and an explicit
  `--config PATH` - each layer overrides the previous one, nested tables are
  deep-merged, and every layer is traced in `config sources`. `config check`
  validates types against a schema and reports unknown keys as warnings
  (exit 1 on errors); a malformed file is reported without breaking the run.
  `--config` now merges instead of replacing the defaults, and `web --host/
  --port` fall back to `web.host`/`web.port`.
- **Plugin API v2** (`core/plugins.py`): plugins now declare `api_version`
  (v1 plugins keep loading unchanged; a plugin requiring a newer API is
  refused with a clear error instead of failing mysteriously). New
  `api.add_finding(...)` sink persists canonical findings attributed to
  `plugin:<name>` (capped per emit, never carrying secrets), `api.config` /
  `api.get()` expose a per-plugin `<module>.toml` / `.json` config (a
  malformed config is reported without stopping the plugin), `api.emit()`
  lets a plugin raise framework events, and two events were added
  (`after_password`, `after_defensive`). `after_password` payloads are
  redacted (`<redacted>` for password/token/secret keys) before a plugin sees
  them. `sentinelsx plugins` shows the API version and config keys;
  `--check` is a CI gate (exit 1 when a plugin fails to load).
- **Findings model v2** (schema v4, migrated in place): findings now carry a
  real **CVSS v3.1** score computed from a vector (`core/cvss.py`, verified
  against the FIRST specification examples), the vector itself and its source
  (`computed` / `estimated` / `cve` / `none`), the detector's **confidence**,
  a triage **status** with legal transitions, **tags**, **CWE** ids,
  **references**, **first/last seen** timestamps, an **occurrence counter**
  and an **assignee**. A finding is never given an invented score any more:
  a missing score renders as `-`, and an estimated one is marked as such in
  the HTML/PDF reports.
- **`sentinelsx findings` triage**: `--id UUID` (repeatable) or `--all` with
  the existing filters, plus `--set-status`, `--add-tag`, `--remove-tag`,
  `--assign` and `--unassign`. Illegal transitions are refused per finding
  (`closed -> triaged` ...), exit code 2 for a missing selection or an
  unknown status, 1 when nothing was updated. New filters: `--status`,
  `--confidence`, `--tag`.
- **Per-context CLI output routing**: the console resolves its output sink
  per thread/task (`ContextVar`) instead of swapping the process-global
  `sys.stdout`, so two concurrent web-console jobs can no longer write into
  each other's buffers.
- **Reports speak the canonical finding shape**: the HTML and PDF generators
  now normalise every input dialect (canonical `Finding`, defensive
  `name`/`host`, raw web-module dicts) instead of rendering blank columns for
  canonical findings, and show target, confidence and status.

- **NoSQL injection detection** in the webapp scanner (new
  `modules/web/nosql_scan.py`): MongoDB-style operator injection
  (`$ne`, `$gt`, `$lt`, `$exists`, `$regex`) against query parameters and form
  fields, Mongo/JS error-signature confirmation, **authentication-bypass**
  detection (a rejected request turned into a 200/302 by an operator
  payload) and time-based blind probing via `$where=sleep(5)` with a repeated
  measurement. JSON APIs are covered too: field names are harvested from the
  payload or "field is required" error messages and operator bodies are
  submitted. New finding types `nosql_operator_injection`,
  `nosql_auth_bypass` and `nosql_time_based` with titles, severity floors
  and remediations. `defensive` now flags Mongo operators (`$ne`, `$where`,
  ...) in logs and pasted data.
- **Deeper SQL injection detection** in the webapp scanner: boolean-based
  probing now uses an `AND 1=1` vs `AND 1=2` differential against the baseline
  (no more pure length false positives), a new **time-based blind** technique
  (`SLEEP(5)`, `pg_sleep(5)`, `WAITFOR DELAY '0:0:5'` with a repeated
  measurement, skipped on slow baselines) and **form-level SQLi probing**
  (error/boolean/time) through discovered GET and POST form fields. New
  finding type `sqli_time_based` (critical/confirmed) with a remediation
  entry in the findings map.
- **SentinelStack logo in the web console**: the GUI header badge and the
  login page now show the SentinelStack shield logo (also used as the
  browser tab favicon); the image ships in `sentinelsx/web/static/`.
- **User guide (PDF)**: `docs/SentinelsX_User_Guide.pdf` - a full guide for the
  CLI (every command with its flags and examples), the interactive REPL and the
  web console (login, roles, jobs, listener, sessions), plus the scope/
  engagement security model, a worked engagement walkthrough and a
  troubleshooting chapter. The cover carries the SentinelStack logo and
  "SentinelsX - a SentinelStack product" branding. Regenerate with
  `python docs/generate_user_guide.py`.
- **URL-friendly targets**: `scan --target https://site/` (and `recon`,
  `password brute`, discovery) now accept full URLs - scheme/path are
  stripped to the bare host before scope checks and scanning; an explicit
  URL port (``http://site:8080``) is merged into the port spec. Discovery
  resolves hostname/URL targets to their IPs, so `--discover` works for
  web targets too (ARP gracefully skipped for non-local networks).
  New helpers `parse_target`/`normalize_target` in `core.utils`.

### Fixed

- **WHOIS always failing on some registries**: the `.ng` registry (and other
  registries whose port-43 WHOIS server is down or firewalled) now falls back
  to **RDAP over HTTPS** (IANA bootstrap via `rdap.org`, port 443), trying the
  domain first and then shorter registrable-domain suffixes. Registrar, dates,
  name servers, status and contact emails are parsed from RDAP; the output
  notes the data source, and total failure returns an actionable hint instead
  of a raw socket error. The recon printer now shows name servers, status and
  emails as well.
- Host discovery silently rejected plain hostnames (the hostname fallback
  was unreachable); now a non-CIDR target falls back to a single host and
  gets DNS-resolved, with a hardened ARP probe (a bad entry no longer kills
  the sweep) and a hostname-safe sort of the alive report.
- Duplicate `tcp-ping` entries in the discovery report when several TCP
  ping ports matched the same host.

- **Interactive REPL** (`sentinelsx repl`): a persistent shell over the
  whole CLI - every line is parsed and executed through the normal command
  pipeline (same flags, scope checks and exit codes). Built-ins: `exit`/`quit`,
  `help`, `!cmd` raw shell escape; blank lines and `#` comments ignored;
  per-line errors never kill the session. Non-interactive too: piped stdin
  or one-shot `sentinelsx repl -e '<command>'` (repeatable).
- **Plugin API** (`core/plugins.py`, `sentinelsx plugins`): drop-in Python
  plugins loaded from the bundled `plugins/` directory (override with
  `SENTINELSX_PLUGIN_DIR` or `sentinelsx plugins --dir`). A plugin implements
  `PLUGIN_META` + `setup(api)` and subscribes to framework events
  (`after_scan`/`after_recon`/`after_webapp`, receiving a deep copy of the
  JSON result); handler errors are captured and audited, never breaking the
  host run. Ships `example_note.py` demonstrating the contract. Scan, recon
  and webapp commands now emit their results to the event bus.
- **Topology graph** (`sentinelsx topology`, `modules/reporting/topology.py`):
  builds an attack-surface graph from engagement data (scan hosts/ports,
  traceroute hops, recon inventory, findings) and renders mermaid, graphviz
  DOT or JSON. HTML reports now embed the graph automatically (mermaid CDN,
  severity-coloured finding nodes).
- **Report diff** (`sentinelsx diff --old A.json --new B.json`): compares
  two arbitrary report files at the normalised report level - hosts and
  ports gained/removed/changed, findings added (NEW) / resolved /
  severity-changed (CHANGED), plus per-severity deltas. The original
  run-diff mode (`diff --target`) is unchanged and required only when
  `--old/--new` are absent.

- **DNS security quick checks** (`sentinelsx recon --dns-security`,
  `modules/recon/dns_security.py`): pure-DNS hygiene report - SPF record
  (with multiple-record/permerror detection), DMARC policy lookup
  (`_dmarc` TXT, parsed ``p=`` policy), DNSSEC (DNSKEY presence) and DNSBL
  reputation (A records checked reverse-IP style against Spamhaus ZEN,
  Barracuda, SORBS and blocklist.de; ``127.0.0.0/8`` answers mean *listed*).
  Missing SPF/DMARC and DNSBL listings map to findings (low/medium/high) and
  persist with `--save`.
- **Scan resume tokens** (`sentinelsx scan --resume`): long native scans
  checkpoint progress every *chunk* (default 2000 ports,
  `--chunk-size`); interrupted runs print the token and `--resume <token>`
  (or `--resume latest` for the newest checkpoint of that target) skips
  completed ports. Checkpoints live in `sentinelsx/config/resumes/` and are
  deleted on completion; `--resume` with `--use-nmap` is rejected (nmap runs
  as one process). Banner grabbing/OS fingerprinting are deferred to the end
  of the resumed pass, so results are identical to a single-shot scan.
- **HTTP/SOCKS proxy support**: `--proxy URL` on `webapp`, `recon` and
  `password brute` (plus module plumbing through `core/http_proxy.py`)
  routes all outbound HTTP through one configured proxy. Supported schemes:
  ``http``, ``https``, ``socks5(h)``, ``socks4`` (SOCKS needs PySocks). The
  shared crawl session and every direct ``requests`` call (technology
  detection, subdomain sources, HTTP brute force, exploit engine search)
  pick it up; invalid/malformed proxy URLs fail fast at CLI level.

- **Authenticated web GUI** (`sentinelsx web --auth`): the Flask console can
  now require JWT login (existing `core.auth`/RBAC primitives). Sessions are
  ``HttpOnly`` ``SameSite=Lax`` cookies; mutating requests are CSRF-protected
  (double-submit cookie + ``X-SX-CSRF`` header); roles gate tool dispatch
  (``viewer`` may only run ``password``/``transform``) and interactive
  endpoint mutations (listener/sessions/job cancel need ``operator``) -
  enforced at dispatch and in the request guard. First run bootstraps an
  ``admin`` account (random password printed once, `--admin-password` to
  control it), logins/logouts are audited, the JWT secret is vault-provisioned
  or a local key-file fallback, viewers see a filtered form catalogue, and
  `--tls-cert/--tls-key` serve HTTPS. Without `--auth`, behaviour is unchanged.

- **Signed engagement files** (`sentinelsx scope sign|verify`, `core/engagement.py`):
  a scope YAML can be signed into a tamper-evident engagement - HMAC-SHA256
  (audit-log key) over the scope payload plus operator/issued/lifetime
  metadata, so edits to includes, excludes or expiry are detectable.
  **Hardened mode** (`SENTINELSX_REQUIRE_ENGAGEMENT=1`) makes target-taking
  commands refuse to run without a signed engagement via `--scope` (unsigned
  files rejected; refusals keep the usual exit codes).

- **Offline CVE correlation** (`sentinelsx scan --cve`, `core.cve`): service
  banners and NSE-script outputs/mNmap results are matched against a curated
  offline map (`sentinelsx/data/cve_map.json`, ~11 products / 20 well-known
  CVEs: OpenSSH, nginx, Apache httpd/Tomcat/IIS, vsftpd, ProFTPD, Redis,
  MySQL, SMB, PHP) with version ranges (optional `introduced` and `fixed`
  bounds); unversioned banners never fire. Correlated CVE findings persist
  with the scan and appear in the findings table/CLI.

- **Baseline diffing** (`sentinelsx diff --target`): scan findings are now
  bound to their run (`findings.run_id`, added by the v2->v3 schema
  migration) so the two most recent runs of any target compare by stable
  fingerprint: new findings, resolved findings and unchanged counts, with
  optional pipeline gating (`--fail-on {none,info,low,medium,high,critical}`
  exits 2 when a new finding reaches the threshold).

- **CI gate** (`sentinelsx ci`): maps a saved results JSON of any module to
  canonical findings (module auto-detection with structural fallback),
  prints a summary and exits 1 when findings reach `--fail-on`; `--format
  sarif` writes SARIF 2.1.0 for GitHub/GitLab consumption
  (`core/sarif.py`, rule ids `module/category`, result levels
  error/warning/note, fingerprint partialFingerprints and remediation
  fixes).

- **Engagement scope engine** (`sentinelsx core.scope` + `sentinelsx scope`):
  one YAML scope file (include lists of hosts, CIDRs and `*.domain`
  wildcards, hard `exclude` overrides, optional `project` metadata and
  `expires` date after which everything is refused) enforced opt-in by
  `--scope PATH` on `recon`, `scan` (scan + discover), `webapp` and
  `password brute force`; out-of-scope targets are refused before any
  network activity with a human reason and a distinct exit code. Targets
  may be URLs or `host:port` and are reduced to their host before matching;
  a standalone `sentinelsx scope check --target ... [--json]` validates a
  scope file before a run (exit 2 on refusal) and `sentinelsx scope
  template` writes a starter file. Pure string-based matching - nothing is
  resolved over DNS.

- **Canonical findings spine** (`sentinelsx core.findings` + `core.finding_map`):
  every module's result dialect (network scan, web app testing, defensive
  assessment, recon, password audit) is mapped into one cross-module
  `Finding` record (module, category, severity, CVSS estimate, target, port,
  evidence, remediation, fingerprint) and persisted in a new `findings`
  table (created automatically on existing databases). Network scans write
  findings through the same transaction as their Target/Scan rows;
  `sentinelsx webapp|recon|password|defensive` opt in with a new `--save`
  flag. Secrets are never stored: brute-force findings keep usernames only,
  hash-cracking findings keep hash prefixes only.
- **`sentinelsx findings` CLI**: table and `--summary` views over persisted
  findings with `--severity/--module/--target/--category/--limit/--json`
  filters, severity normalisation shared by every module and zero
  dependencies on the calling module's result shape (mapping failures are
  absorbed, never fatal).

- **Graceful `--use-nmap` fallback**: when the nmap binary is missing,
  `sentinelsx scan --use-nmap ...` no longer hard-fails. The native scanner
  takes over (it already implements timing templates, service probes,
  version detection, OS fingerprinting and traceroute) and the CLI prints
  a warning that the built-in scanner was used; `nmap_fallback` is recorded
  in the run's raw record. nmap-only features (`--aggressive`, `--decoys`)
  still fail cleanly because they cannot be replicated natively.
- **msfvenom-style payload factory without the binary** (`sentinelsx payload`):
  native script payloads - `windows/powershell_reverse_tcp` (PS1),
  `linux/python_reverse_tcp`, `linux/python_bind_tcp`,
  `linux/bash_reverse_tcp` and raw `linux/x64/shell_reverse_tcp` shellcode
  (`.bin`) - layered through bundled encoders `sentinelsx/base64`,
  `sentinelsx/xor` (fresh random key per iteration, embedded rotate-decoder)
  and `sentinelsx/chr`, with `-i N` iterations exactly like
  `msfvenom -e ... -i N`. Non-native payload types/formats (exe, dll, elf,
  apk) delegate to the optional `msfvenom` backend with name validation and
  clean errors when Metasploit is not installed. Every generated file is
  described with size + sha256 and audit-logged; every encoder is verified
  by decode-round-trip tests.
- **Metasploit-style multi-handler** (`sentinelsx handler` +
  process-wide session registry): threaded reverse-shell listener accepting
  multiple concurrent callbacks, lifecycle event stream (opened/closed/
  listening state) consumed by the CLI (blocking run with `--duration`,
  heartsbeats and live `[+]/[-]` session lines) and the new GUI endpoints
  (`GET/POST/DELETE /api/listener`, `/api/sessions`, `/api/session/<id>/run`,
  `/api/session/<id>/close`). Includes bind-payload support
  (`SessionManager.add_by_connect`), per-session bounded transcripts,
  passive peer-death detection (MSG_PEEK health thread), silent-by-default
  accept (no banner that would corrupt script-shell sessions) and a shared
  `get_exploit_manager()` singleton so GUI/CLI jobs see the same sessions.
  The GUI gains a "payload" tab, a "handler" tab plus a live sessions
  interaction panel (start/stop listener, connect to bind shell, list
  sessions, run/commands, close).
- **Background job engine for the web GUI** (`sentinelsx/web/jobs.py`):
  every GUI action can run as a background job instead of blocking the
  browser. `POST /api/jobs` submits a whitelisted command (argv built by
  the same `build_argv` used by `/api/run`, now with fail-fast validation
  of missing required fields), workers execute on a small ThreadPool,
  stdout/stderr stream **live** into the job record, and the GUI polls
  `GET /api/jobs/<id>` displaying output progressively. Queued jobs cancel
  outright; running jobs abort cooperatively at the next output boundary
  (`POST /api/jobs/<id>/cancel`, `cancel_requested` surfaced in every
  snapshot). argparse `SystemExit` codes are captured cleanly; odd jobs
  can't crash the server. 20 new tests (job record, manager execution,
  history caps, Flask endpoints).
- **Native nmap-equivalent features (no binary install required)**: timing
  templates T0-T5 (`--timing`) controlling parallelism/delay/timeout, host
  discovery sweeps (`--discover` with IP/CIDR/hostname targets via TCP-ping,
  ICMP and ARP with graceful privilege degradation), protocol service
  probes in place of default NSE scripts (`--scripts`, http/https/ssh/
  ftp-anon/smtp/redis/mysql/vnc - read-only, single-request, audit-logged),
  and a native TCP traceroute (`--traceroute`, hops rendered identically to
  the nmap backend). Banner grabbing now reads server-first banners before
  probing HTTP, fixing SSH/FTP/SMTP/MySQL greeting detection.
- **nmap binary backend** (`sentinelsx scan --use-nmap`): delegates to the
  installed nmap binary, parses `-oX -` XML output into the native result
  model (ports, services, banners, scripts, traceroute), and exposes
  timing templates (`--timing 0-5`), NSE script scanning (`--scripts`),
  aggressive mode (`--aggressive`), traceroute (`--traceroute`) and decoy
  scans (`--decoys`). Every target/port spec is validated before
  execution; each run is audit-logged. When the nmap binary is absent,
  `--use-nmap` falls back to the native scanner (with a warning) instead
  of failing — only `--aggressive`/`--decoys` require the binary.
- **Web application testing module** (`sentinelsx webapp`): scope-enforced
  crawler (pages, forms, mailto addresses), reflected-XSS and error-based
  SQLi probes, LFI/`/etc/passwd` detection, open-redirect checks, security
  header and cookie-flag audit, dirbuster-style directory enumeration with
  soft-404 filtering, and WAF fingerprinting. All activity flows through the
  tamper-evident audit log; every URL is host-validated and pinned to the
  authorised target (subdomains opt-in only).
- **Local web GUI** (`sentinelsx web`): Flask app with browser forms for recon,
  scan, webapp, exploit, password, transform and defensive commands; runs the CLI
  in-process and renders structured/text output. Binds to 127.0.0.1 only;
  `admin` command intentionally not exposed.
- Windows version resource embedded into the PyInstaller executable
  (`installer/version_info.txt`); optional Authenticode signing step in the
  release workflow (activated by `SIGNING_CERT`/`SIGNING_PASSWORD` secrets).
- Schema versioning for the runtime database (`schema_version` table) with a
  migration runner; v1→v2 migrates plaintext session tokens to SHA-256 digests.
  Session tokens are now stored hashed at rest.
- Root `README.md` and `pyproject.toml` (pip-installable package with a
  `sentinelsx` console entry point).
- Fully pinned transitive dependency lock (`requirements.lock`) used by the
  release workflow.
- Unit tests for the web GUI; coverage gate raised from 30% to 60%.

### Fixed

- mypy type errors in test fixtures and password module return annotations.
- CI mypy step no longer excludes ~20 core modules (exclusion list removed).

### Fixed

- The scope engine treated *any* `expires` date as already expired during
  target checks (`Scope.allows`); only past-due dates now expire.

### Security

- Runtime artifacts (`config/vault.enc`, `config/audit_hmac.key`) are no longer
  bundled into the executable; only `settings.yaml` ships in `config/`.

## [0.1.0] - 2026-08-20

### Added

- Full project rename from StrikeX to SentinelsX (package, CLI, vault magic,
  database, Docker, installers, documentation).
- **Password audit module** (`modules/password`):
  - Offline hash cracking: MD5, SHA-1, SHA-224/256/384/512, bcrypt, with
    algorithm auto-detection and batch (`user:hash`) mode.
  - Online brute force: HTTP Basic, HTTP form-login, SSH (paramiko), TCP.
  - Password generation with leet/case/suffix/year mutations.
  - Bundled SecLists-derived wordlists (10k, 100k, darkweb, 2025, SSH).
- New `sentinelsx password` CLI command (`crack` / `brute` / `lists` / `generate`).
- Polished CLI: ASCII banner, section headers, epilog usage examples, scan
  summary output.
- Standalone packaging via PyInstaller (`sentinelsx.spec`), frozen-aware
  resource/data path helpers (`core.utils.resource_path` / `data_path`).
- Product-level metadata: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`,
  `CHANGELOG.md`, pinned `requirements.lock`, CI workflow (GitHub Actions),
  `.gitignore`.
- **Distribution**: Inno Setup installer (`installer/sentinelsx.iss`) producing
  `SentinelsX-Setup-*.exe`, app icon bundled into the binary, and a GitHub
  release workflow that builds the exe + installer and attaches both to tagged
  releases.

### Fixed

- `crack_hash` no longer raises `KeyError` when a hash is not found.
- `_match_hash` safely returns `False` for unsupported/unknown algorithms.

### Security

- Runtime state (SQLite DB, encrypted vault, HMAC key, audit log) is never
  bundled; it is generated next to the executable on first run.

## [0.0.1] - 2026-08-19

### Added

- Initial StrikeX framework: recon, network scan, exploit, data transformation,
  defensive modules, CLI, encrypted vault, RBAC, tamper-evident audit log,
  reporting, automation, pytest suite.