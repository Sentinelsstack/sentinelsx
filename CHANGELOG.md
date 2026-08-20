# Changelog

All notable changes to SentinelsX are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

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