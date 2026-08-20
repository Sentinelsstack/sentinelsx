# Contributing to SentinelsX

Thanks for considering a contribution. SentinelsX is a security research and
assessment framework; please keep responsible use in mind.

## Getting started

```bash
git clone <your-fork>
cd SentinelsX
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt                # if present
python -m pytest sentinelsx/tests/ -v
```

## Development workflow

1. Fork the repo and create a feature branch (`git checkout -b feat/name`).
2. Make focused changes. Follow the existing style: type hints everywhere,
   `from __future__ import annotations`, module docstrings, no unnecessary
   comments.
3. Add or update tests under `sentinelsx/tests/`. Every new module needs a
   matching `test_*.py`.
4. Run the full suite and make sure it passes:
   `python -m pytest sentinelsx/tests/ -q`.
5. Run `python -m compileall -q cli core modules` to catch syntax issues.
6. Commit with a clear message and open a pull request.

## Adding a module

- Create `sentinelsx/modules/<name>/` with an `__init__.py` facade.
- Expose a manager class that wraps the sub-modules (mirror `DefensiveManager`).
- Wire any CLI surface into `sentinelsx/cli/commands/` and register it in
  `sentinelsx/cli/commands/__init__.py`.
- If it bundles data (e.g. wordlists), add it under `sentinelsx/data/` and
  reference it through `sentinelsx.core.utils.resource_path`.

## License

By contributing you agree that your work is licensed under the MIT License
(see `LICENSE`).