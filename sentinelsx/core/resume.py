"""Scan resume tokens (Phase 4).

Long port scans can be interrupted (Ctrl+C, network drop, shell shutdown).
Passing ``--resume`` to ``sentinelsx scan`` checkpoints scan progress after
every completed port chunk (default 2000 ports per checkpoint) into
``data/config/resumes/<token>.json`` so a later run can skip what already
finished.

Usage::

    sentinelsx scan --target 10.0.0.5 --ports 1-65535 --resume latest
    # after an interruption:
    sentinelsx scan --target 10.0.0.5 --ports 1-65535 --resume <token>

``--resume latest`` picks the most recently updated interrupted checkpoint
for that target. Completing all ports deletes the checkpoint file
automatically. Checkpoints exist for the **native** scanner; passing
``--resume`` together with ``--use-nmap`` fails fast (nmap runs as one
process and cannot be checkpointed).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .utils import data_path, parse_port_spec


@dataclass
class ResumeState:
    """Persisted progress for one interrupted/resumable scan."""

    token: str
    target: str
    ports: str
    scan_type: str
    completed: list[int] = field(default_factory=list)
    started_at: str = ""
    updated_at: str = ""
    chunk_size: int = 2000

    # -- helpers ------------------------------------------------------------

    @property
    def progress(self) -> tuple[int, int]:
        """(completed, total) port counts."""
        try:
            total = len(parse_port_spec(self.ports))
        except ValueError:
            total = -1
        return len(self.completed), total


def _store_dir() -> Path:
    path = data_path("config", "resumes")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _file(token: str) -> Path:
    return _store_dir() / f"{token}.json"


def start(
    target: str,
    ports: str,
    scan_type: str,
    chunk_size: int = 2000,
) -> ResumeState:
    """Create a fresh checkpoint file for a scan about to run."""
    from .utils import validate_host

    host = validate_host(target)
    state = ResumeState(
        token=uuid.uuid4().hex[:12],
        target=host.lower(),
        ports=ports,
        scan_type=(scan_type or "connect").lower(),
        chunk_size=int(chunk_size),
        started_at=_now(),
        updated_at=_now(),
    )
    save(state)
    return state


def save(state: ResumeState) -> None:
    """Write the state file atomically-ish (temp name + rename)."""
    state.updated_at = _now()
    final = _file(state.token)
    tmp = final.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")
    tmp.replace(final)


def load(token: str) -> ResumeState:
    """Load a checkpoint; raises ``FileNotFoundError`` when unknown."""
    path = _file(token)
    data = json.loads(path.read_text(encoding="utf-8"))
    return ResumeState(**data)


def delete(state: ResumeState) -> bool:
    """Remove a finished checkpoint. Returns ``True`` if a file was removed."""
    try:
        _file(state.token).unlink(missing_ok=True)
        return True
    except OSError:
        return False


def find_latest(target: str) -> str | None:
    """Return the newest checkpoint token for *target* (case-insensitive)."""
    host = str(target).strip().lower()
    best: tuple[float, str] | None = None
    for path in _store_dir().glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if str(data.get("target", "")).lower() != host:
            continue
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if best is None or mtime > best[0]:
            best = (mtime, str(data.get("token")))
    return best[1] if best else None


def next_chunk(
    state: ResumeState,
    completed: set[int],
    chunk_size: int | None = None,
) -> list[tuple[int, ...]]:
    """Split the remaining (not-yet-completed) ports into chunks.

    Args:
        state: The checkpoint (its ``ports`` spec defines the universe).
        completed: Ports already scanned against this target.
        chunk_size: Chunk size override (falls back to the state's).

    Returns:
        A list of port tuples, in ascending order.
    """
    size = int(chunk_size or state.chunk_size or 2000)
    if size <= 0:
        size = 2000
    remaining = sorted(p for p in parse_port_spec(state.ports) if p not in completed)
    return [tuple(remaining[i : i + size]) for i in range(0, len(remaining), size)]


def chunk_ports(ports: str | list[int] | set[int], size: int) -> list[tuple[int, ...]]:
    """Split an arbitrary port spec/list into ascending chunks of *size*."""
    ports_list = (
        sorted(ports) if isinstance(ports, (list, set)) else list(parse_port_spec(ports))
    )
    return [tuple(ports_list[i : i + int(size)]) for i in range(0, len(ports_list), int(size))] if size > 0 else []


def list_tokens() -> list[dict]:
    """All stored checkpoints (newest first) - for the CLI resolver."""
    entries: list[dict] = []
    for path in _store_dir().glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        entries.append(data)
    entries.sort(key=lambda e: str(e.get("updated_at", "")), reverse=True)
    return entries


def clear_all() -> int:
    """Delete every checkpoint file (housekeeping). Returns removed count."""
    count = 0
    for path in _store_dir().glob("*.json"):
        try:
            path.unlink()
            count += 1
        except OSError:
            continue
    return count


__all__ = [
    "ResumeState",
    "chunk_ports",
    "clear_all",
    "delete",
    "find_latest",
    "list_tokens",
    "load",
    "next_chunk",
    "save",
    "start",
]
