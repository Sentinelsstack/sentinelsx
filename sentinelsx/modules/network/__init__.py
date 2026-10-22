"""Network scanning facade for SentinelsX (NMAP-like).

The :class:`NetworkScanner` combines the native scanner
(:mod:`sentinelsx.modules.network.native_scanner`) with result normalisation
(:mod:`sentinelsx.modules.network.results_parser`) and persists the outcome to
the database (``targets`` and ``scans`` tables).
"""

from __future__ import annotations

import time
from typing import Any

from ...core.database import Scan, Target, _utcnow, get_session, init_db
from ...core.finding_map import results_to_findings
from ...core.runs import parse_timestamp
from .native_scanner import _fingerprint_os, _grab_banner, _infer_services
from .native_scanner import scan as _raw_scan
from .results_parser import ScanResult, parse, to_dict
from .service_probes import run_probes
from .timing import get_timing
from .traceroute import traceroute as _traceroute


class NetworkScanner:
    """Runs scans and stores them in the database.

    Example::

        scanner = NetworkScanner()
        result = scanner.scan("127.0.0.1", ports="22,80,443", scan_type="connect")
        print(result.as_dict())
    """

    def __init__(self, persist: bool = True) -> None:
        self.persist = persist
        if persist:
            from ...core import database as _database

            if _database.SessionLocal is None:
                init_db()  # first inline user in this process only (do not re-seed)

    def scan(
        self,
        target: str,
        ports: str = "1-1000",
        scan_type: str = "connect",
        timeout: float | None = None,
        version_detect: bool = False,
        os_fingerprint: bool = False,
        use_nmap: bool = False,
        timing: int | None = None,
        scripts: str | None = None,
        aggressive: bool = False,
        traceroute: bool = False,
        decoys: str | None = None,
        resume: str | None = None,
        chunk_size: int = 2000,
    ) -> ScanResult:
        """Scan *target* and return a normalised :class:`ScanResult`.

        Args:
            target: IP address or hostname.
            ports: Port specification (``"1-1000"``, ``"22,80,443"``).
            scan_type: ``connect``, ``syn``, ``ack`` or ``udp``.
            timeout: Per-probe timeout in seconds (native scanner only).
            version_detect: Banner grab / nmap ``-sV``.
            os_fingerprint: Heuristic OS guess / nmap ``-O``.
            use_nmap: Delegate to the nmap binary (requires it installed).
            timing: Timing template 0-5 (works with the native scanner
                **and** the nmap backend).
            scripts: NSE script/category list (nmap) or native service
                probes such as ``http,ssh,redis`` (see
                :mod:`.service_probes`).
            aggressive: nmap ``-A`` aggressive mode (nmap backend only).
            traceroute: Hop-path trace - native (scapy) when the nmap
                binary is not used.
            decoys: nmap ``-D`` decoy list or ``ME`` (nmap backend only).
            resume: Resume a previous run: a checkpoint token or ``"latest"``
                (see :mod:`sentinelsx.core.resume`). Only the native scanner
                supports this; passes are checkpointed in *chunk_size* port
                chunks so interrupted scans skip finished work.
            chunk_size: Ports per checkpoint when resuming.

        When ``persist=True`` the run is recorded in the ``scans`` table.
        """
        fallback_requested = False
        raw: dict[str, Any] | None = None
        if use_nmap:
            if resume:
                raise ValueError(
                    "scan resume checkpoints are supported by the built-in "
                    "scanner only - drop --use-nmap/--resume"
                )
            from .nmap_backend import nmap_available, nmap_scan  # lazy import

            if nmap_available():
                raw = nmap_scan(
                    target,
                    ports=ports,
                    scan_type=scan_type,
                    version_detect=version_detect,
                    os_fingerprint=os_fingerprint,
                    timing=timing,
                    scripts=scripts,
                    aggressive=aggressive,
                    traceroute=traceroute,
                    decoys=decoys,
                )
            else:
                if aggressive or decoys:
                    raise RuntimeError(
                        "the nmap binary is required for --use-nmap with "
                        "--aggressive/--decoys but was not found on PATH; "
                        "drop those flags to use the built-in scanner"
                    )
                # Graceful degradation: the native scanner supports timing
                # templates, service probes, version detection, OS
                # fingerprinting and traceroute on its own, so a missing
                # nmap binary should not hard-fail the run.
                fallback_requested = True

        if raw is None:
            if resume:
                raw = self._scan_resumed(
                    target,
                    ports=ports,
                    scan_type=scan_type,
                    timeout=timeout,
                    version_detect=version_detect,
                    os_fingerprint=os_fingerprint,
                    timing=timing,
                    resume=resume,
                    chunk_size=chunk_size,
                )
            else:
                raw = _raw_scan(
                    target,
                    ports=ports,
                    scan_type=scan_type,
                    timeout=timeout,
                    version_detect=version_detect,
                    os_fingerprint=os_fingerprint,
                    timing=timing,
                )
            if version_detect or scripts:
                # Enrich open ports with protocol-aware probe output
                # (identical shape to nmap NSE script results).
                raw["scripts"] = run_probes(
                    target,
                    [p for p in raw["ports"] if p["state"] in ("open", "unfiltered")],
                    selected=scripts or "default",
                )
            if traceroute:
                raw["traceroute"] = _traceroute(target)["hops"]
            if fallback_requested:
                raw["nmap_fallback"] = True

        result = parse(raw)
        if self.persist:
            self._persist(result, raw)
        return result

    # -- resume support ------------------------------------------------------

    def _scan_resumed(
        self,
        target: str,
        ports: str,
        scan_type: str,
        timeout: float | None,
        version_detect: bool,
        os_fingerprint: bool,
        timing: int | None,
        resume: str,
        chunk_size: int,
    ) -> dict[str, Any]:
        """Checkpointed scan: chunks of ports with progress after each.

        See :mod:`sentinelsx.core.resume`. The checkpoint is deleted once every
        port of the spec is covered. Interrupting between chunks keeps the
        progress file (and Ctrl+C inside a chunk simply repeats that chunk).
        """
        from ...core.resume import ResumeState, delete, find_latest, load, next_chunk, save

        if resume == "latest":
            token = find_latest(target)
            if token is None:
                raise ValueError(
                    f"no interrupted scan checkpoint for target {target!r} - "
                    "start a resumable scan with --resume (any new token)"
                )
            state: ResumeState = load(token)
        else:
            state = load(resume)

        if state.target != str(target).strip().lower():
            raise ValueError(
                f"checkpoint {state.token} is for target {state.target!r}, not {target!r}"
            )
        from ...core.utils import parse_port_spec

        if set(parse_port_spec(state.ports)) != set(parse_port_spec(ports)):
            raise ValueError(
                f"checkpoint {state.token} was started for ports {state.ports!r}; "
                f"pass the same --ports or start a new scan"
            )
        scan_type = (scan_type or "connect").lower()

        completed = set(state.completed)
        started = time.time()
        raw: dict[str, Any] = {"target": state.target, "scan_type": scan_type, "ports": []}
        chunks = next_chunk(state, completed, chunk_size=state.chunk_size or chunk_size)
        profile = get_timing(timing)

        for chunk in chunks:
            part = _raw_scan(
                target,
                ports=",".join(str(p) for p in chunk),
                scan_type=scan_type,
                timeout=timeout,
                version_detect=False,  # deferred: banner grabbing is serial
                os_fingerprint=False,  # deferred: one SYN probe is enough
                timing=timing,
            )
            raw["ports"].extend(part["ports"])
            scanned = {d["port"] for d in part["ports"]}
            completed.update(p for p in chunk if p in scanned)
            state.completed = sorted(completed)
            save(state)

        # deferred banner grabbing for open ports (serial, cheap on opens)
        if version_detect:
            for entry in raw["ports"]:
                if entry["state"] in ("open", "unfiltered") and entry["banner"] == "":
                    entry["banner"] = _grab_banner(state.target, entry["port"], timeout or profile.timeout)
            _infer_services(raw["ports"])

        if os_fingerprint and any(
            p["state"] in ("open", "unfiltered") for p in raw["ports"]
        ):
            raw["os"] = _fingerprint_os(state.target, timeout or profile.timeout)

        import datetime

        raw["started_at"] = state.started_at
        raw["finished_at"] = datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat()
        raw["duration"] = round(time.time() - started, 3)
        raw["timing"] = profile.name
        raw["resumed"] = {
            "token": state.token,
            "total_ports": len(parse_port_spec(state.ports)),
            "freshly_scanned": len(raw["ports"]),
        }

        delete(state)  # scan finished: the checkpoint is done
        return raw

    def discover(
        self,
        target: str,
        methods: tuple[str, ...] = ("tcp", "icmp", "arp"),
        timing: int | None = None,
    ) -> dict[str, Any]:
        """Host-discovery sweep over *target* (IP, CIDR or hostname).

        Delegates to :func:`.discovery.discover`. Results are not persisted
        (they are a report, not a port scan).
        """
        from .discovery import discover

        return discover(target, methods=methods, timing=timing)

    # -- database helpers ---------------------------------------------------

    def _persist(self, result: ScanResult, raw: dict[str, Any]) -> None:
        """Create the Target + Scan rows for a finished run.

        Findings are persisted in a **second** transaction bound to the scan
        row id, so a mapping regression can never lose the scan row itself.
        """
        session = get_session()
        try:
            target = session.query(Target).filter_by(
                host=result.target
            ).first() or Target(name=result.target, host=result.target)
            if target.id is None:
                session.add(target)
                session.flush()

            options: dict[str, Any] = {"scan_type": result.scan_type}
            for key in ("timing", "version_detect", "os_fingerprint"):
                if raw.get(key) is not None:
                    options[key] = raw[key]
            scan_row = Scan(
                target_id=target.id,
                module="scan",
                target=result.target,
                scan_type=result.scan_type,
                options=_json(options),
                status="finished",
                started_at=parse_timestamp(raw.get("started_at")) or _utcnow(),
                finished_at=parse_timestamp(raw.get("finished_at")) or _utcnow(),
                raw_result=_json(raw),
                created_by=None,
            )
            session.add(scan_row)
            session.commit()
            run_id = int(scan_row.id)

            from ...core.database import FindingRecord

            try:
                for finding in results_to_findings("scan", raw):
                    session.add(FindingRecord.from_finding(finding, run_id))
                session.commit()
            except Exception:  # noqa: BLE001 - findings are best effort
                session.rollback()  # scan row is already committed
        finally:
            session.close()


def _json(value: Any) -> str:
    import json

    return json.dumps(value, default=str)


__all__ = [
    "NetworkScanner",
    "ScanResult",
    "parse",
    "to_dict",
    "run_probes",
    "get_timing",
]
