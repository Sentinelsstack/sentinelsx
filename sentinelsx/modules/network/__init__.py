"""Network scanning facade for SentinelsX (NMAP-like).

The :class:`NetworkScanner` combines the native scanner
(:mod:`sentinelsx.modules.network.native_scanner`) with result normalisation
(:mod:`sentinelsx.modules.network.results_parser`) and persists the outcome to
the database (``targets`` and ``scans`` tables).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ...core.database import Scan, Target, get_session, init_db
from .native_scanner import scan as _raw_scan
from .results_parser import ScanResult, parse, to_dict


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
            init_db()

    def scan(
        self,
        target: str,
        ports: str = "1-1000",
        scan_type: str = "connect",
        timeout: Optional[float] = None,
        version_detect: bool = False,
        os_fingerprint: bool = False,
    ) -> ScanResult:
        """Scan *target* and return a normalised :class:`ScanResult`.

        Accepts the same options as ``native_scanner.scan``. When
        ``persist=True`` the run is recorded in the ``scans`` table.
        """
        raw = _raw_scan(
            target,
            ports=ports,
            scan_type=scan_type,
            timeout=timeout,
            version_detect=version_detect,
            os_fingerprint=os_fingerprint,
        )
        result = parse(raw)
        if self.persist:
            self._persist(result, raw)
        return result

    # -- database helpers ---------------------------------------------------

    def _persist(self, result: ScanResult, raw: Dict[str, Any]) -> None:
        """Create the Target + Scan rows for a finished run."""
        session = get_session()
        try:
            target = (
                session.query(Target).filter_by(host=result.target).first()
                or Target(name=result.target, host=result.target)
            )
            if target.id is None:
                session.add(target)
                session.flush()

            from ...core.utils import now_utc_iso

            scan_row = Scan(
                target_id=target.id,
                scan_type=result.scan_type,
                options="{}",
                status="finished",
                raw_result=_json(raw),
                created_by=None,
            )
            session.add(scan_row)
            session.commit()
        finally:
            session.close()


def _json(value: Any) -> str:
    import json

    return json.dumps(value, default=str)


__all__ = ["NetworkScanner", "ScanResult", "parse", "to_dict"]