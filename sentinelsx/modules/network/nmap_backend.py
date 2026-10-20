"""Nmap binary backend for the network scanner module.

Delegates to the ``nmap`` binary when available and parses its XML output
(``-oX -``) into the same raw-dict shape produced by
:mod:`sentinelsx.modules.network.native_scanner`, so result normalisation
(:mod:`.results_parser`), persistence and reporting keep working unchanged.

Advanced options surface nmap's real capabilities: timing templates,
NSE script scanning, aggressive probing, traceroute and decoys.

The nmap binary is optional; the native scanner covers the basic four
techniques without it::

    nmap not installed?  sentinelsx scan --target 10.0.0.5 --scan-type syn
    nmap installed?      sentinelsx scan --target 10.0.0.5 --use-nmap -T4 --script vuln
"""

from __future__ import annotations

import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any

from ...core.audit import log_event
from ...core.utils import parse_port_spec, validate_host
from .native_scanner import _SERVICE_HINTS

#: Maximum wall-clock seconds for one nmap run.
DEFAULT_TIMEOUT = 900.0

#: Native scan-type -> nmap flag mapping.
_SCAN_TYPE_FLAGS = {"connect": "-sT", "syn": "-sS", "ack": "-sA", "udp": "-sU"}


def nmap_available() -> bool:
    """Return ``True`` when the nmap binary is on ``PATH``."""
    return shutil.which("nmap") is not None


def nmap_scan(
    target: str,
    ports: str = "1-1000",
    scan_type: str = "connect",
    version_detect: bool = False,
    os_fingerprint: bool = False,
    timing: int | None = None,
    scripts: str | None = None,
    aggressive: bool = False,
    traceroute: bool = False,
    decoys: str | None = None,
    run_timeout: float = DEFAULT_TIMEOUT,
    extra_args: list[str] | None = None,
) -> dict:
    """Scan *target* with the nmap binary and return the raw result dict.

    Args:
        target: IP address or hostname (validated).
        ports: Port specification understood by nmap (validated with
            :func:`sentinelsx.core.utils.parse_port_spec` first).
        scan_type: One of ``connect``, ``syn``, ``ack``, ``udp``
            (mapped to ``-sT/-sS/-sA/-sU``).
        version_detect: Service/version detection (``-sV``).
        os_fingerprint: OS detection (``-O``; needs privileges).
        timing: Timing template 0-5 (``-T0`` .. ``-T5``).
        scripts: NSE script/category list (``--script vuln,safe``).
        aggressive: Aggressive mode (``-A``).
        traceroute: Trace the hop path to each host (``--traceroute``).
        decoys: Comma-separated decoy addresses or ``ME``
            (``-D ME,10.0.0.7``).
        run_timeout: Overall subprocess timeout in seconds.
        extra_args: Additional raw nmap arguments appended verbatim.

    Returns:
        The same raw-dict shape as ``native_scanner.scan`` plus
        ``backend="nmap"``, ``scripts`` and optional ``traceroute``.

    Raises:
        RuntimeError: If nmap is not installed or exits non-zero.
        ValueError: If the target, port spec or timing is invalid.
    """
    host = validate_host(target)
    port_set = parse_port_spec(ports)  # validation only, spec passed verbatim

    scan_flag = _SCAN_TYPE_FLAGS.get((scan_type or "").strip().lower())
    if scan_flag is None:
        raise ValueError(
            f"invalid scan type {scan_type!r} (choose connect, syn, ack, udp)"
        )

    binary = shutil.which("nmap")
    if binary is None:
        raise RuntimeError(
            "the nmap binary is required for --use-nmap but was not found on "
            "PATH (install it, or drop --use-nmap to use the built-in scanner)"
        )

    argv: list[str] = [binary, "-oX", "-", scan_flag]
    if version_detect:
        argv.append("-sV")
    if os_fingerprint:
        argv.append("-O")
    if timing is not None:
        if not 0 <= int(timing) <= 5:
            raise ValueError("timing template must be 0-5")
        argv.append(f"-T{int(timing)}")
    if aggressive:
        argv.append("-A")
    if scripts:
        argv += ["--script", str(scripts)]
    if traceroute:
        argv.append("--traceroute")
    if decoys:
        argv += ["-D", _validate_decoys(decoys)]
    if extra_args:
        argv += list(extra_args)
    argv += ["-p", ports, host]

    log_event("operator", "scan.nmap", f"target={host} argv={' '.join(argv[1:])}")

    started = time.time()
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=run_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"nmap timed out after {run_timeout}s") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[:300]
        raise RuntimeError(f"nmap exited with code {result.returncode}: {detail}")

    raw = parse_nmap_xml(
        result.stdout, target=host, scan_type=scan_flag.lstrip("-s") or "connect"
    )
    raw.update(
        {
            "backend": "nmap",
            "nmap_args": (
                result.stderr.splitlines()[0][:200] if result.stderr else "nmap"
            ),
            "duration": round(time.time() - started, 3),
            "ports_criteria": len(port_set),
        }
    )
    return raw


def _validate_decoys(decoys: str) -> str:
    """Validate a comma-separated decoy list (allow ``ME`` as a alias)."""
    parts = [part.strip() for part in str(decoys).split(",") if part.strip()]
    if not parts:
        raise ValueError("empty decoy list")
    for part in parts:
        if part.upper() == "ME":
            continue
        validate_host(part)
    return ",".join(parts)


def parse_nmap_xml(xml_text: str, target: str = "", scan_type: str = "-") -> dict:
    """Parse *xml_text* (``nmap -oX -``) into the raw result dict shape.

    The output stays compatible with
    :func:`sentinelsx.modules.network.results_parser.parse`: one primary
    ``ports`` list (first up host) plus per-port NSE ``scripts`` and
    ``traceroute`` hops when present.
    """
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        raise RuntimeError(f"cannot parse nmap XML output: {exc}") from None

    all_scripts: list[dict[str, Any]] = []
    hosts_out: list[dict[str, Any]] = []
    primary_ports: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        address = target
        hostname = ""
        addr_el = host_el.find("address")
        if addr_el is not None and addr_el.get("addr"):
            address = addr_el.get("addr", "")
        name_el = host_el.find("hostnames/hostname")
        if name_el is not None:
            hostname = name_el.get("name", "")

        status = host_el.find("status")
        host_up = status is None or status.get("state") == "up"
        ports_el = host_el.find("ports")

        host_ports: list[dict[str, Any]] = []
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_no = int(port_el.get("portid", "0"))
                state_el = port_el.find("state")
                state = (
                    state_el.get("state") if state_el is not None else ""
                ) or "unknown"
                service, banner = _service_from(port_el.find("service"), port_no)
                entry = {
                    "port": port_no,
                    "state": state,
                    "service": service,
                    "banner": banner,
                }
                host_ports.append(entry)
                for script_el in port_el.findall("script"):
                    all_scripts.append(
                        {
                            "port": port_no,
                            "id": script_el.get("id", ""),
                            "output": (script_el.get("output", "") or "")[:1000],
                        }
                    )

        os_guess, os_confidence = _os_from(host_el.find("os"))
        trace = _trace_from(host_el.find("trace"))
        host_dict: dict[str, Any] = {
            "address": address,
            "hostname": hostname,
            "up": host_up,
            "ports": host_ports,
            "os": (
                {"guess": os_guess, "confidence": os_confidence} if os_guess else None
            ),
            "traceroute": trace,
        }
        hosts_out.append(host_dict)

        if not primary_ports and host_up:
            primary_ports = host_ports

    runstats = root.find("runstats/finished")
    return {
        "target": target,
        "scan_type": scan_type.lstrip("-"),
        "ports": primary_ports,
        "hosts": hosts_out,
        "scripts": all_scripts,
        "os": next((h["os"] for h in hosts_out if h["os"]), None),
        "traceroute": next(
            (h.get("traceroute") or [] for h in hosts_out if h.get("traceroute")), []
        ),
        "started_at": None,
        "finished_at": None,
        "elapsed": (
            float(runstats.get("elapsed", "0") or 0) if runstats is not None else None
        ),
    }


def _service_from(service_el: ET.Element | None, port_no: int) -> tuple[str, str]:
    """Build ``(service, banner)`` from a ``<service>`` element."""
    service = ""
    banner = ""
    if service_el is not None:
        service = service_el.get("name", "") or ""
        product = service_el.get("product", "") or ""
        version = service_el.get("version", "") or ""
        banner = " ".join(part for part in (product, version) if part)[:512]
    if not service:
        service = _SERVICE_HINTS.get(port_no, "")
    return service, banner


def _os_from(os_el: ET.Element | None) -> tuple[str | None, float]:
    """Extract the most confident ``<osmatch>`` from an ``<os>`` element."""
    if os_el is None:
        return None, 0.0
    best_name, best_acc = None, -1.0
    for match in os_el.findall("osmatch"):
        try:
            accuracy = float(match.get("accuracy", "0"))
        except ValueError:
            continue
        if accuracy > best_acc:
            best_name, best_acc = match.get("name"), accuracy
    if best_name is None:
        return None, 0.0
    return best_name, min(best_acc / 100.0, 1.0)


def _trace_from(trace_el: ET.Element | None) -> list[dict[str, Any]]:
    """Extract traceroute hops from a ``<trace>`` element."""
    if trace_el is None:
        return []
    hops: list[dict[str, Any]] = []
    for hop in trace_el.findall("hop"):
        try:
            rtt = float(hop.get("rtt", "")) if hop.get("rtt") else None
        except ValueError:
            rtt = None
        hops.append(
            {
                "ttl": int(hop.get("ttl", "0") or 0),
                "ipaddr": hop.get("ipaddr", ""),
                "rtt": rtt,
                "host": hop.get("host", ""),
            }
        )
    return hops


__all__ = ["DEFAULT_TIMEOUT", "nmap_available", "nmap_scan", "parse_nmap_xml"]
