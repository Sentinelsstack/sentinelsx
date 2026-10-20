"""Offline banner -> CVE correlation (Phase 2).

Users extend :data:`sentinelsx/data/cve_map.json`: curated detection patterns
for the services our native probes actually banner-grab, each with the known
CVEs for vulnerable version ranges. Correlation is deliberately conservative
and fully offline - a future update importer (NVD/nuclei feeds) can extend
the same file.

Dialect note: only scripts/banners that we captured at scan time are
correlated (see :func:`correlate_scan`); recon technology detection is
correlated by :func:`correlate_tech`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .findings import Finding
from .utils import resource_path

#: Bundled curated map.
CVE_MAP = resource_path("data", "cve_map.json")

#: Detector regexes compiled once (invalid patterns are skipped).
_PATTERNS: list[dict[str, Any]] | None = None


@dataclass
class CveHit:
    """One correlated vulnerability against a specific product/version."""

    cve_id: str
    product: str
    version: str | None
    severity: str
    cvss: float
    summary: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "cve": self.cve_id,
            "product": self.product,
            "version": self.version,
            "severity": self.severity,
            "cvss": self.cvss,
            "summary": self.summary,
        }


def _version_tuple(version: str | None) -> tuple[int, ...]:
    """Compare version strings by their numeric components ('7.2p2': eval).
    Non-numeric suffixes are ignored; unknown versions sort highest."""
    if not version:
        return (10**9,)
    parts: list[int] = []
    for chunk in re.split(r"[._\-+~]", version):
        digits = re.match(r"(\d+)", chunk)
        if not digits:
            break
        parts.append(int(digits.group(1)))
    return tuple(parts) if parts else (10**9,)


def _load_map() -> list[dict[str, Any]]:
    """Read the bundled map (missing file degrades to 'no patterns')."""
    global _PATTERNS
    if _PATTERNS is not None:
        return _PATTERNS
    try:
        with CVE_MAP.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        _PATTERNS = [
            entry
            for entry in data.get("patterns", [])
            if entry.get("match")
            and entry.get("cves")
        ]
    except (OSError, json.JSONDecodeError):
        _PATTERNS = []
    return _PATTERNS


#: test hook to reset the cache after swapping the map file
def _reset_cache() -> None:
    global _PATTERNS
    _PATTERNS = None
    correlate_banner.cache_clear()


def _map_with_compiled() -> list[tuple[re.Pattern[str] | None, dict[str, Any]]]:
    return [(re.compile(p["match"], re.IGNORECASE), p) for p in _load_map()]


@lru_cache(maxsize=512)
def correlate_banner(banner: str) -> tuple[CveHit, ...]:
    """Match a single banner line against the bundled CVE map."""
    hits: list[CveHit] = []
    if not banner:
        return ()
    for regex, pattern in _map_with_compiled():
        if regex is None:
            continue
        match = regex.search(banner)
        if not match:
            continue
        product = pattern.get("product") or match.group(0)
        version: str | None = None
        if getattr(regex, "groupindex", None) and "version" in regex.groupindex:
            version = match.group("version")
        for cve in pattern["cves"]:
            fixed = cve.get("fixed", "")
            introduced = cve.get("introduced", "")
            if introduced and _version_tuple(version) < _version_tuple(introduced):
                continue  # was not in this code yet
            if fixed and _version_tuple(version) > _version_tuple(fixed):
                continue  # patched in this banner's version
            hits.append(
                CveHit(
                    cve_id=cve["id"],
                    product=str(product),
                    version=version,
                    severity=str(cve.get("severity", "medium")),
                    cvss=float(cve.get("cvss", 0.0)),
                    summary=str(cve.get("summary", "")),
                )
            )
    return tuple(hits)


def correlate_scan(raw: dict[str, Any]) -> list[Finding]:
    """Correlate every banner/service-script output of a scan result.

    Accepts the raw native dict or the nmap backend dict (same shapes as
    :func:`sentinelsx.core.finding_map.from_scan`).
    """
    findings: list[Finding] = []
    target = str(raw.get("target", ""))
    corpus: list[tuple[str, int | None, str]] = []

    def _ports(host: str, entries: Any) -> None:
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            if entry.get("state") not in ("open", "unfiltered", "open|filtered"):
                continue
            banner = entry.get("banner")
            if banner:
                corpus.append((str(banner), entry.get("port"), host))
            for script in raw.get("scripts") or []:
                if not isinstance(script, dict):
                    continue
                if script.get("port") == entry.get("port") and script.get("output"):
                    corpus.append(
                        (str(script["output"]), entry.get("port"), host)
                    )

    hosts = raw.get("hosts")
    if isinstance(hosts, list) and hosts:
        for host in hosts:
            _ports(str(host.get("address") or target), host.get("ports"))
    else:
        _ports(target, raw.get("ports"))

    for text, port, host in corpus:
        for hit in correlate_banner(text):
            findings.append(
                Finding(
                    module="scan",
                    category="cve",
                    title=(
                        f"{hit.cve_id}: {hit.product}"
                        + (f" {hit.version}" if hit.version else " (unversioned)")
                    ),
                    severity=hit.severity,
                    target=host,
                    port=port if isinstance(port, int) else None,
                    cvss=hit.cvss,
                    evidence=text[:512],
                    remediation=f"Verify and upgrade {hit.product}; see {hit.cve_id}.",
                    raw={**hit.as_dict(), "banner_excerpt": text[:512]},
                )
            )
    return findings


def correlate_tech(detect: dict[str, Any]) -> list[Finding]:
    """Correlate recon technology detection results."""
    findings: list[Finding] = []
    url = str(detect.get("url", ""))
    host = str(detect.get("host", url))
    for item in detect.get("technologies") or []:
        name = str(item.get("name", ""))
        version = str(item.get("version", "")) if item.get("version") else None
        if not name:
            continue
        # reuse the banner correlator with a synthetic banner
        for hit in correlate_banner(f"{name}/{version or ''}"):
            findings.append(
                Finding(
                    module="recon",
                    category="cve",
                    title=f"{hit.cve_id}: {hit.product}"
                    + (f" {hit.version}" if hit.version else " (unversioned)"),
                    severity=hit.severity,
                    target=url or host,
                    cvss=hit.cvss,
                    evidence=f"technology detection: {name} {version or ''}".strip(),
                    remediation=f"Verify and upgrade {hit.product}; see {hit.cve_id}.",
                    raw=hit.as_dict(),
                )
            )
    return findings


__all__ = [
    "CVE_MAP",
    "CveHit",
    "correlate_banner",
    "correlate_scan",
    "correlate_tech",
]
