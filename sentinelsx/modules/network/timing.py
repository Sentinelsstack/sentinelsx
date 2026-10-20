"""Timing templates for scanning (nmap T0-T5 style, native).

Maps an integer template (``0``..``5``) to parallelism, inter-probe delay
and per-probe timeout so scans can range from paranoid to insane without
an external binary. The template is applied uniformly by the native
scanner, host discovery and (optionally) transport backends.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Validate-and-ignore guide: config values beat template defaults when set.
_TEMPLATES: dict[int, "TimingProfile"] = {}


@dataclass(frozen=True)
class TimingProfile:
    """Concurrency/delay/timeout settings for one timing template."""

    template: int
    label: str
    max_workers: int
    probe_delay: float
    timeout: float

    @property
    def name(self) -> str:
        """``T<n>`` style name (nmap-compatible)."""
        return f"T{self.template}"


#: The five canonical templates (nmap-compatible behaviour).
PROFILES: dict[int, TimingProfile] = {
    0: TimingProfile(0, "paranoid", max_workers=1, probe_delay=0.4, timeout=5.0),
    1: TimingProfile(1, "sneaky", max_workers=2, probe_delay=0.25, timeout=4.0),
    2: TimingProfile(2, "polite", max_workers=10, probe_delay=0.05, timeout=3.0),
    3: TimingProfile(3, "normal", max_workers=100, probe_delay=0.0, timeout=1.0),
    4: TimingProfile(4, "aggressive", max_workers=300, probe_delay=0.0, timeout=0.6),
    5: TimingProfile(5, "insane", max_workers=500, probe_delay=0.0, timeout=0.3),
}

#: Default template when none is requested.
DEFAULT_TEMPLATE = 3


def get_timing(template: int | None) -> TimingProfile:
    """Resolve *template* (``0``..``5``) to a :class:`TimingProfile`.

    ``None`` resolves to the default (:data:`DEFAULT_TEMPLATE` = T3).

    Raises:
        ValueError: If *template* is outside 0-5.
    """
    if template is None:
        return PROFILES[DEFAULT_TEMPLATE]
    template = int(template)
    if template not in PROFILES:
        raise ValueError(f"timing template must be 0-5 (got {template})")
    return PROFILES[template]


__all__ = ["DEFAULT_TEMPLATE", "PROFILES", "TimingProfile", "get_timing"]
