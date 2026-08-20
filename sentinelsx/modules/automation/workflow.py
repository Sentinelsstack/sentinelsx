"""Workflow automation for SentinelsX.

A :class:`Workflow` runs a sequence of steps - recon, scan, defensive
assessment, reporting, data transforms - that feed results into a shared
context so later steps can consume earlier output. Profiles are defined as
YAML documents (see ``data/profiles/``) and are executed by :meth:`Workflow.run`.

Step types are dispatched through :data:`STEP_RUNNERS`; each runner receives
the shared context and its own parameters. Conditional execution is supported
with a safe ``when`` expression.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml

from ...core.utils import resource_path, validate_host

#: Step type -> callable(context, params) -> dict (stored in context).
STEP_RUNNERS: Dict[str, Callable[[dict, dict], dict]] = {}


def _register_runner(step_type: str) -> Callable:
    def decorator(func: Callable[[dict, dict], dict]) -> Callable:
        STEP_RUNNERS[step_type] = func
        return func

    return decorator


@_register_runner("recon")
def _run_recon(context: dict, params: dict) -> dict:
    from ..recon import Recon

    target = _target(params)
    kwargs = {k: v for k, v in params.items() if k != "target"}
    return Recon().run(target, **kwargs)


@_register_runner("scan")
def _run_scan(context: dict, params: dict) -> dict:
    from ..network import NetworkScanner

    target = _target(params)
    kwargs = {k: v for k, v in params.items() if k != "target"}
    return NetworkScanner(persist=bool(params.get("persist", False))).scan(
        target, **kwargs
    ).as_dict()


@_register_runner("defensive")
def _run_defensive(context: dict, params: dict) -> dict:
    from ..defensive import DefensiveManager

    scan = context.get("scan")
    if scan is None:
        raise ValueError("defensive step requires a prior 'scan' step")
    mode = params.get("mode", "assess")
    dm = DefensiveManager()
    if mode == "harden":
        return dm.harden(scan)
    return dm.assess(scan)


@_register_runner("report")
def _run_report(context: dict, params: dict) -> dict:
    from ..reporting import Reporter

    output = str(params.get("output", "reports/report"))
    fmt = str(params.get("format", "html"))
    reporter = Reporter()
    path = reporter.generate(fmt, dict(context), output)
    return {"output_path": path}


@_register_runner("transform")
def _run_transform(context: dict, params: dict) -> dict:
    from ..data_ops import DataTransformer

    recipe = params.get("recipe", [])
    data = str(params.get("input", ""))
    return {"result": DataTransformer().apply_recipe(recipe, data)}


@dataclass
class Step:
    """One workflow step."""

    type: str
    params: Dict[str, Any] = field(default_factory=dict)
    key: Optional[str] = None
    when: str = "always"
    continue_on_error: bool = False

    def store_key(self) -> str:
        return self.key or self.type

    def should_run(self, context: dict) -> bool:
        """Evaluate the safe ``when`` condition against the context."""
        cond = (self.when or "always").strip()
        if not cond or cond == "always":
            return True
        if cond == "never":
            return False
        if cond.startswith("not "):
            return not context.get(cond[4:].strip())
        return bool(context.get(cond))


@dataclass
class Workflow:
    """An ordered collection of :class:`Step` objects.

    Example::

        wf = Workflow(name="full-assessment")
        wf.add(Step("recon", params={"target": "example.com"}, key="recon"))
        wf.add(Step("scan", params={"target": "example.com", "ports": "80,443"},
                    key="scan", when="not recon_skipped"))
    """

    name: str = "workflow"
    steps: List[Step] = field(default_factory=list)

    def add(self, step: Step) -> "Workflow":
        self.steps.append(step)
        return self

    # -- execution ---------------------------------------------------------

    def run(self, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute every step sequentially, sharing *context*.

        Returns:
            The context dict with each step's result under its store key plus
            ``"errors"`` for any step that failed with ``continue_on_error``.
        """
        context = dict(context or {})
        context.setdefault("errors", [])
        for step in self.steps:
            if step.type not in STEP_RUNNERS:
                context["errors"].append(f"unknown step type {step.type!r}")
                continue
            if not step.should_run(context):
                continue
            try:
                result = STEP_RUNNERS[step.type](context, dict(step.params))
                context[step.store_key()] = result
            except Exception as exc:  # noqa: BLE001 - report, don't abort
                if not step.continue_on_error:
                    raise
                context["errors"].append(f"{step.type}: {exc}")
        return context

    # -- persistence -------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "steps": [
                {
                    "type": s.type,
                    "params": s.params,
                    "key": s.key,
                    "when": s.when,
                    "continue_on_error": s.continue_on_error,
                }
                for s in self.steps
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Workflow":
        wf = cls(name=str(data.get("name", "workflow")))
        for raw in data.get("steps", []):
            wf.add(
                Step(
                    type=raw["type"],
                    params=dict(raw.get("params") or {}),
                    key=raw.get("key"),
                    when=raw.get("when", "always"),
                    continue_on_error=bool(raw.get("continue_on_error", False)),
                )
            )
        return wf

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=False)

    def save(self, path: Union[str, Path]) -> str:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_yaml(), encoding="utf-8")
        return str(target)

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Workflow":
        text = Path(path).read_text(encoding="utf-8")
        return cls.from_yaml(text)

    @classmethod
    def from_yaml(cls, text: str) -> "Workflow":
        data = yaml.safe_load(text) or {}
        return cls.from_dict(data)


def _target(params: dict) -> str:
    target = params.get("target")
    if not target:
        raise ValueError("step requires a 'target' parameter")
    return validate_host(str(target))


def default_full_assessment(target: str, ports: str = "1-1000") -> Workflow:
    """Build the built-in "full-assessment" workflow: recon -> scan ->
    defensive -> report."""
    return Workflow(
        name="full-assessment",
        steps=[
            Step(
                "recon",
                params={"target": target, "passive": True, "dns": True, "whois": True},
                key="recon",
            ),
            Step(
                "scan",
                params={"target": target, "ports": ports, "scan_type": "connect"},
                key="scan",
            ),
            Step("defensive", params={"mode": "assess"}, key="defensive", when="scan"),
            Step(
                "report",
                params={"format": "html", "output": f"reports/{target}-report.html"},
                key="report",
            ),
        ],
    )


#: Path to the profiles data directory.
PROFILES_DIR = resource_path("data", "profiles")


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import tempfile

    wf = default_full_assessment("127.0.0.1", "80")
    tmp = Path(tempfile.gettempdir()) / "sentinelsx-smoke" / "full-assessment.yaml"
    print("saved:", wf.save(tmp))
    loaded = Workflow.load(tmp)
    print("loaded steps:", [s.type for s in loaded.steps])
    print("yaml preview:")
    print(wf.to_yaml()[:300])