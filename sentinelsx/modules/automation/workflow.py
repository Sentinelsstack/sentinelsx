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

import copy
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ...core.utils import resource_path, validate_host

#: Step type -> callable(context, params) -> dict (stored in context).
STEP_RUNNERS: dict[str, Callable[[dict, dict], dict]] = {}

#: Step types whose results can be mapped into the canonical findings table.
PERSISTABLE_STEPS = frozenset({"recon", "scan", "webapp", "defensive", "password"})


def _register_runner(step_type: str) -> Callable:
    def decorator(func: Callable[[dict, dict], dict]) -> Callable:
        STEP_RUNNERS[step_type] = func
        return func

    return decorator


@_register_runner("recon")
def _run_recon(context: dict, params: dict) -> dict:
    from ..recon import Recon

    target = _target(params)
    kwargs = _runner_kwargs(params)
    return Recon().run(target, **kwargs)


@_register_runner("scan")
def _run_scan(context: dict, params: dict) -> dict:
    from ..network import NetworkScanner

    target = _target(params)
    kwargs = _runner_kwargs(params)
    # Findings are persisted by Workflow.run (step/dedicated persistence), not
    # by the scanner itself, so a step cannot accidentally create two runs.
    return NetworkScanner(persist=False).scan(target, **kwargs).as_dict()


@_register_runner("webapp")
def _run_webapp(context: dict, params: dict) -> dict:
    from ..web import WebApp

    target = _target(params, url=True)
    kwargs = _runner_kwargs(params)
    return WebApp().run(target, **kwargs)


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
    params: dict[str, Any] = field(default_factory=dict)
    key: str | None = None
    when: str = "always"
    continue_on_error: bool = False
    #: Persist this step's result as canonical findings.  ``None`` inherits the
    #: run-level setting (``Workflow.run(persist=...)``), which lets a scheduled
    #: run opt in without editing every profile.
    persist: bool | None = None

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
    steps: list[Step] = field(default_factory=list)

    def add(self, step: Step) -> Workflow:
        self.steps.append(step)
        return self

    # -- execution ---------------------------------------------------------

    def run(
        self,
        context: dict[str, Any] | None = None,
        *,
        persist: bool | None = None,
    ) -> dict[str, Any]:
        """Execute every step sequentially, sharing *context*.

        Args:
            context: Optional initial context shared by the steps.
            persist: Force finding persistence on (``True``) or off (``False``)
                for every persistable step.  ``None`` honours each step's own
                ``persist`` flag.

        Returns:
            The context dict with each step's result under its store key plus
            ``"errors"`` for any step that failed with ``continue_on_error`` and
            ``"persistence"`` with per-step counts.
        """
        context = dict(context or {})
        context.setdefault("errors", [])
        context.setdefault("persistence", [])
        for step in self.steps:
            if step.type not in STEP_RUNNERS:
                context["errors"].append(f"unknown step type {step.type!r}")
                continue
            if not step.should_run(context):
                continue
            try:
                result = STEP_RUNNERS[step.type](context, dict(step.params))
                context[step.store_key()] = result
                if step.type in PERSISTABLE_STEPS:
                    enabled = step.persist if persist is None else bool(persist)
                    if enabled:
                        from ...core.finding_map import persist_results

                        saved = persist_results(
                            step.type,
                            result,
                            options={
                                "workflow": self.name,
                                "step": step.store_key(),
                            },
                        )
                        context["persistence"].append(
                            {"step": step.store_key(), "saved": int(saved)}
                        )
                        if saved < 0:
                            from ...core.findings import last_persistence_error

                            raise RuntimeError(
                                "could not persist findings: "
                                + (last_persistence_error() or "unknown error")
                            )
            except Exception as exc:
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
                    "persist": s.persist,
                }
                for s in self.steps
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Workflow:
        wf = cls(name=str(data.get("name", "workflow")))
        for raw in data.get("steps", []):
            wf.add(
                Step(
                    type=raw["type"],
                    params=dict(raw.get("params") or {}),
                    key=raw.get("key"),
                    when=raw.get("when", "always"),
                    continue_on_error=bool(raw.get("continue_on_error", False)),
                    persist=(
                        None
                        if raw.get("persist") is None
                        else bool(raw.get("persist"))
                    ),
                )
            )
        return wf

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=False)

    def save(self, path: str | Path) -> str:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_yaml(), encoding="utf-8")
        return str(target)

    @classmethod
    def load(cls, path: str | Path) -> Workflow:
        text = Path(path).read_text(encoding="utf-8")
        return cls.from_yaml(text)

    @classmethod
    def from_yaml(cls, text: str) -> Workflow:
        data = yaml.safe_load(text) or {}
        return cls.from_dict(data)


def validate_workflow(workflow: Workflow) -> list[str]:
    """Return a list of human-readable validation errors (empty = valid).

    Validation is deliberately conservative: it catches the mistakes that
    otherwise fail halfway through a long assessment (unknown step type,
    duplicate context keys, missing targets) without trying to execute
    anything.
    """
    errors: list[str] = []
    name = (workflow.name or "").strip()
    if not name:
        errors.append("workflow name must not be empty")
    elif len(name) > 64:
        errors.append("workflow name must be 64 characters or fewer")
    if not workflow.steps:
        errors.append("workflow must contain at least one step")

    seen_keys: set[str] = set()
    saw_scan = False
    for index, step in enumerate(workflow.steps, start=1):
        if step.type not in STEP_RUNNERS:
            errors.append(
                f"step {index}: unknown type {step.type!r} "
                f"(known: {', '.join(sorted(STEP_RUNNERS))})"
            )
            continue
        key = step.store_key().strip()
        if not key:
            errors.append(f"step {index}: context key must not be empty")
        elif key in seen_keys:
            errors.append(f"step {index}: duplicate context key {key!r}")
        else:
            seen_keys.add(key)
        if step.type in {"recon", "scan"}:
            target = str(step.params.get("target") or "").strip()
            if not target:
                errors.append(f"step {index} ({step.type}): target is required")
            else:
                try:
                    validate_host(target)
                except ValueError as exc:
                    errors.append(f"step {index} ({step.type}): {exc}")
        if step.type == "webapp":
            target = str(step.params.get("target") or "").strip()
            if not target:
                errors.append(f"step {index} (webapp): target is required")
        if step.type == "scan":
            saw_scan = True
        if step.type == "defensive" and not saw_scan:
            errors.append(
                f"step {index} (defensive): requires an earlier 'scan' step"
            )
        if step.type == "report":
            output = str(step.params.get("output") or "").strip()
            if not output:
                errors.append(f"step {index} (report): output is required")
            fmt = str(step.params.get("format") or "html")
            if fmt not in {"json", "html", "pdf"}:
                errors.append(
                    f"step {index} (report): unsupported format {fmt!r}"
                )
        if step.type == "transform":
            recipe = step.params.get("recipe")
            if not isinstance(recipe, list):
                errors.append(
                    f"step {index} (transform): recipe must be a list"
                )
    return errors


def list_profiles() -> list[dict[str, Any]]:
    """Describe the built-in workflow and every YAML profile on disk."""
    entries: list[dict[str, Any]] = [
        {
            "name": "full-assessment",
            "source": "builtin",
            "path": None,
            "steps": ["recon", "scan", "defensive", "report"],
            "valid": True,
            "error": "",
        }
    ]
    seen = {"full-assessment"}
    for path in sorted(PROFILES_DIR.glob("*.yaml")):
        entry: dict[str, Any]
        try:
            workflow = Workflow.load(path)
            errors = validate_workflow(workflow)
            entry = {
                "name": workflow.name,
                "source": "profile",
                "path": str(path),
                "steps": [step.type for step in workflow.steps],
                "valid": not errors,
                "error": "; ".join(errors),
            }
        except Exception as exc:  # noqa: BLE001 - one bad profile must not hide the rest
            entry = {
                "name": path.stem,
                "source": "profile",
                "path": str(path),
                "steps": [],
                "valid": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        if entry["name"] in seen:
            continue
        seen.add(entry["name"])
        entries.append(entry)
    return entries


def apply_target(workflow: Workflow, target: str) -> Workflow:
    """Return a deep copy of *workflow* with every step target replaced.

    The override is only applied to steps that already declare a ``target``;
    report/transform steps keep their own parameters.  This keeps a schedule
    reusable across assets without requiring one profile per host.
    """
    value = str(target or "").strip()
    if not value:
        raise ValueError("target override must not be empty")
    clone = copy.deepcopy(workflow)
    for step in clone.steps:
        if "target" in step.params:
            step.params["target"] = value
    return clone


def _runner_kwargs(params: dict) -> dict:
    """Step parameters without scheduler/bookkeeping keys."""
    return {
        key: value
        for key, value in params.items()
        if key not in {"target", "persist"}
    }


def _target(params: dict, url: bool = False) -> str:
    target = str(params.get("target") or "").strip()
    if not target:
        raise ValueError("step requires a 'target' parameter")
    if url:
        from ..web._scope import validate_url

        return validate_url(target)
    return validate_host(target)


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
