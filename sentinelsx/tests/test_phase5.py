"""Tests for Phase 5: plugin API, REPL, report diff, topology graph."""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest

from sentinelsx.cli.commands import diff_cmd, plugins_cmd, repl_cmd
from sentinelsx.cli.commands.repl_cmd import run_repl
from sentinelsx.core import plugins
from sentinelsx.core.report_diff import diff_reports
from sentinelsx.modules.reporting.html_report import generate_html
from sentinelsx.modules.reporting.topology import build_topology, to_dot, to_mermaid


@pytest.fixture(autouse=True)
def clean_plugin_registry():
    """Plugin registry starts and ends clean for every test."""
    plugins.reset()
    yield
    plugins.reset()


# -- plugin API ---------------------------------------------------------------------


def _write_plugin(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")


def test_load_all_with_good_and_bad_plugins(tmp_path) -> None:
    _write_plugin(
        tmp_path / "good.py",
        "PLUGIN_META = {'name': 'good', 'version': '2.0'}\n"
        "def setup(api):\n"
        "    api.on('after_recon', lambda r: {'seen': r.get('target')})\n",
    )
    _write_plugin(tmp_path / "broken.py", "syntax error ([")

    loaded = plugins.load_all(str(tmp_path))
    by_name = {p.name: p for p in loaded}
    assert by_name["good"].version == "2.0"
    assert by_name["good"].events == ["after_recon"]
    assert by_name["good"].error is None
    assert by_name["broken"].error is not None  # never raises out


def test_emit_deep_copies_payload_and_captures_errors(tmp_path) -> None:
    seen: list[dict] = []

    def mutate(payload: dict) -> None:
        payload["target"] = "CLOBBERED"

    def record(payload: dict) -> None:
        seen.append(payload)

    def boom(payload: dict) -> None:
        raise RuntimeError("plugin blew up")

    _write_plugin(
        tmp_path / "p.py",
        "def setup(api):\n"
        "    api.on('after_recon', lambda r: (_ for _ in ()).throw(RuntimeError('kaboom')))\n",
    )
    plugins.load_all(str(tmp_path))
    # add working handlers directly for precision
    plugins.PluginAPI("t1").on("after_recon", mutate)
    plugins.PluginAPI("t2").on("after_recon", record)

    payload = {"target": "real"}
    results = plugins.emit("after_recon", payload)

    assert payload["target"] == "real"  # deep copy, not mutated
    assert seen and seen[0]["target"] == "real"
    assert all(name != "p" for name, _ in results)  # broken handler skipped


def test_plugin_api_rejects_unknown_event() -> None:
    with pytest.raises(ValueError, match="unknown plugin event"):
        plugins.PluginAPI("x").on("after_nothing", print)


def test_emit_and_reset_roundtrip(tmp_path) -> None:
    _write_plugin(
        tmp_path / "counter.py",
        "def setup(api):\n    api.on('after_scan', lambda r: {'ports': len(r.get('ports', []))})\n",
    )
    plugins.load_all(str(tmp_path))
    results = plugins.emit("after_scan", {"ports": [1, 2]})
    assert results and results[0][1] == {"ports": 2}

    plugins.reset()
    assert plugins.emit("after_scan", {"ports": []}) == []


def test_default_dir_example_plugin_loads() -> None:
    loaded = plugins.load_all(None)  # the bundled plugins directory
    names = {p.name for p in loaded}
    assert "example-note" in names
    example = [p for p in loaded if p.name == "example-note"][0]
    assert example.error is None
    assert example.events == ["after_recon"]


def test_plugin_dir_env_override(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINELSX_PLUGIN_DIR", str(tmp_path))
    assert plugins.plugin_dir() == tmp_path
    monkeypatch.delenv("SENTINELSX_PLUGIN_DIR")
    assert plugins.plugin_dir() != tmp_path


def test_plugins_cli_lists_plugins(tmp_path, capsys) -> None:
    _write_plugin(
        tmp_path / "alpha.py",
        "PLUGIN_META={'name':'alpha','version':'1','description':'First'}\n"
        "def setup(api):\n    api.on('after_webapp', lambda r: None)\n",
    )
    args = Namespace(dir=str(tmp_path), json=False)
    assert plugins_cmd.run(args) == 0
    out = capsys.readouterr().out
    assert "alpha" in out and "after_webapp" in out

    args = Namespace(dir=None, json=True)  # bundled example shows up
    assert plugins_cmd.run(args) == 0
    out = capsys.readouterr().out
    assert "example-note" in out


# -- REPL ---------------------------------------------------------------------------


def test_repl_delegates_and_returns_last_code(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_main(argv):
        calls.append(list(argv))
        return 7

    monkeypatch.setattr(repl_cmd, "_cli_main", fake_main)
    code = run_repl(command_lines=["scan --target 127.0.0.1", "recon --target example.com"])
    assert code == 7
    assert calls[0] == ["scan", "--target", "127.0.0.1"]
    assert calls[-1] == ["recon", "--target", "example.com"]


def test_repl_exit_stops_the_session(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_main(argv):
        calls.append(list(argv))
        return 0

    monkeypatch.setattr(repl_cmd, "_cli_main", fake_main)
    assert run_repl(command_lines=["exit", "scan --target x"]) == 0
    assert calls == []  # commands after exit never run


def test_repl_skips_blank_lines_and_comments(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_main(argv):
        calls.append(list(argv))
        return 3

    monkeypatch.setattr(repl_cmd, "_cli_main", fake_main)
    code = run_repl(
        command_lines=[
            "# a comment",
            "",
            "   ",
            "findings --json",
        ]
    )
    assert code == 3
    assert calls == [["findings", "--json"]]


def test_repl_shell_escape(monkeypatch) -> None:
    escapes: list[str] = []

    def fake_call(cmd, shell=True):
        escapes.append(cmd)
        return 0

    monkeypatch.setattr(repl_cmd.subprocess, "call", fake_call)
    run_repl(command_lines=["!dir", "!ls -la"])
    assert escapes == ["dir", "ls -la"]


def test_repl_help_uses_built_in_parser(monkeypatch, capsys) -> None:
    def boom(argv):  # help must NOT reach the command pipeline
        raise AssertionError("help delegated to _cli_main")

    monkeypatch.setattr(repl_cmd, "_cli_main", boom)
    assert run_repl(command_lines=["help"]) == 0
    assert "usage:" in capsys.readouterr().out


def test_repl_real_cli_version_roundtrip(capsys) -> None:
    """--version raises SystemExit internally; the REPL turns it into a code."""
    code = run_repl(command_lines=["--version"])
    assert code == 0
    assert "sentinelsx" in capsys.readouterr().out


# -- topology graph -------------------------------------------------------------------

_SCAN_DATA: dict[str, Any] = {
    "target": "10.0.0.5",
    "scan": {
        "target": "10.0.0.5",
        "hosts": [
            {
                "address": "10.0.0.5",
                "ports": [
                    {"port": 22, "state": "open", "service": "ssh", "banner": ""},
                    {"port": 9999, "state": "closed", "service": "", "banner": ""},
                ],
            }
        ],
    },
    "traceroute": {"hops": [{"hop": 1, "address": "192.168.1.1"}, {"hop": 2, "address": "10.0.0.5"}]},
    "recon": {"subdomains": ["vpn.example.com"]},
    "findings": [
        {"target": "10.0.0.5", "port": 22, "title": "Weak SSH ciphers", "severity": "medium"}
    ],
}


def test_build_topology_nodes_and_edges() -> None:
    graph = build_topology(_SCAN_DATA)
    kinds = {n["kind"] for n in graph["nodes"]}
    ids = {n["id"] for n in graph["nodes"]}
    assert {"target", "host", "service", "traceroute", "subdomain", "finding"} <= kinds
    assert "svc:10.0.0.5:22" in ids
    assert "svc:10.0.0.5:9999" not in ids  # closed ports are never graphed

    edge_pairs = {(e["src"], e["dst"]) for e in graph["edges"]}
    assert ("root", "host:10.0.0.5") not in edge_pairs  # host == target root
    assert ("host:10.0.0.5", "svc:10.0.0.5:22") in edge_pairs
    assert ("root", "sub:vpn.example.com") in edge_pairs
    assert ("host:10.0.0.5", "finding:Weak SSH ciphers|10.0.0.5|22") in edge_pairs
    # traceroute chain
    assert any(e["label"] == "hop" for e in graph["edges"])


def test_build_topology_raw_shape_scan() -> None:
    graph = build_topology(
        {
            "target": "10.0.0.7",
            "ports": [{"port": 80, "state": "open", "service": "http"}],
        }
    )
    assert "svc:10.0.0.7:80" in {n["id"] for n in graph["nodes"]}


def test_mermaid_and_dot_rendering() -> None:
    graph = build_topology(_SCAN_DATA)
    mm = to_mermaid(graph)
    dot = to_dot(graph)

    assert mm.startswith("graph TD")
    assert '"Weak SSH ciphers"]:::medium' in mm
    assert "classDef critical" in mm
    assert "-->" in mm

    assert dot.startswith("digraph topology")
    assert "->" in dot
    assert 'fillcolor="#eab308"' in dot  # medium severity colour on the finding


def test_topology_cli_writes_file(tmp_path, capsys) -> None:
    from sentinelsx.cli.commands import topology_cmd

    inp = tmp_path / "data.json"
    inp.write_text(json.dumps(_SCAN_DATA), encoding="utf-8")
    out = tmp_path / "topo.dot"
    args = Namespace(input=str(inp), format="dot", output=str(out))
    assert topology_cmd.run(args) == 0
    assert out.read_text(encoding="utf-8").startswith("digraph topology")
    capsys.readouterr()  # drain the file-mode success line

    args = Namespace(input=str(inp), format="json", output=None)
    assert topology_cmd.run(args) == 0
    graph = json.loads(capsys.readouterr().out)
    assert graph["nodes"]


def test_html_report_embeds_topology(tmp_path) -> None:
    out = tmp_path / "report.html"
    generate_html(_SCAN_DATA, out)
    html = out.read_text(encoding="utf-8")
    assert 'class="mermaid"' in html
    assert "10.0.0.5" in html
    assert "mermaid.initialize" in html


# -- report diff ------------------------------------------------------------------------


def _report(target: str, ports: list[dict], findings: list[dict]) -> dict:
    return {"target": target, "scan": {"target": target, "hosts": [{"address": target, "ports": ports}]}, "findings": findings}


def test_diff_reports_hosts_ports_findings() -> None:
    old = _report(
        "10.0.0.5",
        [
            {"port": 22, "state": "open", "service": "ssh"},
            {"port": 80, "state": "open", "service": "http"},
        ],
        [
            {"title": "Weak SSH ciphers", "severity": "medium", "host": "10.0.0.5", "port": 22},
            {"title": "Old banner", "severity": "low", "host": "10.0.0.5", "port": 22},
        ],
    )
    new = _report(
        "10.0.0.5",
        [
            {"port": 22, "state": "open", "service": "ssh"},
            {"port": 443, "state": "open", "service": "https"},
        ],
        [
            {"title": "Weak SSH ciphers", "severity": "high", "host": "10.0.0.5", "port": 22},
            {"title": "New finding", "severity": "high", "host": "10.0.0.5", "port": 443},
        ],
    )
    diff = diff_reports(old, new)
    assert diff.added_hosts == []
    assert diff.opened_ports == [("10.0.0.5", 443)]
    assert diff.closed_ports == [("10.0.0.5", 80)]
    titles = {f.get("title") for f in diff.added_findings}
    resolved = {f.get("title") for f in diff.resolved_findings}
    assert titles == {"New finding"}
    assert resolved == {"Old banner"}
    changed = diff.changed_findings
    assert len(changed) == 1
    assert changed[0]["old_severity"] == "medium"
    assert changed[0]["new_severity"] == "high"
    assert diff.severity_delta == {"medium": -1, "low": -1, "high": +2}
    assert diff.total_changes() == 5


def test_diff_reports_added_removed_hosts_and_no_change() -> None:
    a = _report("10.0.0.1", [], [])
    b = _report("10.0.0.2", [], [])
    diff = diff_reports(a, b)
    assert diff.added_hosts == ["10.0.0.2"]
    assert diff.removed_hosts == ["10.0.0.1"]

    identical = diff_reports(a, a)
    assert identical.total_changes() == 0


def test_diff_cmd_report_mode(tmp_path, capsys, monkeypatch) -> None:
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(_report("10.0.0.9", [], [])), encoding="utf-8")
    new.write_text(
        json.dumps(
            _report(
                "10.0.0.9",
                [{"port": 80, "state": "open", "service": "http"}],
                [{"title": "Fresh", "severity": "low", "host": "10.0.0.9", "port": 80}],
            )
        ),
        encoding="utf-8",
    )

    args = Namespace(target=None, old=str(old), new=str(new), json=False, fail_on="none")
    assert diff_cmd.run(args) == 0
    out = capsys.readouterr().out
    assert "NEW" in out and " Fresh" in out and "opened" in out

    args = Namespace(target=None, old=str(old), new=str(new), json=True, fail_on="none")
    assert diff_cmd.run(args) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["added_findings"][0]["title"] == "Fresh"

    # missing half of the pair
    args = Namespace(target=None, old=str(old), new=None, json=False, fail_on="none")
    assert diff_cmd.run(args) == 1


def test_diff_cmd_requires_target_or_files(capsys) -> None:
    args = Namespace(target=None, old=None, new=None, json=False, fail_on="none")
    assert diff_cmd.run(args) == 1
    assert "needs --target" in capsys.readouterr().out


def test_diff_cmd_run_mode_still_works(capsys) -> None:
    args = Namespace(
        target="definitely-not-a-scanned-target-xyz",
        old=None,
        new=None,
        json=False,
        fail_on="none",
    )
    assert diff_cmd.run(args) == 2  # no persisted runs -> exit 2 (unchanged)
