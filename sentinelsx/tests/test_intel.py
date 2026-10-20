"""Tests for Phase-2 intelligence: CVE correlation, diffing, SARIF + CI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sentinelsx.cli.commands import ci_cmd, diff_cmd
from sentinelsx.core import cve as C
from sentinelsx.core.database import (
    dispose_engine,
    get_session,
    init_db,
    latest_run_id,
)
from sentinelsx.core.diffing import diff_target
from sentinelsx.core.findings import Finding, load_findings, save_findings
from sentinelsx.core.sarif import build_sarif

# -- CVE correlation ------------------------------------------------------------


def test_correlate_openssh_known_banner() -> None:
    hits = C.correlate_banner("SSH-2.0-OpenSSH_7.2p2")
    ids = {h.cve_id for h in hits}
    assert "CVE-2016-10009" in ids  # <= 7.3
    assert "CVE-2018-15473" in ids  # <= 7.7
    # 5.5..9.3p2 range: 7.2 is inside
    assert "CVE-2023-38408" in ids
    assert "CVE-2023-38408" not in {
        h.cve_id for h in C.correlate_banner("SSH-2.0-OpenSSH_5.4")
    }  # below the introduced bound
    hits_92 = C.correlate_banner("SSH-2.0-OpenSSH_9.2p1")
    assert not {h.cve_id for h in hits_92} & {"CVE-2016-10009", "CVE-2018-15473"}


def test_correlate_nginx_bundle() -> None:
    hits = {h.cve_id for h in C.correlate_banner("nginx/1.14.2")}
    assert "CVE-2019-9511" in hits and "CVE-2021-23017" in hits
    modern = {h.cve_id for h in C.correlate_banner("nginx/1.25.5")}
    assert "CVE-2019-9511" not in modern  # fixed long ago


def test_correlate_no_match_and_no_version() -> None:
    assert C.correlate_banner("") == ()
    assert C.correlate_banner("some-random-service v1") == ()
    # vsftpd 2.3.4 (the backdoored release) must fire; unversioned banner
    # cannot be pinned to a range and must not fire.
    assert "CVE-2011-0762" in {h.cve_id for h in C.correlate_banner("vsftpd 2.3.4")}
    assert C.correlate_banner("vsftpd") == ()


def test_correlate_scan_result_shape_and_finding_fields() -> None:
    raw = {
        "target": "10.0.0.5",
        "ports": [
            {
                "port": 22,
                "state": "open",
                "service": "ssh",
                "banner": "SSH-2.0-OpenSSH_7.2p2 Ubuntu",
            },
            {"port": 80, "state": "open", "service": "http", "banner": ""},
        ],
    }
    findings = C.correlate_scan(raw)
    assert findings, "openssh banner should correlate"
    for f in findings:
        assert f.module == "scan" and f.category == "cve"
        assert f.target == "10.0.0.5" and f.port == 22
        assert f.evidence.startswith("SSH-2.0")
        assert (f.raw or {}).get("cve", "").startswith("CVE-")
    # high/critical severities must come from the map
    assert max(f.rank() for f in findings) >= 2


def test_correlate_tech_php() -> None:
    findings = C.correlate_tech(
        {
            "url": "http://a/",
            "technologies": [{"name": "PHP", "category": "lang", "version": "5.3.10"}],
        }
    )
    assert any((f.raw or {}).get("cve") == "CVE-2012-1823" for f in findings)
    assert findings[0].module == "recon"


def test_correlate_cve_persistable(db) -> None:
    raw = {
        "target": "cvehost",
        "ports": [
            {"port": 22, "state": "open", "service": "ssh", "banner": "OpenSSH_9.2p1"}
        ],
    }
    findings = C.correlate_scan(raw)
    save_findings(findings, run_id=7)
    rows = list(load_findings(module="scan", category="cve"))
    assert rows
    assert all(f.category == "cve" for f in rows)


# -- diffing ---------------------------------------------------------------------


@pytest.fixture()
def diff_db(tmp_path):
    """A database with two synthetic runs for host A and one for host B."""
    url = f"sqlite:///{(tmp_path / 'diff.db').as_posix()}"
    init_db(url)

    def marker(port: int, title: str, run: int, target: str = "10.0.0.5"):
        save_findings(
            [
                Finding(
                    module="scan",
                    category="port",
                    title=title,
                    target=target,
                    port=port,
                )
            ],
            run_id=run,
        )

    # run 1: 80 open; run 2: 80 open (same fp?) + 443 open
    marker(80, "Open port 80 (http)", 1)
    marker(80, "Open port 80 (http)", 2)  # unchanged fingerprint
    marker(443, "Open port 443 (https)", 2)  # added
    marker(21, "Open port 21 (ftp)", 1)  # resolved in run 2
    marker(7000, "Open port 7000 (x)", 3, target="other-host")
    yield url
    dispose_engine()


def test_load_runs_groups_and_orders(diff_db) -> None:
    from sentinelsx.core.findings import load_runs

    runs = load_runs("10.0.0.5")
    assert [r for r, _ in runs] == [1, 2]  # oldest first
    assert len(runs[0][1]) == 2 and len(runs[1][1]) == 2


def test_diff_target_added_resolved_unchanged(diff_db) -> None:
    result = diff_target("10.0.0.5")
    assert result.baseline_run == 1 and result.current_run == 2
    assert [f.port for f in result.added] == [443]
    assert [f.port for f in result.resolved] == [21]
    assert result.unchanged == 1
    assert result.worst_added_rank() == 0  # info ports only


def test_diff_first_run_is_empty_baseline(diff_db) -> None:
    result = diff_target("other-host")  # only run 3 exists
    assert result.baseline_run is None and result.current_run == 3
    assert [f.port for f in result.added] == [7000]


def test_diff_unknown_target(diff_db) -> None:
    result = diff_target("never-scanned")
    assert result.current_run is None and result.added == []


def test_scan_findings_bound_to_run_id(diff_db) -> None:
    """The scanner persist path binds findings to scans.id."""
    from sentinelsx.core.findings import load_runs
    from sentinelsx.modules.network import NetworkScanner, parse

    scanner = NetworkScanner(persist=True)
    raw = {
        "target": "bind-host",
        "scan_type": "connect",
        "ports": [{"port": 80, "state": "open", "service": "http", "banner": ""}],
    }
    scanner._persist(parse(raw), raw)
    run_id = latest_run_id("bind-host")
    assert run_id is not None

    runs = load_runs("bind-host")
    assert runs and runs[0][0] == run_id
    assert all(f.port == 80 for f in runs[0][1])


def test_migration_recreates_run_id_column(tmp_path) -> None:
    """A v2 database gains `run_id` via the migration, not create_all."""
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    init_db(url)
    dispose_engine()  # close file handles before surgery

    import sqlite3

    db_file = tmp_path / "m.db"
    conn = sqlite3.connect(db_file)
    conn.execute("DROP INDEX ix_findings_run_id")
    conn.execute("ALTER TABLE findings DROP COLUMN run_id")
    conn.execute("UPDATE schema_version SET version = 2 WHERE id = 1")
    conn.commit()
    conn.close()

    init_db(url)  # should run the v2 -> v3 migration
    session = get_session()
    from sqlalchemy import text as sql_text

    session.execute(sql_text("SELECT run_id FROM findings LIMIT 1"))  # column exists
    session.close()
    dispose_engine()


# -- SARIF + CI -------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path):
    """A disposable file-backed sqlite database."""
    url = f"sqlite:///{(tmp_path / 'findings.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def test_sarif_structure() -> None:
    findings = [
        Finding(
            module="scan",
            category="cve",
            title="CVE-X",
            severity="critical",
            target="10.0.0.5",
            port=22,
            evidence="banner",
            remediation="upgrade",
        ),
        Finding(
            module="webapp", category="web-vuln", title="XSS", severity="medium",
            target="http://a/b",
        ),
    ]
    sarif = build_sarif(findings)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rules == {"scan/cve", "webapp/web-vuln"}
    levels = [r["level"] for r in run["results"]]
    assert "error" in levels and "warning" in levels
    first = run["results"][0]
    assert first["properties"]["fingerprint"] == findings[0].fingerprint
    assert first["fixes"][0]["description"]["text"] == "upgrade"


def _write(tmp_path: Path, data: Any) -> str:
    path = tmp_path / "results.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


SCAN_INPUT = {
    "target": "10.0.0.5",
    "ports": [
        {
            "port": 22,
            "state": "open",
            "service": "ssh",
            "banner": "SSH-2.0-OpenSSH_7.6p1",
        }
    ],
}


def test_ci_auto_detect_and_threshold(tmp_path, capsys) -> None:
    path = _write(tmp_path, SCAN_INPUT)  # OpenSSH 7.6 -> CVE-2023-38408 (critical)
    args = _ci_args(path, fail_on="high", fmt="table", output=None)
    assert ci_cmd.run(args) == 1
    assert "fail" in capsys.readouterr().out

    # sub-threshold gate: only non-critical findings (nginx 1.15.6 patch level)
    nginx = _write(
        tmp_path,
        {
            "target": "x",
            "ports": [
                {"port": 80, "state": "open", "service": "http", "banner": "nginx/1.15.6"}
            ],
        },
    )
    args = _ci_args(nginx, fail_on="critical", fmt="table", output=None)
    assert ci_cmd.run(args) == 0
    capsys.readouterr()


def test_ci_under_threshold_and_gate_off(tmp_path, capsys) -> None:
    path = _write(tmp_path, {"target": "x", "ports": []})
    args = _ci_args(path, fail_on="high", fmt="table", output=None)
    assert ci_cmd.run(args) == 0  # no findings at all
    capsys.readouterr()


def test_ci_sarif_output(tmp_path, capsys) -> None:
    path = _write(tmp_path, SCAN_INPUT)
    out = tmp_path / "scan.sarif"
    args = _ci_args(path, fail_on="none", fmt="sarif", output=str(out))
    assert ci_cmd.run(args) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"], "CVE findings exported"


def test_ci_bad_input(tmp_path) -> None:
    args = _ci_args(str(tmp_path / "missing.json"), fail_on="high", fmt="table", output=None)
    assert ci_cmd.run(args) == 2
    args_bad = _ci_args(_write(tmp_path, [1, 2, 3]), fail_on="high", fmt="table", output=None)
    assert ci_cmd.run(args_bad) == 2  # a list is not a results dict


def test_diff_cli_gating(tmp_path, capsys) -> None:
    """diff --fail-on exits 2 when new findings breach the threshold."""
    url = f"sqlite:///{(tmp_path / 'g.db').as_posix()}"
    init_db(url)
    save_findings(
        [Finding(module="scan", category="port", title="a", target="h.t", port=80)],
        run_id=1,
    )
    save_findings(
        [
            Finding(module="scan", category="port", title="a", target="h.t", port=80),
            Finding(
                module="scan",
                category="port",
                title="b",
                target="h.t",
                port=22,
                severity="medium",
            ),
        ],
        run_id=2,
    )
    args = type("Args", (), {})()
    args.target = "h.t"
    args.fail_on = "medium"
    args.json = False
    assert diff_cmd.run(args) == 2
    args.fail_on = "critical"
    assert diff_cmd.run(args) == 0
    args.fail_on = "none"
    assert diff_cmd.run(args) == 0
    dispose_engine()


def _ci_args(path, fail_on, fmt, output):
    return _Namespace(
        input=path, module="auto", fail_on=fail_on, format=fmt, output=output
    )


class _Namespace:
    """Argument namespace carrying exactly what ci_cmd.run reads."""

    def __init__(self, **kw):
        self.__dict__.update(kw)
