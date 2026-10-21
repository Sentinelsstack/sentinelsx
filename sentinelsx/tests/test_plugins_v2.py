"""Tests for plugin API v2 (versioning, findings sink, config, redaction)."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from sentinelsx.core import findings as F
from sentinelsx.core import plugins


@pytest.fixture(autouse=True)
def clean_plugin_registry():
    plugins.reset()
    yield
    plugins.reset()


def _plugin(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


# -- API versioning ------------------------------------------------------------


def test_api_version_is_two() -> None:
    assert plugins.API_VERSION == 2
    assert 1 in plugins.SUPPORTED_API_VERSIONS
    assert 2 in plugins.SUPPORTED_API_VERSIONS


def test_v1_plugin_without_api_version_still_loads(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "legacy.py",
        "PLUGIN_META = {'name': 'legacy'}\n"
        "def setup(api):\n    api.on('after_scan', lambda r: 1)\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].api_version == 1
    assert loaded[0].error is None
    assert loaded[0].ok


def test_v2_plugin_declares_and_loads(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "modern.py",
        "PLUGIN_META = {'name': 'modern', 'api_version': 2}\n"
        "def setup(api):\n"
        "    api.on('after_password', lambda r: 1)\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].api_version == 2
    assert loaded[0].error is None
    assert loaded[0].events == ["after_password"]


def test_future_api_version_is_refused_with_a_clear_error(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "future.py",
        "PLUGIN_META = {'name': 'future', 'api_version': 99}\n"
        "def setup(api):\n    api.on('after_scan', lambda r: 1)\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is not None
    assert "API v99" in loaded[0].error
    assert "v1, v2" in loaded[0].error


def test_non_integer_api_version_is_refused(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "bad.py",
        "PLUGIN_META = {'api_version': 'two'}\n"
        "def setup(api):\n    api.on('after_scan', lambda r: 1)\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is not None
    assert "api_version" in loaded[0].error


def test_underscore_modules_are_not_plugins(tmp_path: Path) -> None:
    _plugin(tmp_path / "_helpers.py", "raise RuntimeError('must not be imported')\n")
    _plugin(
        tmp_path / "real.py",
        "def setup(api):\n    api.on('after_scan', lambda r: 1)\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert [p.name for p in loaded] == ["real"]


# -- Per-plugin configuration --------------------------------------------------


def test_toml_config_is_exposed(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "conf.py",
        "def setup(api):\n"
        "    api.config_seen = api.get('threshold', 0)\n"
        "    api.on('after_scan', lambda r: 1)\n",
    )
    (tmp_path / "conf.toml").write_text("threshold = 42\nlabel = 'hi'\n", encoding="utf-8")
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is None
    assert loaded[0].config == {"threshold": 42, "label": "hi"}
    assert loaded[0].config_error is None


def test_json_config_is_exposed(tmp_path: Path) -> None:
    _plugin(tmp_path / "j.py", "def setup(api):\n    api.on('after_scan', lambda r: 1)\n")
    (tmp_path / "j.json").write_text(json.dumps({"limit": 3}), encoding="utf-8")
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].config == {"limit": 3}


def test_api_get_default(tmp_path: Path) -> None:
    api = plugins.PluginAPI("x", config={"a": 1})
    assert api.get("a") == 1
    assert api.get("b", "fallback") == "fallback"


def test_malformed_config_does_not_break_the_plugin(tmp_path: Path) -> None:
    _plugin(tmp_path / "m.py", "def setup(api):\n    api.on('after_scan', lambda r: 1)\n")
    (tmp_path / "m.json").write_text("{not json", encoding="utf-8")
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is None  # the plugin still loads
    assert loaded[0].config == {}
    assert loaded[0].config_error is not None
    assert loaded[0].ok


def test_config_with_a_scalar_top_level_is_rejected(tmp_path: Path) -> None:
    _plugin(tmp_path / "s.py", "def setup(api):\n    api.on('after_scan', lambda r: 1)\n")
    (tmp_path / "s.json").write_text("[1, 2]", encoding="utf-8")
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].config_error is not None


# -- Findings sink -------------------------------------------------------------


def test_plugin_finding_is_persisted_and_attributed(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "finder.py",
        "PLUGIN_META = {'name': 'finder', 'api_version': 2}\n"
        "_API = None\n"
        "def setup(api):\n"
        "    global _API\n"
        "    _API = api\n"
        "    api.on('after_scan', _hook)\n"
        "def _hook(result):\n"
        "    _API.add_finding(title='plugin finding', severity='low',\n"
        "                     target='plugin-target.local', tags=['auto'])\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is None
    plugins.emit("after_scan", {"target": "plugin-target.local"})

    rows = F.load_findings(target="plugin-target.local")
    assert len(rows) == 1
    row = rows[0]
    assert row.module == "plugin:finder"
    assert row.title == "plugin finding"
    assert row.severity == "low"
    assert row.tags == ["auto"]
    assert row.status == "new"


def test_plugin_finding_requires_a_title(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "bad.py",
        "PLUGIN_META = {'api_version': 2}\n"
        "def setup(api):\n"
        "    api.add_finding(severity='high')\n",
    )
    loaded = plugins.load_all(str(tmp_path))
    assert loaded[0].error is not None
    assert "title" in loaded[0].error


def test_add_finding_outside_emit_is_queued_not_stored(tmp_path: Path) -> None:
    api = plugins.PluginAPI("queued")
    api.add_finding(title="queued finding", target="queued.local")
    assert F.load_findings(target="queued.local") == []
    drained = plugins.drain_findings()
    assert [f.title for f in drained] == ["queued finding"]
    assert plugins.drain_findings() == []


def test_plugin_findings_are_capped(tmp_path: Path) -> None:
    api = plugins.PluginAPI("greedy")
    for i in range(plugins.MAX_PLUGIN_FINDINGS + 25):
        api.add_finding(title=f"f{i}")
    assert len(plugins.drain_findings()) == plugins.MAX_PLUGIN_FINDINGS


def test_concurrent_emits_do_not_mix_findings(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "multi.py",
        "PLUGIN_META = {'api_version': 2}\n"
        "_API = None\n"
        "def setup(api):\n"
        "    global _API\n"
        "    _API = api\n"
        "    api.on('after_scan', _hook)\n"
        "def _hook(result):\n"
        "    _API.add_finding(title='seen ' + str(result.get('target')),\n"
        "                     target=str(result.get('target')))\n",
    )
    plugins.load_all(str(tmp_path))

    def worker(target: str) -> None:
        plugins.emit("after_scan", {"target": target})

    threads = [
        threading.Thread(target=worker, args=(f"conc-{i}.local",)) for i in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    for i in range(4):
        rows = F.load_findings(target=f"conc-{i}.local")
        assert len(rows) == 1, f"conc-{i}.local got {len(rows)} findings"
        assert rows[0].title == f"seen conc-{i}.local"


def test_handler_error_is_isolated_and_other_plugins_still_run(tmp_path: Path) -> None:
    _plugin(
        tmp_path / "boom.py",
        "def setup(api):\n"
        "    api.on('after_scan', _hook)\n"
        "def _hook(result):\n    raise RuntimeError('boom')\n",
    )
    _plugin(
        tmp_path / "fine.py",
        "def setup(api):\n    api.on('after_scan', lambda r: 'ok')\n",
    )
    plugins.load_all(str(tmp_path))
    results = plugins.emit("after_scan", {})
    assert results == [("fine", "ok")]


# -- Secret redaction ----------------------------------------------------------


def test_redact_secrets_masks_credentials_but_keeps_usernames() -> None:
    payload = {
        "target": "h",
        "username": "admin",
        "password": "hunter2",
        "results": [{"hash": "5f4dcc3b", "password": "password"}],
        "token": "abc",
        "count": 3,
        "empty_password": "",
    }
    redacted = plugins.redact_secrets(payload)
    assert redacted["username"] == "admin"
    assert redacted["password"] == plugins.REDACTED
    assert redacted["token"] == plugins.REDACTED
    assert redacted["results"][0]["password"] == plugins.REDACTED
    assert redacted["results"][0]["hash"] == "5f4dcc3b"
    assert redacted["count"] == 3
    # an absent secret is left alone (no misleading "<redacted>")
    assert redacted["empty_password"] == ""
    # the input is untouched
    assert payload["password"] == "hunter2"


# -- CLI -----------------------------------------------------------------------


def _run(argv: list[str]) -> int:
    from sentinelsx.cli.main import main

    return int(main(argv) or 0)


def test_plugins_cli_json_includes_the_api_version(tmp_path: Path) -> None:
    import io
    from contextlib import redirect_stdout

    _plugin(
        tmp_path / "p.py",
        "PLUGIN_META = {'name': 'p', 'api_version': 2}\n"
        "def setup(api):\n    api.on('after_scan', lambda r: 1)\n",
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _run(["plugins", "--dir", str(tmp_path), "--json"])
    assert code == 0
    payload = json.loads(buf.getvalue())
    assert payload["api_version"] == 2
    assert "after_password" in payload["events"]
    assert payload["plugins"][0]["api_version"] == 2
    assert payload["failed"] == 0


def test_plugins_cli_check_gate_exit_codes(tmp_path: Path) -> None:
    _plugin(tmp_path / "ok.py", "def setup(api):\n    api.on('after_scan', lambda r: 1)\n")
    assert _run(["plugins", "--dir", str(tmp_path), "--check"]) == 0
    _plugin(tmp_path / "broken.py", "syntax error ([")
    assert _run(["plugins", "--dir", str(tmp_path), "--check"]) == 1
    # without --check a broken plugin is still reported but exits 0
    assert _run(["plugins", "--dir", str(tmp_path)]) == 0
