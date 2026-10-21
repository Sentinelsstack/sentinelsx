"""Tests for layered configuration (defaults -> files -> env -> --config)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinelsx.core import config as C


@pytest.fixture(autouse=True)
def clean_override():
    C.set_config_dir(None)
    yield
    C.set_config_dir(None)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# -- layers --------------------------------------------------------------------


def test_defaults_are_available_without_any_file(tmp_path: Path) -> None:
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.get("network.scan.max_workers") == 100
    assert cfg.get("network.scan.connect_timeout") == 1.0
    assert cfg.get("defensive.severities")[0] == "info"
    layers = [s["layer"] for s in cfg.sources]
    assert layers == ["defaults"]


def test_install_file_overrides_defaults(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network:\n  scan:\n    max_workers: 12\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.get("network.scan.max_workers") == 12
    # siblings from the defaults survive the merge
    assert cfg.get("network.scan.connect_timeout") == 1.0
    assert [s["layer"] for s in cfg.sources] == ["defaults", "install"]


def test_project_file_overrides_install(tmp_path: Path) -> None:
    install = tmp_path / "install"
    _write(install / "settings.yaml", "network:\n  scan:\n    max_workers: 12\n")
    _write(tmp_path / "sentinelsx.yaml", "network:\n  scan:\n    max_workers: 3\n")
    cfg = C.Config(config_dir=install, env={}, project_dir=tmp_path)
    assert cfg.get("network.scan.max_workers") == 3
    assert "project" in [s["layer"] for s in cfg.sources]


def test_hidden_project_file_is_used_as_a_fallback(tmp_path: Path) -> None:
    _write(tmp_path / ".sentinelsx.yaml", "general:\n  app_name: Hidden\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.get("general.app_name") == "Hidden"


def test_environment_overrides_files(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network:\n  scan:\n    max_workers: 12\n")
    env = {
        "SENTINELSX__NETWORK__SCAN__MAX_WORKERS": "4",
        "SENTINELSX__LOGGING__VERBOSE": "true",
        "SENTINELSX__DEFENSIVE__SEVERITIES": "[a, b]",
    }
    cfg = C.Config(config_dir=tmp_path, env=env, project_dir=tmp_path)
    assert cfg.get("network.scan.max_workers") == 4
    assert cfg.get("logging.verbose") is True
    assert cfg.get("defensive.severities") == ["a", "b"]
    assert cfg.sources[-1]["layer"] == "env"


def test_unrelated_environment_variables_are_ignored(tmp_path: Path) -> None:
    env = {
        "SENTINELSX_DATA_DIR": "C:/elsewhere",
        "SENTINELSX_REQUIRE_ENGAGEMENT": "1",
        "PATH": "/usr/bin",
    }
    cfg = C.Config(config_dir=tmp_path, env=env, project_dir=tmp_path)
    assert [s["layer"] for s in cfg.sources] == ["defaults"]


def test_explicit_config_file_has_the_highest_priority(tmp_path: Path) -> None:
    install = tmp_path / "install"
    _write(install / "settings.yaml", "network:\n  scan:\n    max_workers: 12\n")
    explicit = _write(tmp_path / "custom.yaml", "network:\n  scan:\n    max_workers: 2\n")
    C.set_config_dir(explicit)
    cfg = C.Config(config_dir=install, env={}, project_dir=tmp_path)
    # ``config_dir`` was passed explicitly, so the process override is not used
    assert cfg.get("network.scan.max_workers") == 12

    cfg = C.Config(env={}, project_dir=tmp_path)
    assert cfg.get("network.scan.max_workers") == 2
    assert cfg.sources[-1]["layer"] == "explicit"


def test_explicit_config_overrides_the_environment(tmp_path: Path) -> None:
    explicit = _write(tmp_path / "custom.yaml", "web:\n  port: 4444\n")
    C.set_config_dir(explicit)
    cfg = C.Config(config_dir=tmp_path, env={"SENTINELSX__WEB__PORT": "9999"}, project_dir=tmp_path)
    # config_dir was explicit -> env only; use the override path separately
    assert cfg.get("web.port") == 9999
    cfg = C.Config(env={"SENTINELSX__WEB__PORT": "9999"}, project_dir=tmp_path)
    assert cfg.get("web.port") == 4444


def test_missing_explicit_file_is_reported(tmp_path: Path) -> None:
    C.set_config_dir(tmp_path / "nope.yaml")
    cfg = C.Config(env={}, project_dir=tmp_path)
    assert any("not found" in message for message in cfg.load_errors)
    assert cfg.errors()  # validation surfaces it as an error
    # defaults still work
    assert cfg.get("network.scan.max_workers") == 100


def test_malformed_yaml_does_not_raise(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network: [unclosed\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.load_errors
    assert cfg.get("network.scan.max_workers") == 100


def test_non_mapping_yaml_is_rejected(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "- just\n- a list\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert any("top level" in message for message in cfg.load_errors)


def test_invalid_environment_value_is_reported(tmp_path: Path) -> None:
    cfg = C.Config(
        config_dir=tmp_path,
        env={"SENTINELSX__X__Y": "[unclosed"},
        project_dir=tmp_path,
    )
    assert cfg.load_errors


def test_empty_environment_path_is_reported(tmp_path: Path) -> None:
    cfg = C.Config(
        config_dir=tmp_path, env={"SENTINELSX__": "1"}, project_dir=tmp_path
    )
    assert any("empty configuration path" in message for message in cfg.load_errors)


def test_same_file_in_two_layers_is_merged_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """install and user can resolve to the same file (non-redirected data dir)."""
    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path))
    install = tmp_path / "config"
    _write(install / "settings.yaml", "web:\n  port: 7777\n")
    cfg = C.Config(config_dir=install, env={}, project_dir=tmp_path)
    paths = [s["path"] for s in cfg.sources if s["path"]]
    assert len(paths) == 1
    assert cfg.get("web.port") == 7777


# -- validation ----------------------------------------------------------------


def test_valid_configuration_has_no_problems(tmp_path: Path) -> None:
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.validate() == []


def test_wrong_type_is_an_error(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network:\n  scan:\n    max_workers: lots\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    problems = cfg.validate()
    assert any("error: network.scan.max_workers" in p for p in problems)
    assert cfg.errors()


def test_a_float_is_accepted_where_a_number_is_expected(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network:\n  scan:\n    connect_timeout: 2\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert cfg.validate() == []


def test_bool_is_not_accepted_as_an_int(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "network:\n  scan:\n    max_workers: true\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    assert any("must be int" in p for p in cfg.validate())


def test_unknown_key_is_a_warning_not_an_error(tmp_path: Path) -> None:
    _write(tmp_path / "settings.yaml", "myplugin:\n  enabled: true\n")
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    problems = cfg.validate()
    assert any(p.startswith("warning: unknown setting myplugin.enabled") for p in problems)
    assert cfg.errors() == []


def test_shipped_settings_file_passes_validation() -> None:
    """The template shipped with the package must satisfy its own schema."""
    cfg = C.Config(env={})
    assert cfg.errors() == []


# -- accessors -----------------------------------------------------------------


def test_flat_and_as_dict_agree(tmp_path: Path) -> None:
    cfg = C.Config(config_dir=tmp_path, env={}, project_dir=tmp_path)
    flat = cfg.flat()
    assert flat["network.scan.max_workers"] == 100
    assert cfg.as_dict()["network"]["scan"]["max_workers"] == 100
    # as_dict is a copy (mutating it cannot corrupt the config)
    cfg.as_dict()["network"]["scan"]["max_workers"] = 1
    assert cfg.get("network.scan.max_workers") == 100


def test_deep_merge_does_not_mutate_inputs() -> None:
    base = {"a": {"b": 1, "c": 2}}
    override = {"a": {"b": 9}}
    merged = C.deep_merge(base, override)
    assert merged == {"a": {"b": 9, "c": 2}}
    assert base == {"a": {"b": 1, "c": 2}}


# -- CLI -----------------------------------------------------------------------


def _run(argv: list[str]) -> tuple[int, str]:
    import io
    from contextlib import redirect_stdout

    from sentinelsx.cli.main import main

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = int(main(argv) or 0)
    return code, buffer.getvalue()


def test_cli_show_and_key_lookup(tmp_path: Path) -> None:
    C.set_config_dir(_write(tmp_path / "c.yaml", "web:\n  port: 7777\n"))
    code, out = _run(["config", "show", "--key", "web.port"])
    assert code == 0
    assert "7777" in out


def test_cli_missing_key_exits_1(tmp_path: Path) -> None:
    C.set_config_dir(_write(tmp_path / "c.yaml", "web:\n  port: 7777\n"))
    code, _ = _run(["config", "show", "--key", "no.such.key"])
    assert code == 1


def test_cli_check_reports_errors(tmp_path: Path) -> None:
    C.set_config_dir(_write(tmp_path / "c.yaml", "web:\n  port: not-a-number\n"))
    code, out = _run(["config", "check"])
    assert code == 1
    assert "web.port" in out

    C.set_config_dir(_write(tmp_path / "ok.yaml", "web:\n  port: 7777\n"))
    code, out = _run(["config", "check"])
    assert code == 0
    assert "valid" in out


def test_cli_sources_and_json(tmp_path: Path) -> None:
    C.set_config_dir(_write(tmp_path / "c.yaml", "web:\n  port: 7777\n"))
    code, out = _run(["config", "sources", "--json"])
    assert code == 0
    payload = json.loads(out)
    assert [layer["layer"] for layer in payload] == ["defaults", "explicit"]


def test_cli_path_lists_layers(tmp_path: Path) -> None:
    explicit = _write(tmp_path / "c.yaml", "web:\n  port: 7777\n")
    C.set_config_dir(explicit)
    code, out = _run(["config", "path", "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["settings_path"] == str(explicit)
    assert any(layer["layer"] == "explicit" for layer in payload["layers"])
