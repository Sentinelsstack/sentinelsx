"""Integration tests for the SentinelsX web GUI (offline, fast commands)."""

import pytest

flask = pytest.importorskip("flask")

from sentinelsx.web.server import build_argv, create_app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_index_renders(client):
    res = client.get("/")
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert "SentinelsX" in html
    for cmd in ("recon", "scan", "exploit", "transform"):
        assert f'panel-{cmd}"' in html


def test_index_and_static_show_sentinelstack_logo(client):
    """The SentinelStack logo is embedded in the header and served statically."""
    res = client.get("/")
    assert res.status_code == 200
    assert "logo-img" in res.get_data(as_text=True)
    static = client.get("/static/sentinelsstack_logo.jpg")
    assert static.status_code == 200
    assert static.data[:2] == b"\xff\xd8"  # JPEG magic


def test_login_renders_logo():
    """The login template carries the logo when auth is wired up."""
    import flask

    app = create_app()
    with app.test_request_context():
        html = flask.render_template("login.html", error=None)
    assert "login-logo" in html


def test_run_rejects_unknown_command(client):
    res = client.post("/api/run", json={"command": "rm -rf /"})
    assert res.status_code == 400
    assert "unknown command" in res.get_json()["error"]


def test_run_rejects_admin_command(client):
    res = client.post("/api/run", json={"command": "admin"})
    assert res.status_code == 400


def test_run_transform_list(client):
    res = client.post(
        "/api/run", json={"command": "transform", "options": {"list": True}}
    )
    assert res.status_code == 200
    data = res.get_json()
    assert data["exit_code"] == 0
    assert data["argv"][0] == "transform"


def test_exploits_endpoint(client):
    res = client.get("/api/exploits")
    assert res.status_code == 200
    data = res.get_json()
    assert "result" in data or "output" in data


def test_build_argv_orders_positional_first():
    """The generated argv must be accepted by the real CLI parser."""
    from sentinelsx.cli.main import build_parser

    argv = build_argv("password", {"action": "generate", "word": "summer river 2026"})
    assert argv[0] == "password"
    assert argv[1] == "generate"
    assert "--word" in argv
    # repeatable option: one --word per whitespace-separated value
    assert argv.count("--word") == 3
    build_parser().parse_args(argv)  # must not raise


def test_build_argv_transform_input():
    argv = build_argv("transform", {"input": "SGVsbG8=", "recipe": "from_base64"})
    assert argv == ["transform", "SGVsbG8=", "--recipe", "from_base64"]


def test_build_argv_uses_select_default():
    """A select field falls back to its declared default."""
    argv = build_argv("password", {"word": "", "length": None})
    assert argv == ["password", "lists"]


def test_build_argv_rejects_invalid_select_value():
    """A hand-crafted select value must not smuggle in another sub-action."""
    with pytest.raises(ValueError, match="invalid value"):
        build_argv("password", {"action": "rm -rf", "word": ""})


def test_viewer_cannot_run_online_brute():
    """The role policy (not the form) blocks the online password action."""
    from sentinelsx.web.server import prepare_argv

    with pytest.raises(PermissionError, match="brute"):
        prepare_argv("password", {"action": "brute"}, "", "viewer")
    # operators may run it
    assert prepare_argv("password", {"action": "brute"}, "", "operator") == [
        "password",
        "brute",
    ]


def test_viewer_cannot_pass_extra_arguments():
    """Free-form flags would turn the console into a file-read primitive."""
    from sentinelsx.web.server import prepare_argv

    with pytest.raises(PermissionError):
        prepare_argv("transform", {"input": "x"}, "--input-file C:/secret", "viewer")


def test_extra_arguments_must_be_known_flags():
    """Operators may only pass flags the command actually defines."""
    from sentinelsx.web.server import prepare_argv

    assert prepare_argv("transform", {"input": "x"}, "--verbose", "operator") == [
        "transform",
        "x",
        "--verbose",
    ]
    with pytest.raises(ValueError, match="unsupported option"):
        prepare_argv("transform", {"input": "x"}, "--not-a-flag", "operator")


def test_build_argv_requires_missing_fields():
    # scan's --target is marked required in FORMS; omitting it must fail fast
    with pytest.raises(ValueError, match="--target"):
        build_argv("scan", {"target": "", "ports": None})


def test_build_argv_flags_and_values():
    argv = build_argv(
        "recon",
        {"target": "example.com", "dns": True, "whois": False},
    )
    assert argv == ["recon", "--target", "example.com", "--dns"]
