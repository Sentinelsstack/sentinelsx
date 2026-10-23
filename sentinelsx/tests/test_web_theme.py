"""Tests for the interface color selection (themes and custom accent)."""

from __future__ import annotations

from pathlib import Path

import pytest

flask = pytest.importorskip("flask")

from sentinelsx.web.server import create_app  # noqa: E402

STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
TEMPLATES = Path(__file__).resolve().parents[1] / "web" / "templates"


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


# -- static assets --------------------------------------------------------------


def test_theme_script_is_served(client) -> None:
    res = client.get("/static/theme.js")
    assert res.status_code == 200
    body = res.get_data(as_text=True)
    assert 'THEME_KEY = "sx_theme"' in body
    assert 'ACCENT_KEY = "sx_accent"' in body
    assert "localStorage" in body
    for scheme in ("auto", "github", "midnight", "ocean", "light", "contrast"):
        assert f'"{scheme}"' in body
    # the page must not need to wait for app.js to build the control
    assert "app.js" not in body


def test_theme_stylesheet_defines_schemes(client) -> None:
    res = client.get("/static/style.css")
    assert res.status_code == 200
    css = res.get_data(as_text=True)
    for scheme in ("midnight", "ocean", "light", "contrast"):
        assert f':root[data-theme="{scheme}"]' in css
    assert "@media (prefers-color-scheme: light)" in css
    assert ':root[data-theme="auto"]' in css
    # tokens used by the custom accent and the appearance panel
    for token in (
        "--accent-strong",
        "--accent-soft",
        "--accent-faint",
        "--sev-low",
        "--sev-high",
        "--sev-critical-bg",
        ".theme-control",
        ".theme-toggle",
        ".theme-panel",
        ".theme-option",
        ".theme-accent",
    ):
        assert token in css


def test_stylesheet_has_no_stale_accent_literals() -> None:
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    # hard-coded tints were replaced by theme variables so schemes can change
    for literal in ("#1f6feb33", "#1f6feb14"):
        assert literal not in css
    assert "background: #8e1519" not in css


# -- every page loads the selector ---------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["/", "/findings", "/targets", "/runs"],
)
def test_pages_include_theme_script(client, path: str) -> None:
    res = client.get(path)
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert "theme.js" in html
    assert html.index("style.css") < html.index("theme.js")


def test_login_template_includes_theme_script() -> None:
    app = create_app()
    with app.test_request_context():
        html = flask.render_template("login.html", error="bad credentials")
    assert "theme.js" in html
    assert html.index("style.css") < html.index("theme.js")
    assert "var(--red)" in html
    assert "#ff6b6b" not in html


def test_every_template_loads_theme_script() -> None:
    templates = sorted(TEMPLATES.glob("*.html"))
    assert len(templates) >= 13
    for template in templates:
        text = template.read_text(encoding="utf-8")
        assert "theme.js" in text, f"{template.name} does not load theme.js"
        assert text.index("style.css") < text.index("theme.js")
        # the selector is built from theme.js alone; pages without app.js still
        # get the appearance control
        assert "theme-control" not in text
