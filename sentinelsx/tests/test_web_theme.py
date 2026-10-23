"""Tests for the interface color selection (themes, accent and accessibility)."""

from __future__ import annotations

import re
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


# -- WCAG helpers ---------------------------------------------------------------


def _rgb(value: str) -> tuple[float, ...]:
    text = value.strip().lstrip("#")
    return tuple(int(text[i : i + 2], 16) / 255 for i in (0, 2, 4))


def _luminance(value: str) -> float:
    def linear(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(channel) for channel in _rgb(value))
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    a, b = _luminance(first), _luminance(second)
    high, low = max(a, b), min(a, b)
    return (high + 0.05) / (low + 0.05)


def _over(foreground: str, background: str) -> str:
    text = foreground.strip().lstrip("#")
    alpha = int(text[6:8], 16) / 255 if len(text) == 8 else 1.0
    front = _rgb("#" + text[:6])
    back = _rgb(background)
    channels = [
        round((front[i] * alpha + back[i] * (1 - alpha)) * 255)
        for i in range(3)
    ]
    return "#" + "".join(f"{channel:02x}" for channel in channels)


def _palettes(css: str) -> list[dict[str, str]]:
    blocks = re.findall(r":root(?:\[data-theme=\"[a-z]+\"\])?\s*\{([^}]*)\}", css)
    palettes: list[dict[str, str]] = []
    for block in blocks:
        tokens = dict(re.findall(r"(--[a-z-]+):\s*([^;]+);", block))
        if "--bg" in tokens and "--panel" in tokens:
            palettes.append(tokens)
    return palettes


def _resolve(tokens: dict[str, str], name: str) -> str:
    value = tokens[name].strip()
    match = re.fullmatch(r"var\((--[a-z-]+)\)", value)
    return tokens[match.group(1)] if match else value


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
    assert "app.js" not in body


def test_theme_script_uses_accessible_widget_patterns(client) -> None:
    body = client.get("/static/theme.js").get_data(as_text=True)
    # radio-group semantics with roving tabindex and arrow-key support
    assert 'role="radiogroup"' in body
    assert 'role="radio"' in body
    assert 'aria-checked' in body
    assert "tabIndex" in body
    for key in ("ArrowRight", "ArrowLeft", "ArrowUp", "ArrowDown", "Home", "End"):
        assert key in body
    # labelled dialog, announced changes, focus return on Escape
    assert 'aria-labelledby="sx-theme-title"' in body
    assert 'aria-describedby="sx-theme-hint"' in body
    assert 'aria-live="polite"' in body
    assert "Escape" in body
    assert "returnFocus" in body or "toggle.focus()" in body
    # readable accent derivation keeps tinted text at 4.5:1
    assert "readableAccent" in body
    assert "4.5" in body
    # skip-link target is focusable only while the link is used
    assert "enableSkipLinks" in body
    assert 'setAttribute("tabindex", "-1")' in body
    assert 'removeAttribute("tabindex")' in body


def test_theme_stylesheet_defines_schemes(client) -> None:
    res = client.get("/static/style.css")
    assert res.status_code == 200
    css = res.get_data(as_text=True)
    for scheme in ("midnight", "ocean", "light", "contrast"):
        assert f':root[data-theme="{scheme}"]' in css
    assert "@media (prefers-color-scheme: light)" in css
    assert '@media (prefers-contrast: more)' in css
    assert ':root[data-theme="auto"]' in css
    for token in (
        "--accent-strong",
        "--accent-soft",
        "--accent-faint",
        "--accent-text",
        "--border-strong",
        "--sev-low",
        "--sev-high",
        "--sev-critical-bg",
        ".theme-control",
        ".theme-toggle",
        ".theme-panel",
        ".theme-option",
        ".theme-accent",
        ".sr-only",
        ".skip-link",
    ):
        assert token in css


def test_stylesheet_accessibility_rules(client) -> None:
    css = client.get("/static/style.css").get_data(as_text=True)
    assert ":focus-visible" in css
    assert "outline: 2px solid var(--accent)" in css
    assert "scroll-padding-bottom" in css
    assert "@media (forced-colors: active)" in css
    assert "min-height: 34px" in css  # theme option target size
    assert "min-height: 24px" in css  # close/reset target size
    assert "max-height: calc(100vh - 96px)" in css  # zoom / short viewport
    # the old global rule removed the keyboard focus ring
    assert "input:focus, select:focus, textarea:focus { outline: none;" not in css


def test_stylesheet_has_no_stale_accent_literals() -> None:
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    for literal in ("#1f6feb33", "#1f6feb14"):
        assert literal not in css
    assert "background: #8e1519" not in css


# -- contrast -------------------------------------------------------------------


def test_every_theme_meets_wcag_aa_contrast() -> None:
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    palettes = _palettes(css)
    assert len(palettes) >= 6  # base, four schemes, auto-light, contrast-auto

    failures: list[str] = []
    for tokens in palettes:
        panel = _resolve(tokens, "--panel")
        checks = [
            ("body text", _resolve(tokens, "--text"), panel, 4.5),
            ("muted text", _resolve(tokens, "--muted"), panel, 4.5),
            ("accent text", _resolve(tokens, "--accent"), panel, 4.5),
            ("accent on tint", _resolve(tokens, "--accent-text"), _over(_resolve(tokens, "--accent-soft"), panel), 4.5),
            ("medium badge", _resolve(tokens, "--yellow"), panel, 4.5),
            ("low badge", _resolve(tokens, "--sev-low"), panel, 4.5),
            ("high badge", _resolve(tokens, "--sev-high"), panel, 4.5),
            ("critical badge", "#ffffff", _resolve(tokens, "--sev-critical-bg"), 4.5),
            ("run button", "#ffffff", "#238636", 4.5),
            ("run button hover", "#ffffff", "#1f883d", 4.5),
            ("control boundary", _resolve(tokens, "--border-strong"), panel, 3.0),
        ]
        for label, foreground, background, minimum in checks:
            value = _contrast(foreground, background)
            if value < minimum:
                failures.append(
                    f"{label}: {foreground} on {background} = {value:.2f} < {minimum}"
                )

    assert not failures, "\n".join(failures)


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


def test_pages_have_skip_link_and_landmarks(client) -> None:
    for path in ("/", "/findings", "/targets", "/runs"):
        html = client.get(path).get_data(as_text=True)
        assert 'class="skip-link" href="#main"' in html
        assert 'id="main"' in html
        assert '<nav id="tabs" aria-label="Primary">' in html
        assert 'lang="en"' in html


def test_active_nav_link_is_announced(client) -> None:
    html = client.get("/targets").get_data(as_text=True)
    assert 'class="tab active" aria-current="page"' in html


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
        assert "theme-control" not in text


def test_every_template_has_accessible_navigation() -> None:
    for template in sorted(TEMPLATES.glob("*.html")):
        text = template.read_text(encoding="utf-8")
        if template.name == "login.html":
            continue
        assert 'class="skip-link" href="#main"' in text, template.name
        assert 'id="main"' in text, template.name
        assert 'aria-label="Primary"' in text, template.name
        # a permanent tabindex="-1" is focusable outside the tab order; it is
        # applied on demand by theme.js when the skip link is activated
        assert '<main id="main" tabindex' not in text, template.name


def test_console_controls_have_accessible_names(client) -> None:
    html = client.get("/").get_data(as_text=True)

    # no orphan labels on the console (every label is associated)
    assert not re.search(r"<label(?![^>]*\bfor=)[^>]*>", html)

    for tag in re.findall(r"<(?:input|select|textarea)\b[^>]*>", html):
        if re.search(r"\baria-label=", tag):
            continue
        match = re.search(r'\bid="([^"]+)"', tag)
        assert match, f"control has neither id nor aria-label: {tag}"
        assert f'for="{match.group(1)}"' in html, f"control has no label: {tag}"

    # the five recon checkboxes ANDI flagged are now label-associated
    for flag in ("passive", "active", "dns", "whois", "zone-transfer"):
        assert f'<label for="recon-{flag}">' in html
        assert f'id="recon-{flag}"' in html


def test_checkbox_targets_are_at_least_24px(client) -> None:
    css = client.get("/static/style.css").get_data(as_text=True)
    block = re.search(r'input\[type="checkbox"\]\s*\{([^}]*)\}', css)
    assert block
    rules = block.group(1)
    assert "width: 24px" in rules
    assert "height: 24px" in rules
    assert "accent-color: var(--accent)" in rules
