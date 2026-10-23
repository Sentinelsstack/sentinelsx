"use strict";

// Interface color selection for the local web console. This file is loaded in
// <head> so the saved choice is applied before the page paints. It is entirely
// client-side: preferences live in localStorage and never reach the server.
//
// Accessibility notes:
// - theme choices use the ARIA radio-group pattern with roving tabindex and
//   Arrow/Home/End keys;
// - the panel is a labelled, non-modal dialog and restores focus on close;
// - theme and accent changes are announced through a polite live region;
// - --accent-text is derived to keep text on tinted selections at >= 4.5:1.

(function () {
  const root = document.documentElement;
  const THEME_KEY = "sx_theme";
  const ACCENT_KEY = "sx_accent";
  const THEMES = ["auto", "github", "midnight", "ocean", "light", "contrast"];
  const LABELS = {
    auto: "Auto (system)",
    github: "GitHub Dark",
    midnight: "Midnight",
    ocean: "Ocean",
    light: "Light",
    contrast: "High contrast",
  };

  function read(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (err) {
      return null;
    }
  }

  function write(key, value) {
    try {
      if (value) window.localStorage.setItem(key, value);
      else window.localStorage.removeItem(key);
    } catch (err) {
      /* private mode: the choice still applies until the page is reloaded */
    }
  }

  function normaliseTheme(value) {
    return THEMES.indexOf(value) >= 0 ? value : "auto";
  }

  function normaliseHex(value) {
    return /^#[0-9a-f]{6}$/i.test(value || "") ? value.toLowerCase() : "";
  }

  function channels(hex) {
    return [1, 3, 5].map(function (index) {
      return parseInt(hex.slice(index, index + 2), 16);
    });
  }

  function hex(parts) {
    return (
      "#" +
      parts
        .map(function (channel) {
          return Math.max(0, Math.min(255, Math.round(channel)))
            .toString(16)
            .padStart(2, "0");
        })
        .join("")
    );
  }

  function srgb(channel) {
    const value = channel / 255;
    return value <= 0.04045
      ? value / 12.92
      : Math.pow((value + 0.055) / 1.055, 2.4);
  }

  function luminance(hexValue) {
    const rgb = channels(hexValue).map(srgb);
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
  }

  function contrast(a, b) {
    const high = Math.max(luminance(a), luminance(b));
    const low = Math.min(luminance(a), luminance(b));
    return (high + 0.05) / (low + 0.05);
  }

  function rgba(hexValue, alpha) {
    const rgb = channels(hexValue);
    return (
      "rgba(" + rgb[0] + ", " + rgb[1] + ", " + rgb[2] + ", " + alpha + ")"
    );
  }

  function composite(foreground, background, alpha) {
    const front = channels(foreground);
    const back = channels(background);
    return hex(
      front.map(function (channel, index) {
        return channel * alpha + back[index] * (1 - alpha);
      })
    );
  }

  function toward(source, target, amount) {
    const from = channels(source);
    const to = channels(target);
    return hex(
      from.map(function (channel, index) {
        return channel + (to[index] - channel) * amount;
      })
    );
  }

  function shade(hexValue, factor) {
    return hex(
      channels(hexValue).map(function (channel) {
        return channel * factor;
      })
    );
  }

  // Return a variant of the accent that reaches 4.5:1 on the 20% accent tint
  // used by active tabs and selected options.
  function readableAccent(accent, panel) {
    const soft = composite(accent, panel, 0.2);
    if (contrast(accent, soft) >= 4.5) return accent;
    const target = luminance(panel) > 0.5 ? "#000000" : "#ffffff";
    for (let step = 1; step <= 20; step += 1) {
      const candidate = toward(accent, target, step / 20);
      if (contrast(candidate, soft) >= 4.5) return candidate;
    }
    return target;
  }

  let theme = normaliseTheme(read(THEME_KEY));
  let accent = normaliseHex(read(ACCENT_KEY));

  function appliedAccent() {
    return (
      normaliseHex(
        window.getComputedStyle(root).getPropertyValue("--accent").trim()
      ) || "#58a6ff"
    );
  }

  function apply() {
    root.setAttribute("data-theme", theme);
    if (accent) {
      root.style.setProperty("--accent", accent);
      root.style.setProperty("--accent-strong", shade(accent, 0.78));
      root.style.setProperty("--accent-soft", rgba(accent, 0.2));
      root.style.setProperty("--accent-faint", rgba(accent, 0.08));
    } else {
      root.style.removeProperty("--accent");
      root.style.removeProperty("--accent-strong");
      root.style.removeProperty("--accent-soft");
      root.style.removeProperty("--accent-faint");
    }
    const styles = window.getComputedStyle(root);
    const panel =
      normaliseHex(styles.getPropertyValue("--panel").trim()) || "#161b22";
    const active = normaliseHex(styles.getPropertyValue("--accent").trim());
    root.style.setProperty(
      "--accent-text",
      readableAccent(active || "#58a6ff", panel)
    );
  }

  apply();

  // Skip links put focus on <main> only when activated. Keeping a static
  // tabindex="-1" on <main> makes it focusable outside the tab order (which
  // accessibility auditors flag); adding it on demand preserves reliability.
  function enableSkipLinks() {
    const links = document.querySelectorAll(".skip-link");
    Array.prototype.forEach.call(links, function (link) {
      link.addEventListener("click", function (event) {
        const target = document.querySelector(link.getAttribute("href"));
        if (!target) return;
        event.preventDefault();
        target.setAttribute("tabindex", "-1");
        target.focus();
        target.addEventListener(
          "blur",
          function () {
            target.removeAttribute("tabindex");
          },
          { once: true }
        );
      });
    });
  }

  function build() {
    if (document.getElementById("sx-theme-panel")) return;
    const options = THEMES.map(function (name) {
      return (
        '<button type="button" class="theme-option" role="radio" ' +
        'aria-checked="false" tabindex="-1" data-theme="' +
        name +
        '"><span class="swatch" aria-hidden="true"></span>' +
        LABELS[name] +
        "</button>"
      );
    }).join("");

    const control = document.createElement("div");
    control.className = "theme-control";
    control.innerHTML =
      '<section id="sx-theme-panel" class="theme-panel hidden" role="dialog" ' +
      'aria-modal="false" aria-labelledby="sx-theme-title" ' +
      'aria-describedby="sx-theme-hint">' +
      '<div class="theme-panel-head"><h2 id="sx-theme-title">Appearance</h2>' +
      '<button type="button" class="mini" data-theme-close ' +
      'aria-label="Close appearance settings">&times;</button></div>' +
      '<p class="muted" id="sx-theme-hint">Choose a color scheme for this ' +
      "browser. Your choice is stored locally.</p>" +
      '<div class="theme-options" role="radiogroup" ' +
      'aria-labelledby="sx-theme-title">' +
      options +
      "</div>" +
      '<div class="theme-accent"><label for="sx-accent">Accent color</label>' +
      '<input id="sx-accent" type="color" aria-describedby="sx-theme-hint">' +
      '<output id="sx-accent-value" for="sx-accent"></output>' +
      '<button type="button" class="mini" data-accent-reset ' +
      'aria-label="Reset accent color">reset</button></div>' +
      '<p class="sr-only" role="status" aria-live="polite" ' +
      'id="sx-theme-status"></p>' +
      "</section>" +
      '<button type="button" class="theme-toggle" aria-expanded="false" ' +
      'aria-controls="sx-theme-panel" aria-haspopup="dialog">' +
      '<span class="theme-swatch" aria-hidden="true"></span>' +
      "<span>Appearance</span></button>";
    document.body.appendChild(control);

    const panel = control.querySelector("#sx-theme-panel");
    const toggle = control.querySelector(".theme-toggle");
    const closeBtn = control.querySelector("[data-theme-close]");
    const group = control.querySelector(".theme-options");
    const accentInput = control.querySelector("#sx-accent");
    const accentValue = control.querySelector("#sx-accent-value");
    const resetBtn = control.querySelector("[data-accent-reset]");
    const status = control.querySelector("#sx-theme-status");
    const choices = Array.prototype.slice.call(
      panel.querySelectorAll(".theme-option")
    );

    function announce(message) {
      status.textContent = message;
    }

    function sync() {
      choices.forEach(function (button) {
        const selected = button.dataset.theme === theme;
        button.setAttribute("aria-checked", selected ? "true" : "false");
        button.tabIndex = selected ? 0 : -1;
      });
      const shown = accent || appliedAccent();
      accentInput.value = shown;
      accentValue.textContent = shown;
    }

    function selectTheme(name, announceChange) {
      theme = normaliseTheme(name);
      write(THEME_KEY, theme === "auto" ? "" : theme);
      apply();
      sync();
      if (announceChange) announce("Color scheme: " + LABELS[theme]);
    }

    function setOpen(open) {
      panel.classList.toggle("hidden", !open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      if (!open) return;
      const selected =
        choices.filter(function (button) {
          return button.dataset.theme === theme;
        })[0] || choices[0];
      if (selected) selected.focus();
    }

    function closePanel(returnFocus) {
      setOpen(false);
      if (returnFocus) toggle.focus();
    }

    toggle.addEventListener("click", function () {
      const opening = panel.classList.contains("hidden");
      setOpen(opening);
    });

    closeBtn.addEventListener("click", function () {
      closePanel(true);
    });

    choices.forEach(function (button) {
      button.addEventListener("click", function () {
        selectTheme(button.dataset.theme, true);
      });
    });

    // Arrow keys move selection and focus together, as in a native radio group.
    group.addEventListener("keydown", function (event) {
      const current = choices.indexOf(document.activeElement);
      let next = -1;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        next = (current + 1) % choices.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        next = (current - 1 + choices.length) % choices.length;
      } else if (event.key === "Home") {
        next = 0;
      } else if (event.key === "End") {
        next = choices.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      const target = choices[next];
      target.focus();
      selectTheme(target.dataset.theme, true);
    });

    accentInput.addEventListener("input", function () {
      accent = normaliseHex(accentInput.value);
      write(ACCENT_KEY, accent);
      apply();
      sync();
    });

    accentInput.addEventListener("change", function () {
      announce("Accent color " + (accent || appliedAccent()));
    });

    resetBtn.addEventListener("click", function () {
      accent = "";
      write(ACCENT_KEY, "");
      apply();
      sync();
      announce("Accent color reset to the scheme default");
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !panel.classList.contains("hidden")) {
        closePanel(true);
      }
    });

    document.addEventListener("click", function (event) {
      if (
        !panel.classList.contains("hidden") &&
        !control.contains(event.target)
      ) {
        setOpen(false);
      }
    });

    // Keep the derived text color in step when the OS scheme/contrast changes
    // while following "Auto (system)".
    function watch(query) {
      if (!window.matchMedia) return;
      const media = window.matchMedia(query);
      const handler = function () {
        if (theme === "auto") {
          apply();
          sync();
        }
      };
      if (media.addEventListener) media.addEventListener("change", handler);
      else if (media.addListener) media.addListener(handler);
    }

    watch("(prefers-color-scheme: dark)");
    watch("(prefers-contrast: more)");

    sync();
  }

  function init() {
    enableSkipLinks();
    build();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
