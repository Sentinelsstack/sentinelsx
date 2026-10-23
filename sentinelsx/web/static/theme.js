"use strict";

// Interface color selection for the local web console. This file is loaded in
// <head> so the saved choice is applied before the page paints. It is entirely
// client-side: preferences live in localStorage and never reach the server.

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

  function normaliseAccent(value) {
    return /^#[0-9a-f]{6}$/i.test(value || "") ? value.toLowerCase() : "";
  }

  function hexToRgba(hex, alpha) {
    const value = parseInt(hex.slice(1), 16);
    const red = (value >> 16) & 255;
    const green = (value >> 8) & 255;
    const blue = value & 255;
    return "rgba(" + red + ", " + green + ", " + blue + ", " + alpha + ")";
  }

  function shade(hex, factor) {
    const value = parseInt(hex.slice(1), 16);
    const parts = [(value >> 16) & 255, (value >> 8) & 255, value & 255].map(
      function (channel) {
        return Math.max(0, Math.min(255, Math.round(channel * factor)))
          .toString(16)
          .padStart(2, "0");
      }
    );
    return "#" + parts.join("");
  }

  function currentAccent() {
    const value = window
      .getComputedStyle(root)
      .getPropertyValue("--accent")
      .trim();
    return normaliseAccent(value) || "#58a6ff";
  }

  let theme = normaliseTheme(read(THEME_KEY));
  let accent = normaliseAccent(read(ACCENT_KEY));

  function apply() {
    root.setAttribute("data-theme", theme);
    if (accent) {
      root.style.setProperty("--accent", accent);
      root.style.setProperty("--accent-strong", shade(accent, 0.78));
      root.style.setProperty("--accent-soft", hexToRgba(accent, 0.2));
      root.style.setProperty("--accent-faint", hexToRgba(accent, 0.08));
    } else {
      root.style.removeProperty("--accent");
      root.style.removeProperty("--accent-strong");
      root.style.removeProperty("--accent-soft");
      root.style.removeProperty("--accent-faint");
    }
  }

  apply();

  function build() {
    if (document.getElementById("sx-theme-panel")) return;

    const options = THEMES.map(function (name) {
      return (
        '<button type="button" class="theme-option" data-theme="' +
        name +
        '" aria-pressed="false"><span class="swatch" aria-hidden="true"></span>' +
        LABELS[name] +
        "</button>"
      );
    }).join("");

    const control = document.createElement("div");
    control.className = "theme-control";
    control.innerHTML =
      '<section id="sx-theme-panel" class="theme-panel hidden" role="dialog" aria-label="Appearance settings">' +
      '<div class="theme-panel-head"><h2>Appearance</h2>' +
      '<button type="button" class="mini" data-theme-close aria-label="Close appearance settings">&times;</button></div>' +
      '<p class="muted">Choose a color scheme for this browser. Your choice is stored locally.</p>' +
      '<div class="theme-options" role="group" aria-label="Color scheme">' +
      options +
      "</div>" +
      '<div class="theme-accent"><label for="sx-accent">Accent color</label>' +
      '<input id="sx-accent" type="color" aria-label="Accent color">' +
      '<button type="button" class="mini" data-accent-reset>reset</button></div>' +
      "</section>" +
      '<button type="button" class="theme-toggle" aria-expanded="false" aria-controls="sx-theme-panel">' +
      '<span class="theme-swatch" aria-hidden="true"></span><span>Appearance</span></button>';
    document.body.appendChild(control);

    const panel = control.querySelector("#sx-theme-panel");
    const toggle = control.querySelector(".theme-toggle");
    const closeBtn = control.querySelector("[data-theme-close]");
    const accentInput = control.querySelector("#sx-accent");
    const resetBtn = control.querySelector("[data-accent-reset]");
    const choices = Array.prototype.slice.call(
      panel.querySelectorAll(".theme-option")
    );

    function sync() {
      choices.forEach(function (button) {
        button.setAttribute(
          "aria-pressed",
          button.dataset.theme === theme ? "true" : "false"
        );
      });
      accentInput.value = accent || currentAccent();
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

    toggle.addEventListener("click", function () {
      setOpen(panel.classList.contains("hidden"));
    });

    closeBtn.addEventListener("click", function () {
      setOpen(false);
      toggle.focus();
    });

    choices.forEach(function (button) {
      button.addEventListener("click", function () {
        theme = normaliseTheme(button.dataset.theme);
        write(THEME_KEY, theme === "auto" ? "" : theme);
        apply();
        sync();
      });
    });

    accentInput.addEventListener("input", function () {
      accent = normaliseAccent(accentInput.value);
      write(ACCENT_KEY, accent);
      apply();
      sync();
    });

    resetBtn.addEventListener("click", function () {
      accent = "";
      write(ACCENT_KEY, "");
      apply();
      sync();
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !panel.classList.contains("hidden")) {
        setOpen(false);
        toggle.focus();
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

    sync();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", build, { once: true });
  } else {
    build();
  }
})();
