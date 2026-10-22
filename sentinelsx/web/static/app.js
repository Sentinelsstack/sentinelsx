"use strict";

// -- auth helpers (active when the server runs with --auth) ---------------------
// On non-auth servers these helpers are harmless no-ops.

function csrfHeaders(extra) {
  const m = document.cookie.match(/(?:^|;\s*)sx_csrf=([^;]+)/);
  const headers = { "Content-Type": "application/json", ...(extra || {}) };
  if (m) headers["X-SX-CSRF"] = decodeURIComponent(m[1]);
  return headers;
}

function ensureAuth(res) {
  if (res.status === 401) {
    window.location.href = "/login";
    throw new Error("authentication required");
  }
  return res;
}

const logoutBtn = document.getElementById("logout-btn");
if (logoutBtn) {
  logoutBtn.addEventListener("click", async () => {
    try {
      await fetch("/api/logout", {
        method: "POST",
        headers: csrfHeaders(),
      });
    } catch (err) {
      /* the cookies are what matters; continue to the login page */
    }
    window.location.href = "/login";
  });
}

const results = document.getElementById("results");
const output = document.getElementById("output");
let activeTab = null;

function selectTab(cmd) {
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("active", t.dataset.cmd === cmd)
  );
  document.querySelectorAll(".form-panel, #intro, #panel-handler-session").forEach((p) =>
    p.classList.add("hidden")
  );
  const panel = document.getElementById(`panel-${cmd}`);
  if (panel) panel.classList.remove("hidden");
  // the handler tab carries the interactive sessions panel as well
  const sessionsPanel = document.getElementById("panel-handler-session");
  if (sessionsPanel) sessionsPanel.classList.toggle("hidden", cmd !== "handler");
  activeTab = cmd;
  if (cmd === "handler") refreshSessions();
}

document.querySelectorAll(".tab").forEach((tab) =>
  tab.addEventListener("click", () => selectTab(tab.dataset.cmd))
);

function optionValue(form, flag) {
  const el = form.querySelector(`[data-flag="${flag}"]`);
  if (!el) return undefined;
  if (el.type === "checkbox") return el.checked ? true : undefined;
  return el.value;
}

async function runCommand(cmd, form) {
  const options = {};
  form.querySelectorAll("[data-flag]").forEach((el) => {
    const key = el.dataset.flag.replace(/^[-_]+/, "").replace(/-/g, "_");
    if (el.type === "checkbox") {
      if (el.checked) options[key] = true;
    } else if (el.value !== "") {
      options[key] = el.value;
    }
  });

  const body = { command: cmd, options };
  const extra = form.querySelector(".extra-args");
  if (extra && extra.value.trim()) body.extra_args = extra.value.trim();

  const btn = form.querySelector(".run-btn");
  const spinner = form.querySelector(".spinner");
  btn.disabled = true;
  spinner.classList.remove("hidden");

  try {
    const res = ensureAuth(
      await fetch("/api/run", {
        method: "POST",
        headers: csrfHeaders(),
        body: JSON.stringify(body),
      })
    );
    const data = await res.json();
    let text = `$ sentinelsx ${(data.argv || []).join(" ")}\n\n`;
    if (data.error) text += `ERROR: ${data.error}\n`;
    else {
      text += data.output || "";
      if (typeof data.exit_code === "number" && data.exit_code !== 0)
        text += `\n[exit code: ${data.exit_code}]`;
    }
    output.textContent = text;
    results.classList.remove("hidden");
    results.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    output.textContent =
      `Request failed: ${err}\n\nThe browser could not reach the ` +
      `SentinelsX web server. Start it in a terminal with ` +
      `"sentinelsx web" (or reload this page after restarting).`;
    results.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

document.querySelectorAll(".tool-form").forEach((form) =>
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    runCommand(form.dataset.cmd, form);
  })
);

document.getElementById("clear-results").addEventListener("click", () => {
  results.classList.add("hidden");
  output.textContent = "";
});

// -- background jobs ---------------------------------------------------------

function collectOptions(form) {
  const options = {};
  form.querySelectorAll("[data-flag]").forEach((el) => {
    const key = el.dataset.flag.replace(/^[-_]+/, "").replace(/-/g, "_");
    if (el.type === "checkbox") {
      if (el.checked) options[key] = true;
    } else if (el.value !== "") {
      options[key] = el.value;
    }
  });
  return options;
}

async function pollJobLoop(jobId) {
  for (;;) {
    const res = ensureAuth(
      await fetch(`/api/jobs/${jobId}`)
    );
    if (!res.ok) {
      output.textContent = `job ${jobId}: poll failed (${res.status})`;
      return;
    }
    const data = await res.json();
    let text = `$ sentinelsx ${(data.argv || []).join(" ")}\n[background job ${data.id} - ${data.status}${data.cancel_requested ? " (cancel requested)" : ""}]\n\n`;
    text += (data.output || []).join("\n");
    if (data.error) text += `\n\nERROR: ${data.error}`;
    if (typeof data.exit_code === "number") text += `\n\n[exit code: ${data.exit_code}]`;
    output.textContent = text;
    if (data.status !== "queued" && data.status !== "running") return;
    await new Promise((resolve) => setTimeout(resolve, 800));
  }
}

// Follow a job over SSE. Resolves true when the stream reported "end",
// false when it timed out / failed (the caller then falls back to polling).
function streamJob(jobId) {
  return new Promise((resolve) => {
    if (typeof EventSource === "undefined") {
      resolve(false);
      return;
    }
    const source = new EventSource(`/api/jobs/${jobId}/stream`);
    let lines = [];
    let state = "queued";
    let settled = false;
    const finish = (completed) => {
      if (settled) return;
      settled = true;
      source.close();
      resolve(completed);
    };
    const render = () => {
      output.textContent =
        `[background job ${jobId} - ${state}]\n\n` + lines.join("\n");
    };
    source.addEventListener("output", (event) => {
      try {
        const item = JSON.parse(event.data);
        if (typeof item.line === "string") lines[item.index] = item.line;
      } catch (err) {
        return;
      }
      render();
    });
    source.addEventListener("status", (event) => {
      try {
        state = JSON.parse(event.data).status || "running";
      } catch (err) {
        state = "running";
      }
      render();
    });
    source.addEventListener("end", () => finish(true));
    source.addEventListener("timeout", () => finish(false));
    source.onerror = () => finish(false);
  });
}

async function pollJob(jobId, cmd, bgBtn) {
  bgBtn.disabled = true;
  results.classList.remove("hidden");
  try {
    const streamed = await streamJob(jobId);
    // One final snapshot carries argv/error/exit code; after a failed stream
    // the same helper keeps polling until the job finishes.
    if (!streamed) output.textContent = `[background job ${jobId} - reconnecting]\n`;
    await pollJobLoop(jobId);
  } catch (err) {
    output.textContent = `polling failed: ${err}`;
  } finally {
    bgBtn.disabled = false;
    results.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

document.querySelectorAll(".bg-btn").forEach((btn) =>
  btn.addEventListener("click", async () => {
    const cmd = btn.dataset.cmd;
    const form = document.querySelector(`.tool-form[data-cmd="${cmd}"]`);
    const body = { command: cmd, options: collectOptions(form) };
    const extra = form.querySelector(".extra-args");
    if (extra && extra.value.trim()) body.extra_args = extra.value.trim();

    btn.disabled = true;
    try {
      const res = ensureAuth(
        await fetch("/api/jobs", {
          method: "POST",
          headers: csrfHeaders(),
          body: JSON.stringify(body),
        })
      );
      const data = await res.json();
      if (!res.ok) {
        output.textContent = `job submit failed: ${data.error || res.status}`;
        results.classList.remove("hidden");
        btn.disabled = false;
        return;
      }
      pollJob(data.id, cmd, btn);
    } catch (err) {
      output.textContent = `submit failed: ${err}`;
      results.classList.remove("hidden");
      btn.disabled = false;
    }
  })
);

selectTab(document.querySelector(".tab")?.dataset.cmd);

// -- interactive handler sessions --------------------------------------------

async function refreshSessions() {
  const listEl = document.getElementById("sel-list");
  const statusEl = document.getElementById("sel-status");
  if (!listEl || !statusEl) return;
  try {
    const status = await ensureAuth(await fetch("/api/listener")).json();
    statusEl.textContent = status.listening
      ? `listening on ${status.address} (${status.active_sessions} active, ${status.sessions_opened_total} total)`
      : "listener stopped";
    statusEl.classList.toggle("warn", status.listening === false);
    const data = await ensureAuth(await fetch("/api/sessions?include_closed=1")).json();
    if (!data.length) {
      listEl.textContent = "no sessions yet";
      return;
    }
    listEl.innerHTML = "";
    data.forEach((s) => {
      const li = document.createElement("li");
      li.textContent =
        `#${s.id} ${s.peer} (${s.origin}, ${s.alive ? "alive" : "closed"}, ` +
        `opened ${new Date(s.created_at * 1000).toLocaleTimeString()})`;
      li.className = s.alive ? "session-alive" : "session-dead";
      listEl.appendChild(li);
    });
  } catch (err) {
    listEl.textContent =
      `refresh failed: ${err} - is "sentinelsx web" running?`;
  }
}

async function handlerAction(id, method, body) {
  const res = ensureAuth(
    await fetch(id, {
      method,
      headers: csrfHeaders(),
      body: body ? JSON.stringify(body) : undefined,
    })
  );
  return res.json();
}

function reportNetworkError(err) {
  results.classList.remove("hidden");
  output.textContent =
    `Request failed: ${err}\n\nThe browser could not reach the ` +
    `SentinelsX web server. Start it in a terminal with ` +
    `"sentinelsx web" (or reload this page after restarting).\n`;
}

const selRun = async () => {
  const sid = Number(document.getElementById("sel-cmd-id").value || 0);
  const cmd = document.getElementById("sel-cmd").value.trim();
  const timeout = Number(document.getElementById("sel-cmd-timeout").value || 5);
  if (!sid || !cmd) return;
  try {
    const data = await handlerAction(`/api/session/${sid}/run`, "POST", {
      command: cmd,
      timeout,
    });
    results.classList.remove("hidden");
    output.textContent =
      data.error
        ? `ERROR: ${data.error}`
        : `$ ${cmd}\n${(data.output || "(no output)").trimEnd()}\n`;
  } catch (err) {
    reportNetworkError(err);
  }
};

const selClose = async () => {
  const sid = Number(document.getElementById("sel-cmd-id").value || 0);
  if (!sid) return;
  try {
    await handlerAction(`/api/session/${sid}/close`, "POST");
    document.getElementById("sel-cmd").value = "";
    await refreshSessions();
  } catch (err) {
    reportNetworkError(err);
  }
};

document.getElementById("sel-start").addEventListener("click", async () => {
  const lport = document.getElementById("sel-bind-port").value;
  const body = lport ? { lport: Number(lport) } : {};
  try {
    const data = await handlerAction("/api/listener", "POST", body);
    if (data.error) {
      results.classList.remove("hidden");
      output.textContent = `ERROR: ${data.error}\n`;
    }
  } catch (err) {
    reportNetworkError(err);
  }
  refreshSessions();
});
document.getElementById("sel-stop").addEventListener("click", async () => {
  try {
    await handlerAction("/api/listener", "DELETE");
  } catch (err) {
    reportNetworkError(err);
  }
  refreshSessions();
});
document.getElementById("sel-bind").addEventListener("click", async () => {
  const host = document.getElementById("sel-bind-host").value.trim();
  const port = Number(document.getElementById("sel-bind-port").value || 0);
  if (!host || !port) return;
  try {
    const data = await handlerAction("/api/sessions", "POST", {
      action: "bind",
      host,
      port,
    });
    if (data.error) {
      results.classList.remove("hidden");
      output.textContent = `ERROR: ${data.error}\n`;
    }
  } catch (err) {
    reportNetworkError(err);
  }
  refreshSessions();
});
document.getElementById("sel-refresh").addEventListener("click", refreshSessions);
document.getElementById("sel-run").addEventListener("click", selRun);
document.getElementById("sel-close").addEventListener("click", selClose);
setInterval(() => {
  if (activeTab === "handler") refreshSessions();
}, 4000);

