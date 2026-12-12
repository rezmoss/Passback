// Passback web UI. Vault text only ever reaches the page through textContent or
// form values; no HTML is built from data.
"use strict";

const $ = (id) => document.getElementById(id);
const HIDE_AFTER_MS = 30000;
let current = null; // id of the item shown
let view = "items";
let pollTimer = null;

/** Build an element: `kids` are nodes or strings (set as text). */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k === "onclick") e.addEventListener("click", v);
    else e.setAttribute(k, v);
  }
  for (const k of kids) {
    if (k === null || k === undefined) continue;
    e.append(typeof k === "string" ? document.createTextNode(k) : k);
  }
  return e;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: {} };
  if (method === "POST") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body || {});
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    return { status: 0, data: { error: "the daemon does not answer" } };
  }
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = {};
  }
  return { status: res.status, data };
}

function show(section) {
  for (const s of ["message", "unlock", "items", "audit", "dashboard"]) $(s).hidden = s !== section;
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("on", t.dataset.view === section);
}

function message(title, text) {
  $("tabs").hidden = true;
  $("lock").hidden = true;
  $("kill").hidden = true;
  $("message-title").textContent = title;
  $("message-text").textContent = text;
  show("message");
}

function notPaired() {
  stopPolling();
  message("Not paired", "Open the web UI from a terminal with `passback ui`. Each link works once, for a minute.");
}

/** Handle the answers every view shares: not paired, locked. True if handled. */
function common(r) {
  if (r.status === 401 && view !== "unlock") {
    notPaired();
    return true;
  }
  if (r.status === 423) {
    showUnlock();
    return true;
  }
  if (r.status === 0) {
    message("No connection", r.data.error);
    return true;
  }
  return false;
}

function showUnlock() {
  view = "unlock";
  $("tabs").hidden = true;
  $("lock").hidden = true;
  $("kill").hidden = false;
  $("state").textContent = "locked";
  $("unlock-error").textContent = "";
  show("unlock");
  $("password").focus();
}

async function unlock(ev) {
  ev.preventDefault();
  const pw = $("password").value;
  $("password").value = "";
  $("unlock-error").textContent = "Unlocking...";
  const r = await api("POST", "/api/unlock", { password: pw });
  if (r.status === 200) {
    open("items");
  } else if (r.status === 401 && r.data.error && !/paired/.test(r.data.error)) {
    $("unlock-error").textContent = r.data.error;
  } else if (!common(r)) {
    $("unlock-error").textContent = r.data.error || "could not unlock";
  }
}

function open(which) {
  view = which;
  $("tabs").hidden = false;
  $("lock").hidden = false;
  $("kill").hidden = false;
  show(which);
  if (which === "items") loadItems();
  if (which === "audit") loadAudit();
  if (which === "dashboard") loadDashboard();
}

// ---------------------------------------------------------------- items

let searchTimer = null;

async function loadItems() {
  const q = $("query").value.trim();
  const r = await api("GET", "/api/items" + (q ? "?q=" + encodeURIComponent(q) : ""));
  if (common(r)) return;
  const list = $("list");
  clear(list);
  if (r.status !== 200) {
    list.append(el("li", { class: "muted" }, r.data.error || "search failed"));
    return;
  }
  if (!r.data.length) list.append(el("li", { class: "muted" }, q ? "Nothing matches." : "No items yet."));
  for (const it of r.data) {
    const li = el(
      "li",
      { onclick: () => loadItem(it.id) },
      el("div", {}, it.title || "(untitled)"),
      el("div", { class: "sub" }, [it.type, it.username, it.url].filter(Boolean).join(" · "))
    );
    if (it.id === current) li.classList.add("on");
    li.dataset.id = it.id;
    list.append(li);
  }
}

function safeLink(url) {
  try {
    const u = new URL(url);
    if (u.protocol === "https:" || u.protocol === "http:") {
      const a = el("a", { target: "_blank", rel: "noopener noreferrer" }, url);
      a.href = u.href;
      return a;
    }
  } catch (e) {
    /* shown as text */
  }
  return document.createTextNode(url);
}

async function loadItem(id) {
  current = id;
  for (const li of document.querySelectorAll("#list li")) li.classList.toggle("on", li.dataset.id === id);
  const r = await api("GET", "/api/items/" + id);
  if (common(r)) return;
  const d = $("detail");
  clear(d);
  if (r.status !== 200) {
    d.append(el("p", { class: "error" }, r.data.error || "cannot show this item"));
    return;
  }
  const it = r.data;
  d.append(el("h1", {}, it.title || "(untitled)"));
  d.append(el("p", { class: "muted" }, [it.type, it.folder].filter(Boolean).join(" · ")));
  if (it.tags && it.tags.length) d.append(el("p", { class: "tags" }, ...it.tags.map((t) => el("span", {}, t))));
  const grid = el("div", { class: "fields" });
  for (const f of it.fields || []) {
    const value = el("span", { class: "value" });
    const actions = el("span", { class: "actions" });
    if (f.concealed) {
      value.textContent = "••••••••";
      value.classList.add("masked");
      actions.append(el("button", { type: "button", onclick: () => reveal(id, f.id, value, false) }, "Reveal"));
      actions.append(el("button", { type: "button", onclick: () => reveal(id, f.id, value, true) }, "Copy"));
    } else {
      value.textContent = f.value === null ? "" : f.value;
    }
    if (f.kind === "totp") {
      actions.append(el("button", { type: "button", onclick: () => totp(id, value) }, "Code"));
    }
    grid.append(el("span", { class: "label" }, f.label + (f.section ? " (" + f.section + ")" : "")), value, actions);
  }
  if (it.urls && it.urls.length) {
    for (const u of it.urls) grid.append(el("span", { class: "label" }, "url"), el("span", { class: "value" }, safeLink(u)), el("span"));
  }
  if (it.has_notes) {
    const notes = el("span", { class: "value masked" }, "••••••••");
    grid.append(
      el("span", { class: "label" }, "notes"),
      notes,
      el("span", { class: "actions" }, el("button", { type: "button", onclick: () => reveal(id, "notes", notes, false) }, "Reveal"))
    );
  }
  d.append(grid);
  if (it.attachments && it.attachments.length) {
    d.append(el("h2", {}, "Attachments"));
    d.append(el("ul", {}, ...it.attachments.map((a) => el("li", {}, a.name + " (" + a.size + " bytes)"))));
  }
  d.append(el("p", { class: "muted" }, "Updated " + new Date(it.updated).toISOString().slice(0, 16).replace("T", " ") + " UTC · version " + it.version));
}

async function reveal(id, field, node, copy) {
  const r = await api("POST", "/api/items/" + id + "/reveal", { field });
  if (common(r)) return;
  if (r.status !== 200) {
    node.textContent = r.data.error || "cannot reveal";
    return;
  }
  if (copy) {
    try {
      await navigator.clipboard.writeText(r.data.value);
      node.textContent = "copied";
    } catch (e) {
      node.textContent = "the browser refused the clipboard";
    }
  } else {
    node.textContent = r.data.value;
    node.classList.remove("masked");
  }
  setTimeout(() => {
    node.textContent = "••••••••";
    node.classList.add("masked");
  }, HIDE_AFTER_MS);
}

async function totp(id, node) {
  const r = await api("POST", "/api/items/" + id + "/totp", {});
  if (common(r)) return;
  node.classList.remove("masked");
  node.textContent = r.status === 200 ? r.data.code + (r.data.remaining ? "  (" + r.data.remaining + " s)" : "") : r.data.error;
  setTimeout(() => {
    node.textContent = "••••••••";
    node.classList.add("masked");
  }, HIDE_AFTER_MS);
}

// ---------------------------------------------------------------- audit

async function loadAudit() {
  const r = await api("GET", "/api/audit?last=500");
  if (common(r)) return;
  const rows = $("audit-rows");
  clear(rows);
  if (r.status !== 200) {
    $("audit-summary").textContent = r.data.error || "the audit log cannot be read";
    return;
  }
  $("audit-summary").textContent =
    r.data.records + " records, " + r.data.checkpoints + " signed checkpoints, chain verified. Newest first.";
  for (const e of r.data.log.slice().reverse()) {
    const tr = el(
      "tr",
      e.confirmed ? {} : { class: "unconfirmed", title: "not yet covered by a signed checkpoint or this device's state" },
      el("td", { class: "mono" }, String(e.seq)),
      el("td", { class: "mono" }, new Date(e.time_ms).toISOString().slice(0, 19).replace("T", " ")),
      el("td", {}, e.action),
      el("td", {}, e.title || (e.item ? e.item.slice(0, 8) : "")),
      el("td", {}, e.client),
      el("td", {}, e.detail)
    );
    rows.append(tr);
  }
}

// ---------------------------------------------------------------- dashboard

function ago(ms) {
  const s = Math.round(ms / 1000);
  return s < 120 ? s + " s" : Math.round(s / 60) + " min";
}

async function loadDashboard() {
  const r = await api("GET", "/api/dashboard");
  if (common(r)) return;
  const d = r.data;
  const facts = $("dash-facts");
  clear(facts);
  for (const [k, v] of [
    ["Vault", d.vault || ""],
    ["State", d.unlocked ? "unlocked" : "locked"],
    ["Locks after", d.lock_after_s + " s without use"],
    ["Daemon", "pid " + d.pid],
    ["Kill switch", d.killed ? "used since the last password unlock" : "not used"],
  ]) {
    facts.append(el("dt", {}, k), el("dd", {}, v));
  }
  const rows = $("dash-sessions");
  clear(rows);
  if (!d.terminal_sessions.length) rows.append(el("tr", {}, el("td", { class: "muted", colspan: "4" }, "None.")));
  for (const s of d.terminal_sessions) {
    rows.append(
      el(
        "tr",
        {},
        el("td", { class: "mono" }, s.session),
        el("td", {}, ago(s.approved_ms_ago) + " ago"),
        el("td", {}, ago(s.idle_ms)),
        el("td", {}, el("button", { type: "button", onclick: () => revoke(s.session) }, "Revoke"))
      )
    );
  }
  $("dash-browsers").textContent = String(d.browser_sessions);
}

async function revoke(session) {
  await api("POST", "/api/sessions/" + session + "/revoke", {});
  loadDashboard();
}

// ---------------------------------------------------------------- state

async function poll() {
  const r = await api("GET", "/api/dashboard");
  if (r.status === 401) return notPaired();
  if (r.status !== 200) return;
  $("state").textContent = r.data.unlocked ? "unlocked" : "locked";
  if (!r.data.unlocked && view !== "unlock") showUnlock();
  if (view === "dashboard") loadDashboard();
}

function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}

async function start() {
  const m = /^#code=([0-9a-f]{64})$/.exec(location.hash);
  if (m) {
    // The code leaves the address bar (and history) before anything else.
    history.replaceState(null, "", "/");
    const r = await api("POST", "/api/pair", { code: m[1] });
    if (r.status !== 200) {
      message("Pairing failed", r.data.error || "run `passback ui` again");
      return;
    }
  }
  const r = await api("GET", "/api/dashboard");
  if (r.status === 401) return notPaired();
  if (r.status !== 200) return message("No connection", r.data.error || "the daemon does not answer");
  if (r.data.unlocked) open("items");
  else showUnlock();
  pollTimer = setInterval(poll, 5000);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const t of document.querySelectorAll(".tab")) t.addEventListener("click", () => open(t.dataset.view));
  $("unlock-form").addEventListener("submit", unlock);
  $("query").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadItems, 200);
  });
  $("lock").addEventListener("click", async () => {
    await api("POST", "/api/lock", {});
    showUnlock();
  });
  $("kill").addEventListener("click", async () => {
    if (!confirm("Kill switch: lock the vault and revoke every approved terminal and browser, this one included?")) return;
    await api("POST", "/api/kill", {});
    stopPolling();
    message("Kill switch used", "Everything is locked and every approval revoked. Run `passback ui` to pair again.");
  });
  start();
});
