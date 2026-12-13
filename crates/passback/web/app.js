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

// The session token from pairing. Kept per tab and per origin (port included);
// never a cookie, which every localhost port would receive.
const TOKEN_KEY = "passback-session";

function authHeaders(extra) {
  const h = Object.assign({}, extra || {});
  const t = sessionStorage.getItem(TOKEN_KEY);
  if (t) h["Authorization"] = "Bearer " + t;
  return h;
}

async function api(method, path, body) {
  const gen = screenGen;
  const r = await apiCall(method, path, body);
  // The screen was wiped (lock, kill switch, unpaired) while this was out: its answer
  // is dropped (status -1, handled by `common`), never shown.
  if (gen !== screenGen) return { status: -1, data: {} };
  return r;
}

async function apiCall(method, path, body) {
  const opts = { method, credentials: "omit", headers: authHeaders() };
  if (method === "POST") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body || {});
  }
  // A request that hangs counts as no answer (so a stalled daemon still wipes the
  // page at the next poll).
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  opts.signal = ctl.signal;
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    return { status: 0, data: { error: "the daemon does not answer" } };
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = {};
  }
  return { status: res.status, data };
}

// Moves on whenever the screen is wiped (lock, kill switch, unpaired): an answer
// to a request made before that is dropped instead of shown.
let screenGen = 0;

/** Remove everything from the vault on screen: open dialogs (large type, QR, a
 * password being typed), the item shown or being edited (typed secrets included),
 * the list, the reports and the log. */
function wipeScreen() {
  screenGen++;
  closeModal();
  current = null;
  clear($("detail"));
  $("detail").append(el("p", { class: "muted" }, "Select an item."));
  for (const id of ["list", "audit-rows", "audit-summary", "rep-health", "rep-expiry", "rep-dups", "dash-facts", "dash-sessions", "dash-browsers"]) {
    const n = $(id);
    if (n) clear(n);
  }
  // Every form, the unlock ones too: a password or PIN typed and not sent stays
  // nowhere.
  for (const f of document.querySelectorAll("form")) f.reset();
  $("query").value = "";
}

function show(section) {
  if (section === "message" || section === "unlock") wipeScreen();
  for (const s of ["message", "unlock", "items", "reports", "audit", "dashboard"]) $(s).hidden = s !== section;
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
  sessionStorage.removeItem(TOKEN_KEY);
  message("Not paired", "Open the web UI from a terminal with `passback ui`. Each link works once, for a minute.");
}

/** Handle the answers every view shares: not paired, locked. True if handled. */
function common(r) {
  if (r.status === -1) return true;
  if (r.status === 401 && view !== "unlock") {
    notPaired();
    return true;
  }
  if (r.status === 423) {
    showUnlock();
    return true;
  }
  if (r.status === 0) {
    view = "offline";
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
  showQuick();
  showPasskeyUnlock();
}

/** Offer quick unlock (Touch ID or PIN) if it is on for this vault on this device. */
async function showQuick() {
  const r = await api("GET", "/api/dashboard");
  const kind = r.status === 200 ? r.data.quick_unlock : null;
  $("quick").hidden = !kind;
  if (!kind) return;
  $("quick").dataset.kind = kind;
  $("quick-pin").hidden = kind !== "pin";
  $("quick-text").textContent =
    kind === "pin" ? "Or the quick unlock PIN set up on this device:" : "Or Touch ID on this Mac:";
  $("quick-go").textContent = kind === "pin" ? "Unlock with PIN" : "Unlock with Touch ID";
}

async function quickUnlock(ev) {
  ev.preventDefault();
  const kind = $("quick").dataset.kind;
  const pin = $("quick-pin").value;
  $("quick-pin").value = "";
  $("unlock-error").textContent = kind === "pin" ? "Unlocking..." : "Touch the sensor on this Mac...";
  const r = await api("POST", "/api/unlock", { quick: true, pin });
  if (r.status === 200) {
    open("items");
  } else if (!(r.status === 401 && /paired/.test(r.data.error || "")) || !common(r)) {
    $("unlock-error").textContent = r.data.error || "quick unlock did not work";
    showQuick();
  }
}

// ---------------------------------------------------------------- passkeys

const fromHex = (h) => new Uint8Array(h.match(/../g).map((b) => parseInt(b, 16)));
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

/** The passkey's PRF output for our input, asking for `id` (or any passkey). */
async function passkeyPrf(info, id) {
  const a = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: info.rp_id,
      allowCredentials: [{ type: "public-key", id: fromHex(id) }],
      userVerification: "required",
      extensions: { prf: { eval: { first: fromHex(info.salt) } } },
    },
  });
  const out = a.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error("this passkey or browser doesn't support the PRF extension");
  return toHex(out);
}

async function showPasskeyUnlock() {
  const r = await api("GET", "/api/passkey");
  $("passkey-unlock").hidden = !(r.status === 200 && r.data.credential_id && window.PublicKeyCredential);
}

async function passkeyUnlock() {
  $("unlock-error").textContent = "Waiting for the passkey...";
  try {
    const info = (await api("GET", "/api/passkey")).data;
    const prf = await passkeyPrf(info, info.credential_id);
    const r = await api("POST", "/api/unlock", { quick: "passkey", prf, epoch: info.epoch });
    if (r.status === 200) return open("items");
    if (!common(r)) $("unlock-error").textContent = r.data.error || "the passkey did not unlock the vault";
  } catch (e) {
    $("unlock-error").textContent = "Passkey: " + e.message;
  }
  showPasskeyUnlock();
}

async function loadPasskey() {
  const r = await api("GET", "/api/passkey");
  if (r.status !== 200) return;
  const on = !!r.data.credential_id;
  $("passkey-state").textContent = on
    ? "On for this vault on this device, until " + new Date(r.data.expires_ms).toLocaleString() + "."
    : window.PublicKeyCredential
    ? "Off. A passkey with the PRF extension (a security key, iCloud Keychain, Android) can unlock the vault in this browser instead of the master password, for 14 days."
    : "This browser has no passkey support.";
  $("passkey-add").hidden = on || !window.PublicKeyCredential;
  $("passkey-remove").hidden = !on;
}

async function addPasskey() {
  $("passkey-error").textContent = "";
  const gen = screenGen;
  // The epoch first: a lock (and unlock) while the password dialog or the passkey
  // prompt is open makes the enrolment fail instead of using a password from before.
  const first = await api("GET", "/api/passkey");
  if (first.status !== 200 || gen !== screenGen) return;
  const info = first.data;
  const pw = await askPassword("Setting up passkey unlock needs the master password.");
  if (pw === null || gen !== screenGen) return;
  try {
    const salt = fromHex(info.salt);
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { id: info.rp_id, name: "Passback" },
        user: { id: fromHex(info.user_id), name: "Passback vault", displayName: "Passback vault" },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: { userVerification: "required", residentKey: "discouraged" },
        extensions: { prf: { eval: { first: salt } } },
      },
    });
    const ext = cred.getClientExtensionResults().prf;
    if (!ext || ext.enabled === false) throw new Error("this passkey doesn't support the PRF extension");
    const id = toHex(cred.rawId);
    const prf = ext.results?.first ? toHex(ext.results.first) : await passkeyPrf(info, id);
    // Locked while the passkey prompt was up: the password typed before stays unused.
    if (gen !== screenGen) return;
    const r = await api("POST", "/api/passkey/enroll", { password: pw, credential_id: id, prf, epoch: info.epoch });
    if (r.status !== 200 && !common(r)) $("passkey-error").textContent = r.data.error || "could not turn it on";
  } catch (e) {
    $("passkey-error").textContent = "Passkey: " + e.message;
  }
  loadPasskey();
}

async function removePasskey() {
  await api("POST", "/api/passkey/remove", {});
  loadPasskey();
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
  if (which === "reports") loadReports();
  if (which === "dashboard") loadDashboard();
}

// ---------------------------------------------------------------- items

let searchTimer = null;

async function loadItems() {
  const q = $("query").value.trim();
  const trash = $("show-trash").checked;
  const r = await api("GET", "/api/items" + (trash ? "?trash=1" : q ? "?q=" + encodeURIComponent(q) : ""));
  if (common(r)) return;
  const list = $("list");
  clear(list);
  if (r.status !== 200) {
    list.append(el("li", { class: "muted" }, r.data.error || "search failed"));
    return;
  }
  if (!r.data.length) list.append(el("li", { class: "muted" }, trash ? "The trash is empty." : q ? "Nothing matches." : "No items yet."));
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
  const meta = el("p", { class: "muted" }, [it.type, it.folder].filter(Boolean).join(" · ") + " ");
  if (it.reprompt) meta.append(el("span", { class: "badge", title: "Asks for the master password again" }, "re-prompt"));
  if (it.trashed) meta.append(el("span", { class: "badge" }, "in the trash"));
  d.append(meta);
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
    actions.append(el("button", { type: "button", title: "Large type", onclick: () => big(id, f.id, "large") }, "Aa"));
    actions.append(el("button", { type: "button", title: "QR code", onclick: () => big(id, f.id, "qr") }, "QR"));
    if (f.kind === "totp") {
      actions.append(el("button", { type: "button", onclick: () => totp(id, f.id, value) }, "Code"));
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
  const links = (it.links || []).concat((it.linked_from || []).map((l) => Object.assign({ from: true }, l)));
  if (links.length) {
    d.append(el("h2", {}, "Linked items"));
    d.append(
      el(
        "ul",
        {},
        ...links.map((l) =>
          el(
            "li",
            {},
            l.title === null
              ? el("span", { class: "muted" }, l.id.slice(0, 8) + " (gone)")
              : el("button", { type: "button", class: "link", onclick: () => loadItem(l.id) }, l.title),
            l.from ? el("span", { class: "muted" }, " (links here)") : null
          )
        )
      )
    );
  }
  if (it.attachments && it.attachments.length) {
    d.append(el("h2", {}, "Attachments"));
    d.append(
      el(
        "ul",
        {},
        ...it.attachments.map((a) =>
          el("li", {}, a.name + " (" + a.size + " bytes) ", el("button", { type: "button", onclick: () => download(id, a) }, "Download"))
        )
      )
    );
  }
  const buttons = el("div", { class: "buttons" });
  if (it.trashed) {
    buttons.append(el("button", { type: "button", onclick: () => act(id, "restore") }, "Restore"));
    buttons.append(
      el(
        "button",
        { type: "button", class: "danger", onclick: () => confirm("Purge this item? Its content is erased for good.") && act(id, "purge") },
        "Purge"
      )
    );
  } else {
    buttons.append(el("button", { type: "button", onclick: () => editItem(it) }, "Edit"));
    buttons.append(el("button", { type: "button", onclick: () => act(id, "trash") }, "Move to trash"));
  }
  buttons.append(el("button", { type: "button", onclick: () => showHistory(id) }, "History"));
  d.append(buttons);
  d.append(el("p", { class: "muted" }, "Updated " + new Date(it.updated).toISOString().slice(0, 16).replace("T", " ") + " UTC · version " + it.version));
}

async function act(id, action) {
  const r = await api("POST", "/api/items/" + id + "/" + action, {});
  if (common(r)) return;
  if (r.status !== 200) return alert(r.data.error || action + " failed");
  if (action === "purge") {
    current = null;
    clear($("detail"));
  } else {
    loadItem(id);
  }
  loadItems();
}

/** A sensitive call; asks for the master password if the item wants it again. */
async function guarded(path, body) {
  const gen = screenGen;
  let r = await api("POST", path, body);
  if (r.status === -1) return null;
  if (r.status === 428 && r.data.reprompt) {
    const pw = await askPassword("This item asks for the master password again.");
    if (pw === null || gen !== screenGen) return null;
    r = await api("POST", path, Object.assign({ password: pw }, body));
  }
  if (common(r)) return null;
  // Locked or unpaired while the request was out: show nothing.
  if (gen !== screenGen) return null;
  return r;
}

function askPassword(why) {
  return new Promise((resolve) => {
    const input = el("input", { type: "password", autocomplete: "off", placeholder: "Master password" });
    const done = (v) => {
      modalCancel = null;
      closeModal();
      resolve(v);
    };
    const form = el("form", {}, input, el("button", { type: "submit" }, "OK"), el("button", { type: "button", onclick: () => done(null) }, "Cancel"));
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      done(input.value);
    });
    openModal(el("p", {}, why), form);
    // Closed any other way (a wipe, another dialog): the caller gets no password.
    modalCancel = () => resolve(null);
    input.focus();
  });
}

// The timer that hides what a dialog shows, and what to do if a dialog waiting for
// an answer is closed some other way: both belong to the dialog open now.
let modalTimer = null;
let modalCancel = null;

function openModal(...kids) {
  clearTimeout(modalTimer);
  modalTimer = null;
  if (modalCancel) {
    const c = modalCancel;
    modalCancel = null;
    c();
  }
  const box = $("modal-box");
  clear(box);
  for (const k of kids) box.append(k);
  $("modal").hidden = false;
}

function closeModal() {
  clearTimeout(modalTimer);
  modalTimer = null;
  clear($("modal-box"));
  $("modal").hidden = true;
  if (modalCancel) {
    const c = modalCancel;
    modalCancel = null;
    c();
  }
}

async function big(id, field, show) {
  const r = await guarded("/api/items/" + id + "/reveal", { field, show });
  if (!r) return;
  if (r.status !== 200) return alert(r.data.error || "cannot show this value");
  const close = el("button", { type: "button", onclick: closeModal }, "Close");
  if (show === "qr") {
    const size = r.data.qr.size;
    const scale = 8;
    const quiet = 4;
    const c = el("canvas", { class: "qr" });
    c.width = c.height = (size + 2 * quiet) * scale;
    const g = c.getContext("2d");
    g.fillStyle = "#fff";
    g.fillRect(0, 0, c.width, c.height);
    g.fillStyle = "#000";
    r.data.qr.rows.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) if (row[x] === "1") g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    });
    openModal(c, el("div", { class: "buttons" }, close));
  } else {
    const wrap = el("div", { class: "large" });
    r.data.characters.forEach((ch, i) => wrap.append(el("div", {}, el("div", { class: "ch" }, ch), el("div", { class: "pos" }, String(i + 1)))));
    openModal(wrap, el("div", { class: "buttons" }, close));
  }
  modalTimer = setTimeout(closeModal, HIDE_AFTER_MS);
}

async function download(id, a) {
  const gen = screenGen;
  const res = await fetch("/api/items/" + id + "/attachment", {
    method: "POST",
    credentials: "omit",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ attachment: a.id, name: a.name }),
  });
  if (gen !== screenGen) return;
  if (res.status === 428) {
    const pw = await askPassword("This item asks for the master password again.");
    if (pw === null || gen !== screenGen) return;
    return downloadWith(id, a, pw, gen);
  }
  return saveBlob(res, a.name, gen);
}

async function downloadWith(id, a, pw, gen) {
  const res = await fetch("/api/items/" + id + "/attachment", {
    method: "POST",
    credentials: "omit",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ attachment: a.id, name: a.name, password: pw }),
  });
  if (gen !== screenGen) return;
  return saveBlob(res, a.name, gen);
}

async function saveBlob(res, name, gen) {
  if (res.status !== 200) {
    let msg = "download failed";
    try {
      msg = (await res.json()).error || msg;
    } catch (e) {
      /* keep the default */
    }
    return alert(msg);
  }
  const blob = await res.blob();
  // Locked or unpaired while the body arrived: nothing is saved.
  if (gen !== screenGen) return;
  const url = URL.createObjectURL(blob);
  const a = el("a", { download: name });
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function showHistory(id) {
  const r = await api("GET", "/api/items/" + id + "/history");
  if (common(r)) return;
  if (r.status !== 200) return alert(r.data.error || "no history");
  const rows = el("tbody");
  for (const v of r.data.slice().reverse()) {
    const can = !v.deleted && !v.erased;
    rows.append(
      el(
        "tr",
        {},
        el("td", { class: "mono" }, String(v.version)),
        el("td", { class: "mono" }, new Date(v.time_ms).toISOString().slice(0, 16).replace("T", " ")),
        el("td", {}, v.deleted ? "(deleted)" : v.erased ? "(erased)" : v.title || ""),
        el(
          "td",
          {},
          can
            ? el(
                "button",
                {
                  type: "button",
                  onclick: async () => {
                    // Bringing back a version from before re-prompt asks for the password.
                    const x = await guarded("/api/items/" + id + "/history/" + v.version + "/restore", {});
                    if (!x) return;
                    if (x.status !== 200) return alert(x.data.error || "restore failed");
                    closeModal();
                    loadItem(id);
                    loadItems();
                  },
                },
                "Restore"
              )
            : null
        )
      )
    );
  }
  openModal(
    el("h1", {}, "History"),
    el("table", { class: "table" }, el("thead", {}, el("tr", {}, el("th", {}, "Version"), el("th", {}, "Time (UTC)"), el("th", {}, "Title"), el("th"))), rows),
    el("div", { class: "buttons" }, el("button", { type: "button", onclick: closeModal }, "Close"))
  );
}

// ---------------------------------------------------------------- editing

const TYPES = ["login", "note", "card", "identity", "ssh-key", "api-credential", "database", "server", "wifi", "software-license", "document"];

function lines(text) {
  return text
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);
}

/** The form for a new item (`it` null) or an edit. Secrets show "unchanged" until typed. */
function editItem(it) {
  const isNew = !it;
  it = it || { type: "login", title: "", folder: null, tags: [], urls: [], favorite: false, reprompt: false, fields: [], links: [] };
  const type = el("select", {}, ...TYPES.map((t) => el("option", { value: t }, t)));
  type.value = it.type;
  if (!isNew) type.disabled = true;
  const title = el("input", { type: "text" });
  title.value = it.title;
  const folder = el("input", { type: "text", placeholder: "Work/Servers" });
  folder.value = it.folder || "";
  // One per line: a tag may hold a comma (never a line break).
  const tags = el("textarea", { placeholder: "one per line", rows: "2" });
  tags.value = (it.tags || []).join("\n");
  const urls = el("textarea", { placeholder: "one per line" });
  urls.value = (it.urls || []).join("\n");
  const fav = el("input", { type: "checkbox" });
  fav.checked = !!it.favorite;
  const rep = el("input", { type: "checkbox" });
  rep.checked = !!it.reprompt;
  const notes = el("textarea", { placeholder: isNew ? "" : it.has_notes ? "unchanged (type to replace)" : "" });
  const rows = el("div");
  const fieldRow = (f) => {
    const label = el("input", { type: "text", placeholder: "name" });
    label.value = f.label || "";
    const secret = el("input", { type: "checkbox", title: "secret" });
    secret.checked = !!f.concealed;
    // A plain value with line breaks gets a text area: an input would drop them, and
    // an unrelated edit would then save the value changed.
    const multiline = !f.concealed && /[\r\n]/.test(f.value || "");
    const value = multiline
      ? el("textarea", { rows: "3", autocomplete: "off" })
      : el("input", { type: f.concealed ? "password" : "text", placeholder: f.id && f.concealed ? "unchanged" : "value", autocomplete: "off" });
    value.value = f.concealed ? "" : f.value || "";
    secret.addEventListener("change", () => {
      if (!multiline) value.type = secret.checked ? "password" : "text";
    });
    const gen = el(
      "button",
      {
        type: "button",
        title: "Generate a password",
        onclick: async () => {
          const r = await api("POST", "/api/generate", { kind: "password", length: 20 });
          if (r.status === 200) {
            value.value = r.data.value;
            secret.checked = true;
            value.type = "password";
          }
        },
      },
      "Generate"
    );
    const row = el("div", { class: "frow" }, label, value, el("label", {}, secret, " secret"), gen);
    row.append(el("button", { type: "button", onclick: () => row.remove() }, "×"));
    row._field = { orig: f, label, value, secret };
    rows.append(row);
  };
  for (const f of it.fields || []) fieldRow(f);
  if (isNew) {
    fieldRow({ label: "username" });
    fieldRow({ label: "password", concealed: true });
  }
  const addField = el("button", { type: "button", onclick: () => fieldRow({}) }, "Add field");
  const err = el("p", { class: "error" });
  const save = el("button", { type: "submit" }, isNew ? "Add" : "Save");
  const form = el(
    "form",
    { class: "form" },
    el("span", {}, "Type"), type,
    el("span", {}, "Title"), title,
    el("span", {}, "Folder"), folder,
    el("span", {}, "Tags"), tags,
    el("span", {}, "URLs"), urls,
    el("span", {}, "Fields"), el("div", {}, rows, addField),
    el("span", {}, "Notes"), notes,
    el("span", {}, ""), el("label", {}, fav, " favorite"),
    el("span", {}, ""), el("label", {}, rep, " ask for the master password again before showing secrets"),
    el("span", {}, ""), el("div", { class: "buttons" }, save, el("button", { type: "button", onclick: () => (isNew ? clear($("detail")) : loadItem(it.id)) }, "Cancel")),
    el("span", {}, ""), err
  );
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const body = {};
    const oldTags = it.tags || [];
    // Tags exactly as stored unless the tag box was changed (a tag may have spaces
    // around it; the box shows it trimmed).
    const newTags = tags.value === (it.tags || []).join("\n") ? oldTags : lines(tags.value);
    const oldUrls = it.urls || [];
    // As for tags: exactly as stored unless the box was changed.
    const newUrls = urls.value === (it.urls || []).join("\n") ? oldUrls : lines(urls.value);
    if (isNew || title.value !== it.title) body.title = title.value;
    // Untouched, the folder stays exactly as stored (it may have spaces around it).
    if (isNew ? folder.value.trim() : folder.value !== (it.folder || "")) body.folder = folder.value.trim();
    body.tags_add = newTags.filter((t) => !oldTags.includes(t));
    body.tags_remove = oldTags.filter((t) => !newTags.includes(t));
    body.urls_add = newUrls.filter((u) => !oldUrls.includes(u));
    body.urls_remove = oldUrls.filter((u) => !newUrls.includes(u));
    if (isNew ? fav.checked : fav.checked !== !!it.favorite) body.favorite = fav.checked;
    if (isNew ? rep.checked : rep.checked !== !!it.reprompt) body.reprompt = rep.checked;
    if (notes.value !== "") body.notes = notes.value;
    body.set = [];
    body.unset = [];
    body.rename = [];
    const kept = new Set();
    // Labels of the fields that stay under their own name: a new or renamed field may
    // not take one (it would be saved into that field instead).
    const staying = new Set();
    for (const row of rows.children) {
      const f = row._field;
      const o = f.orig;
      if (o.id && f.label.value === o.label) staying.add(o.label.trim().toLowerCase());
    }
    for (const row of rows.children) {
      const f = row._field;
      const label = f.label.value.trim();
      if (!label) continue;
      const o = f.orig;
      if (o.id) kept.add(o.id);
      const typed = f.value.value;
      // Untouched, a name stays exactly as stored (spaces around it included); only a
      // name actually changed is a rename (sent trimmed).
      const renamed = o.id && f.label.value !== o.label;
      if ((!o.id || renamed) && staying.has(label.toLowerCase())) {
        err.textContent = "Another field is already named “" + label + "”.";
        return;
      }
      // Renamed in place: same id (references to it keep working), value, kind.
      if (renamed) body.rename.push({ id: o.id, label });
      if (o.id && typed === "" && o.concealed) continue; // secret left unchanged
      // Unchanged, as the control shows it (a text area turns CR LF into LF): the
      // stored value stays byte for byte.
      const asShown = (o.value || "").replace(/\r\n?/g, "\n");
      if (o.id && !o.concealed && (typed === (o.value || "") || typed === asShown) && f.secret.checked === !!o.concealed) continue;
      if (typed === "" && !o.id) continue;
      // An existing field is changed by its id: labels may repeat.
      const entry = { label, value: typed, secret: f.secret.checked };
      if (o.id) entry.id = o.id;
      body.set.push(entry);
    }
    for (const f of it.fields || []) if (!kept.has(f.id)) body.unset.push(f.id);
    if (isNew) body.type = type.value;
    // Saved only over the version shown: a change made meanwhile (another tab, the
    // terminal) is never overwritten unseen.
    else body.version = it.version;
    // Turning re-prompt off asks for the master password again, like a reveal.
    const r = await guarded(isNew ? "/api/items" : "/api/items/" + it.id + "/edit", body);
    if (!r) return;
    if (r.status !== 200) {
      err.textContent = r.data.error || "could not save";
      return;
    }
    await loadItems();
    loadItem(r.data.id || it.id);
  });
  const d = $("detail");
  clear(d);
  d.append(el("h1", {}, isNew ? "New item" : "Edit " + it.title), form);
  title.focus();
}

// ---------------------------------------------------------------- reports

async function loadReports() {
  const [h, x, d] = await Promise.all([api("GET", "/api/reports/health"), api("GET", "/api/reports/expiry"), api("GET", "/api/duplicates")]);
  if (common(h) || common(x) || common(d)) return;
  const open1 = (id, text) => el("button", { type: "button", class: "link", onclick: () => { open("items"); loadItem(id); } }, text);
  const hb = $("rep-health");
  clear(hb);
  for (const f of (h.data.findings || [])) {
    const detail = f.check === "weak" ? "strength " + f.score + " of 4" : f.check === "reused" ? "used in " + f.size + " places" : f.check === "old" ? f.days + " days unchanged" : "";
    hb.append(el("tr", {}, el("td", {}, open1(f.id, f.title)), el("td", {}, f.check), el("td", {}, f.field || ""), el("td", {}, detail)));
  }
  if (!hb.children.length) hb.append(el("tr", {}, el("td", { class: "muted", colspan: "4" }, "Nothing found.")));
  const xb = $("rep-expiry");
  clear(xb);
  for (const f of (x.data.findings || [])) {
    xb.append(el("tr", {}, el("td", {}, open1(f.id, f.title)), el("td", {}, f.field || "expiry date"), el("td", {}, f.date + (f.days_left < 0 ? " (past)" : " (in " + f.days_left + " days)"))));
  }
  if (!xb.children.length) xb.append(el("tr", {}, el("td", { class: "muted", colspan: "3" }, "Nothing expires soon.")));
  const db = $("rep-dups");
  clear(db);
  const groups = d.data.groups || [];
  if (!groups.length) db.append(el("p", { class: "muted" }, "No duplicates found."));
  for (const g of groups) {
    const keep = g.items[0];
    const ul = el("ul");
    for (const it of g.items) {
      const li = el("li", {}, open1(it.id, it.title), el("span", { class: "muted" }, " " + (it.username || "")));
      if (it.id !== keep.id) {
        li.append(
          " ",
          el(
            "button",
            {
              type: "button",
              onclick: async () => {
                if (!confirm("Merge “" + it.title + "” into “" + keep.title + "”? It goes to the trash, its history kept.")) return;
                const r = await api("POST", "/api/items/" + keep.id + "/merge", { duplicate: it.id });
                if (common(r)) return;
                if (r.status !== 200) return alert(r.data.error || "merge failed");
                loadReports();
              },
            },
            "Merge into the first"
          )
        );
      }
      ul.append(li);
    }
    db.append(el("p", {}, g.reason), ul);
  }
}

async function reveal(id, field, node, copy) {
  const r = await guarded("/api/items/" + id + "/reveal", { field });
  if (!r) return;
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

async function totp(id, field, node) {
  // This field's code (an item may hold several seeds; HOTP counters are per seed).
  const r = await guarded("/api/items/" + id + "/totp", { field });
  if (!r) return;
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
  loadPasskey();
}

async function revoke(session) {
  await api("POST", "/api/sessions/" + session + "/revoke", {});
  loadDashboard();
}

// ---------------------------------------------------------------- state

// The lock epoch last seen: it moves on at every lock, so a lock and unlock that
// both happen between two polls still wipe the page.
let lastEpoch = null;

async function poll() {
  const r = await api("GET", "/api/dashboard");
  if (r.status === 401) return notPaired();
  // The daemon is gone or doesn't answer (stopped by the kill switch, say): nothing
  // stays on screen, typed values included.
  if (r.status === 0) {
    view = "offline";
    return message("No connection", r.data.error);
  }
  if (r.status !== 200) return;
  // Back after a connection loss: the view it showed was wiped; open one again.
  if (view === "offline") {
    lastEpoch = r.data.epoch;
    return r.data.unlocked ? open("items") : showUnlock();
  }
  $("state").textContent = r.data.unlocked ? "unlocked" : "locked";
  const moved = lastEpoch !== null && r.data.epoch !== lastEpoch;
  lastEpoch = r.data.epoch;
  if (!r.data.unlocked && view !== "unlock") return showUnlock();
  // Locked again while the unlock form is up: a password or PIN typed for the old
  // lock is cleared too.
  if (moved && view === "unlock") return wipeScreen();
  if (moved && r.data.unlocked && view !== "unlock") {
    wipeScreen();
    open(view);
    return;
  }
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
    if (r.status !== 200 || typeof r.data.token !== "string") {
      message("Pairing failed", r.data.error || "run `passback ui` again");
      return;
    }
    sessionStorage.setItem(TOKEN_KEY, r.data.token);
  }
  const r = await api("GET", "/api/dashboard");
  if (r.status === 401) return notPaired();
  if (r.status !== 200) return message("No connection", r.data.error || "the daemon does not answer");
  lastEpoch = r.data.epoch;
  if (r.data.unlocked) open("items");
  else showUnlock();
  pollTimer = setInterval(poll, 5000);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const t of document.querySelectorAll(".tab")) t.addEventListener("click", () => open(t.dataset.view));
  $("unlock-form").addEventListener("submit", unlock);
  $("quick-form").addEventListener("submit", quickUnlock);
  $("passkey-unlock").addEventListener("click", passkeyUnlock);
  $("passkey-add").addEventListener("click", addPasskey);
  $("passkey-remove").addEventListener("click", removePasskey);
  $("new-item").addEventListener("click", () => editItem(null));
  $("show-trash").addEventListener("change", loadItems);
  $("modal").addEventListener("click", (ev) => {
    if (ev.target === $("modal")) closeModal();
  });
  $("query").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadItems, 200);
  });
  // The screen is wiped at once; success is shown only once the daemon confirms it.
  $("lock").addEventListener("click", async () => {
    wipeScreen();
    const r = await apiCall("POST", "/api/lock", {});
    if (r.status === 200) {
      lastEpoch = r.data.epoch;
      return showUnlock();
    }
    message("Lock not confirmed", "The daemon did not confirm the lock. Run `passback lock` (or `passback kill`) in a terminal.");
  });
  $("kill").addEventListener("click", async () => {
    if (!confirm("Kill switch: lock the vault and revoke every approved terminal and browser, this one included?")) return;
    wipeScreen();
    const r = await apiCall("POST", "/api/kill", {});
    if (r.status !== 200) {
      return message(
        "Kill switch not confirmed",
        (r.data && r.data.error ? r.data.error + ". " : "The daemon did not confirm it. ") + "Run `passback kill` in a terminal."
      );
    }
    stopPolling();
    message("Kill switch used", "Everything is locked and every approval revoked. Run `passback ui` to pair again.");
  });
  start();
});
