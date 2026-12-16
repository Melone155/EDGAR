// Kiosk-Oberfläche. Kein Framework, kein Build-Schritt.
// Alle Texte aus dem Katalog werden per textContent eingefügt (kein innerHTML),
// Bilder nur als data:-URL (vom Server geprüft, CSP erlaubt nichts anderes).
import * as wails from "/wails/runtime.js";

const call = (method, ...args) => wails.Call.ByName("main.KioskService." + method, ...args);

// ---- Texte der Oberfläche ------------------------------------------------
const T = {
  de: {
    search: "Suchen …", all: "Alle", start: "Starten", running: "Läuft …", retry: "Erneut versuchen",
    again: "Erneut ausführen", done: "Erledigt", refresh: "Katalog neu laden", lang: "EN",
    connecting: "Verbindung zum Systemdienst wird hergestellt …",
    noResults: "Keine Einträge gefunden.", emptyCatalog: "Für diesen Rechner sind keine Einträge freigegeben.",
    device: (n) => "Rechner: " + n,
    pin: { title: "BitLocker-PIN festlegen", text: (m, n) => `Die IT schaltet die Laufwerksverschlüsselung für ${m} ein. Bitte legen Sie eine PIN mit mindestens ${n} Ziffern fest. Sie wird künftig bei jedem Start des Rechners abgefragt – bitte gut merken.`,
      pin1: "PIN", pin2: "PIN wiederholen", ok: "PIN festlegen", cancel: "Abbrechen", digits: (n) => `Die PIN muss aus ${n} bis 20 Ziffern bestehen.`, mismatch: "Die beiden Eingaben stimmen nicht überein.", failed: "Die PIN konnte nicht übergeben werden." },
    err: {
      rate_limited: "Bitte warten Sie einen Moment und versuchen Sie es dann erneut.",
      already_running: "Dieser Eintrag wird bereits ausgeführt.",
      not_found: "Dieser Eintrag ist nicht mehr verfügbar. Der Katalog wird aktualisiert.",
      not_connected: "Keine Verbindung zum Systemdienst. Bitte versuchen Sie es gleich erneut.",
      offline: "Keine Verbindung zum Server. Bitte prüfen Sie Netzwerk bzw. VPN und versuchen Sie es erneut.",
      forbidden: "Der Kiosk ist in dieser Sitzung nicht verfügbar.",
      generic: "Der Vorgang konnte nicht gestartet werden. Bitte wenden Sie sich an die IT.",
    },
  },
  en: {
    search: "Search …", all: "All", start: "Start", running: "Running …", retry: "Try again",
    again: "Run again", done: "Done", refresh: "Reload catalog", lang: "DE",
    connecting: "Connecting to the system service …",
    noResults: "No entries found.", emptyCatalog: "No entries are available for this computer.",
    device: (n) => "Computer: " + n,
    pin: { title: "Set BitLocker PIN", text: (m, n) => `IT is enabling drive encryption for ${m}. Please choose a PIN with at least ${n} digits. It will be required every time the computer starts – please remember it.`,
      pin1: "PIN", pin2: "Repeat PIN", ok: "Set PIN", cancel: "Cancel", digits: (n) => `The PIN must have ${n} to 20 digits.`, mismatch: "The two entries do not match.", failed: "The PIN could not be passed on." },
    err: {
      rate_limited: "Please wait a moment and try again.",
      already_running: "This entry is already running.",
      not_found: "This entry is no longer available. The catalog is being updated.",
      not_connected: "Not connected to the system service. Please try again shortly.",
      offline: "No connection to the server. Please check your network or VPN and try again.",
      forbidden: "The kiosk is not available in this session.",
      generic: "The action could not be started. Please contact IT.",
    },
  },
};

// ---- Eigene, einfache Linien-Symbole (Schlüssel wie im Server) ------------
const ICONS = {
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 2.5 15.3 0 18M12 3c-2.5 2.7-2.5 15.3 0 18"/>',
  printer: '<path d="M7 9V4h10v5"/><rect x="4" y="9" width="16" height="7" rx="2"/><path d="M7 14h10v6H7z"/>',
  archive: '<rect x="4" y="4" width="16" height="5" rx="1"/><path d="M5 9v10h14V9M10 13h4"/>',
  file: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13 7l4 4"/>',
  alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.5"/>',
  shield: '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/>',
  box: '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M4 7.5l8 4.5 8-4.5M12 12v9"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.5-3.5 3.2-5.5 6.5-5.5s6 2 6.5 5.5"/><circle cx="17" cy="9" r="2.5"/><path d="M16 14.5c2.8 0 5 1.6 5.5 4.5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5"/><path d="M4 19h16"/>',
  tool: '<path d="M14.5 5.5a4 4 0 0 0 4.9 4.9L21 12l-9 9-3-3 9-9-1.6-1.6a4 4 0 0 1-1-4.9z" transform="translate(-2 -1)"/>',
};

// ---- Zustand ---------------------------------------------------------------
const state = {
  // gespeicherte Wahl, sonst Sprache des Systems
  lang: ["de", "en"].includes(localStorage.getItem("kiosk.lang")) ? localStorage.getItem("kiosk.lang") : (navigator.language || "de").toLowerCase().startsWith("de") ? "de" : "en",
  catalog: null,
  connection: { connected: false },
  category: "all",
  query: "",
  runs: new Map(), // entryId -> { runId, state, percent, message }
};

const $ = (id) => document.getElementById(id);
const t = () => T[state.lang];
const txt = (i18n) => (typeof i18n === "string" ? i18n : (i18n && (i18n[state.lang] || i18n.de))) || "";
const isImage = (s) => typeof s === "string" && /^data:image\/(png|svg\+xml|jpeg|webp);base64,/.test(s);

function el(tag, props = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children) if (c) n.append(c);
  return n;
}

function icon(name) {
  if (isImage(name)) return el("img", { src: name, alt: "" });
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.innerHTML = ICONS[name] || ICONS.box; // nur eigene, feste Symbole
  return svg;
}

// Fehler aus Go kommen als "code: Text"; nur der Code wird übersetzt.
function errorCode(err) { return String(err?.message ?? err ?? "").split(":")[0].trim(); }
function errorMessage(err) { return t().err[errorCode(err)] || t().err.generic; }

// ---- Darstellung -----------------------------------------------------------
function applyBranding() {
  const b = state.catalog?.branding;
  if (!b) return;
  if (/^#[0-9a-fA-F]{6}$/.test(b.accentColor || "")) document.documentElement.style.setProperty("--accent", b.accentColor);
  const title = txt(b.title) || "Software-Kiosk";
  $("brandTitle").textContent = title;
  document.title = title;
  const logo = $("brandLogo");
  // Eigenes Logo, sonst eigenes Kürzel, sonst das EDGAR-Logo
  const badge = !isImage(b.logo) && b.logoText ? b.logoText.slice(0, 3) : "";
  logo.src = isImage(b.logo) ? b.logo : "logo.svg";
  logo.hidden = badge !== "";
  $("brandBadge").hidden = badge === "";
  $("brandBadge").textContent = badge;
}

function renderStatic() {
  document.documentElement.lang = state.lang;
  $("search").placeholder = t().search;
  $("langBtn").textContent = t().lang;
  $("refreshBtn").title = t().refresh;
  $("refreshBtn").setAttribute("aria-label", t().refresh);
  const c = state.connection;
  $("deviceName").textContent = c.connected && c.deviceName ? t().device(c.deviceName) : "";
  const banner = $("banner");
  banner.hidden = c.connected;
  banner.textContent = c.connected ? "" : t().connecting;
  const support = txt(state.catalog?.branding?.support);
  $("support").hidden = !support;
  $("support").textContent = support;
  if (state.catalog) applyBranding();
}

function visibleEntries() {
  const q = state.query.trim().toLowerCase();
  const out = [];
  for (const cat of state.catalog?.categories ?? []) {
    if (state.category !== "all" && cat.id !== state.category) continue;
    for (const e of cat.entries ?? []) {
      const hay = (txt(e.name) + " " + txt(e.description) + " " + txt(cat.name)).toLowerCase();
      if (!q || hay.includes(q)) out.push({ entry: e, cat });
    }
  }
  return out;
}

function renderTabs() {
  const tabs = $("tabs");
  tabs.replaceChildren();
  const cats = state.catalog?.categories ?? [];
  if (state.category !== "all" && !cats.some((c) => c.id === state.category)) state.category = "all";
  const total = cats.reduce((n, c) => n + (c.entries?.length ?? 0), 0);
  const mk = (id, label, count) =>
    el("button", {
      class: "tab", role: "tab", type: "button",
      "aria-selected": String(state.category === id),
      onclick: () => { state.category = id; render(); },
    }, label, el("span", { class: "count", text: String(count) }));
  tabs.append(mk("all", t().all, total));
  for (const c of [...cats].sort((a, b) => a.order - b.order)) tabs.append(mk(c.id, txt(c.name), c.entries?.length ?? 0));
}

function renderCard({ entry, cat }) {
  const run = state.runs.get(entry.id);
  const busy = run && (run.state === "queued" || run.state === "running");
  const foot = el("div", { class: "card-foot" });

  if (busy) {
    const fill = el("span");
    fill.style.width = Math.max(3, run.percent) + "%"; // CSSOM statt style-Attribut (CSP)
    const bar = el("div", { class: "progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(run.percent) }, fill);
    foot.append(bar, el("div", { class: "status", text: txt(run.message) || t().running }));
    foot.append(el("button", { class: "btn", type: "button", disabled: true, text: t().running }));
  } else if (run?.state === "failed") {
    foot.append(el("div", { class: "error-box", role: "alert", text: txt(run.message) || run.error || t().err.generic }));
    foot.append(el("button", { class: "btn secondary", type: "button", disabled: !state.connection.connected, text: t().retry, onclick: () => start(entry.id) }));
  } else if (run?.state === "succeeded") {
    foot.append(el("div", { class: "status ok", text: "✓ " + (txt(run.message) || t().done) }));
    foot.append(el("button", { class: "btn secondary", type: "button", disabled: !state.connection.connected, text: t().again, onclick: () => start(entry.id) }));
  } else {
    foot.append(el("button", { class: "btn", type: "button", disabled: !state.connection.connected, text: t().start, onclick: () => start(entry.id) }));
  }

  return el("article", { class: "card", "data-entry": entry.id },
    el("div", { class: "card-head" },
      el("div", { class: "card-icon" }, icon(entry.icon)),
      el("div", {}, el("h2", { text: txt(entry.name) }), el("div", { class: "cat", text: txt(cat.name) }))),
    el("p", { class: "desc", text: txt(entry.description) }),
    foot);
}

function render() {
  renderStatic();
  renderTabs();
  const grid = $("grid");
  const items = visibleEntries();
  grid.replaceChildren(...items.map(renderCard));
  const empty = $("empty");
  const hasCatalog = (state.catalog?.categories ?? []).some((c) => c.entries?.length);
  empty.hidden = items.length > 0 || !state.connection.connected;
  empty.textContent = hasCatalog ? t().noResults : t().emptyCatalog;
}

// ---- Aktionen ----------------------------------------------------------------
async function loadCatalog() {
  try {
    state.catalog = await call("Catalog");
  } catch (e) {
    console.error("Katalog:", e);
  }
  render();
}

async function start(entryId) {
  state.runs.set(entryId, { state: "queued", percent: 0, message: null });
  render();
  try {
    const runId = await call("Run", entryId);
    const r = state.runs.get(entryId);
    if (r) r.runId = runId;
  } catch (e) {
    state.runs.set(entryId, { state: "failed", percent: 0, message: null, error: errorMessage(e) });
    render();
    if (errorCode(e) === "not_found") loadCatalog();
  }
}

// ---- Ereignisse vom Go-Teil --------------------------------------------------
const payload = (ev) => (Array.isArray(ev?.data) ? ev.data[0] : ev?.data);

wails.Events.On("kiosk:connection", (ev) => {
  const was = state.connection.connected;
  state.connection = payload(ev) || { connected: false };
  if (state.connection.connected && !was) loadCatalog();
  else render();
});

wails.Events.On("kiosk:catalog", () => loadCatalog());

wails.Events.On("kiosk:progress", (ev) => {
  const p = payload(ev);
  if (!p?.entryId) return;
  const cur = state.runs.get(p.entryId);
  if (cur?.runId && p.runId && cur.runId !== p.runId) return; // veraltete Meldung
  state.runs.set(p.entryId, { runId: p.runId, state: p.state, percent: p.percent, message: p.message });
  render();
});

// ---- PIN-Dialog (BitLocker) ----------------------------------------------------
// Die PIN geht nur an den lokalen Agenten (SYSTEM), nie an den Server.
let pinReq = null;
function showPIN(req) {
  pinReq = req;
  const p = t().pin;
  $("pinTitle").textContent = p.title;
  $("pinText").textContent = txt(req.message) || p.text(req.mount, req.minLength);
  $("pinLabel1").textContent = p.pin1;
  $("pinLabel2").textContent = p.pin2;
  $("pinOk").textContent = p.ok;
  $("pinCancel").textContent = p.cancel;
  $("pin1").value = ""; $("pin2").value = "";
  $("pinError").hidden = true;
  if (!$("pinDialog").open) $("pinDialog").showModal();
  $("pin1").focus();
}
function closePIN() { pinReq = null; $("pin1").value = ""; $("pin2").value = ""; if ($("pinDialog").open) $("pinDialog").close(); }
function pinError(msg) { $("pinError").textContent = msg; $("pinError").hidden = false; }

$("pinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!pinReq) return closePIN();
  const a = $("pin1").value, b = $("pin2").value, min = pinReq.minLength || 6;
  if (!new RegExp("^\\d{" + min + ",20}$").test(a)) return pinError(t().pin.digits(min));
  if (a !== b) return pinError(t().pin.mismatch);
  try { await call("SubmitPIN", pinReq.requestId, a); closePIN(); }
  catch (err) { pinError(t().pin.failed + " (" + errorCode(err) + ")"); }
});
$("pinCancel").addEventListener("click", async () => {
  const req = pinReq;
  closePIN();
  if (req) { try { await call("CancelPIN", req.requestId); } catch { /* Anfrage schon erledigt */ } }
});
$("pinDialog").addEventListener("cancel", (e) => { e.preventDefault(); $("pinCancel").click(); });
wails.Events.On("kiosk:pin", (ev) => { const r = payload(ev); if (r?.requestId) showPIN(r); });
wails.Events.On("kiosk:pindone", (ev) => { if (pinReq && payload(ev) === pinReq.requestId) closePIN(); });

// ---- Bedienelemente ----------------------------------------------------------
$("search").addEventListener("input", (e) => { state.query = e.target.value; render(); });
$("langBtn").addEventListener("click", () => {
  state.lang = state.lang === "de" ? "en" : "de";
  localStorage.setItem("kiosk.lang", state.lang);
  render();
});
$("refreshBtn").addEventListener("click", loadCatalog);

// Start: aktuellen Verbindungszustand abfragen (Ereignis kann schon vorbei sein).
(async () => {
  try {
    state.connection = await call("Connection");
  } catch { /* noch nicht bereit */ }
  render();
  if (state.connection.connected) loadCatalog();
})();
