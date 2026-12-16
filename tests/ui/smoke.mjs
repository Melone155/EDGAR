// UI-Gesamttest: klickt die Weboberfläche (React) in einem simulierten Browser
// (jsdom) durch – gegen einen echten Server mit echtem Agenten (Start über
// internal/smoke). Ausgaben: Fortschritt zeilenweise, "TOKEN=..." (Go startet
// dann den Agenten), am Ende "SMOKE OK".
import { JSDOM } from "jsdom";
import crypto from "node:crypto";

const BASE = process.env.BASE;
const SETUP_CODE = process.env.SETUP_CODE;
const OSD_BASE = process.env.OSD_BASE;
const PASSWORD = "ein-sehr-langes-passwort-1";
const HOST = "SMOKE-PC";
const errors = [];
process.on("unhandledRejection", (e) => { errors.push("unhandledRejection: " + (e?.stack || e)); });
const step = (m) => console.log(m);

// ---- Auslieferung prüfen und simulierten Browser aufbauen -------------------------------
const html = await (await fetch(BASE + "/")).text();
const src = html.match(/<script defer src="([^"]+)"/)?.[1];
const css = html.match(/<link rel="stylesheet" href="([^"]+)"/)?.[1];
if (!src || !css) throw new Error("index.html ohne Skript/CSS (Build fehlt?)\n" + html);
const bundle = await (await fetch(BASE + src)).text();
const cssRes = await fetch(BASE + css);
if (!cssRes.ok || !(cssRes.headers.get("cache-control") || "").includes("immutable")) throw new Error("CSS nicht oder ohne Cache-Header ausgeliefert");

const dom = new JSDOM(html.replace(/<script[^>]*><\/script>/, ""), { url: BASE + "/", pretendToBeVisual: true, runScripts: "outside-only" });
const { window } = dom;
const { document } = window;
window.addEventListener("error", (e) => errors.push("window.error: " + (e.error?.stack || e.message)));
window.confirm = () => true;
window.alert = (m) => console.log("ALERT: " + m);
window.matchMedia = window.matchMedia || (() => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
window.Element.prototype.scrollIntoView = () => {};
// React-Fehler, die nur in der Konsole landen, ebenfalls erfassen
window.console.error = (...a) => { const m = a.map(String).join(" "); if (!/act\(|Warning:/.test(m)) errors.push("console.error: " + m); };

// fetch an den echten Server, mit Cookie-Speicher und Origin-Header
let cookie = "";
window.fetch = async (input, init = {}) => {
  const url = new URL(String(input), BASE);
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers || {});
  if (cookie) headers.set("Cookie", cookie);
  if (method !== "GET") headers.set("Origin", new URL(BASE).origin);
  let body = init.body;
  if (body instanceof window.FormData) {
    // jsdom-FormData in Node-FormData übersetzen (Dateien über FileReader auslesen)
    const fd = new FormData();
    for (const [k, v] of body.entries()) {
      if (v instanceof window.File) {
        const buf = await new Promise((r) => { const fr = new window.FileReader(); fr.onload = () => r(fr.result); fr.readAsArrayBuffer(v); });
        fd.append(k, new Blob([buf]), v.name);
      } else fd.append(k, String(v));
    }
    body = fd;
  }
  const res = await fetch(url, { method, headers, body, redirect: "manual" });
  for (const c of res.headers.getSetCookie()) {
    const [pair] = c.split(";");
    if (/Max-Age=-1|Max-Age=0/i.test(c)) cookie = "";
    else if (pair.startsWith("edgar_sid=")) cookie = pair;
  }
  return res;
};
// jsdom-XHR kennt das Sitzungs-Cookie nicht -> Upload über das (mit Cookie versehene) fetch nachbilden
window.XMLHttpRequest = class {
  constructor() { this.upload = {}; this.headers = {}; this.status = 0; this.responseText = ""; }
  open(method, url) { this.method = method; this.url = url; }
  setRequestHeader(k, v) { this.headers[k] = v; }
  abort() {}
  async send(body) {
    try {
      const res = await window.fetch(this.url, { method: this.method, headers: this.headers, body });
      this.upload.onprogress?.({ lengthComputable: true, loaded: 1, total: 1 });
      this.status = res.status; this.responseText = await res.text(); this.onload?.();
    } catch { this.onerror?.(); }
  }
};
// Downloads (CSV, Protokoll) abfangen statt auszuführen
let lastBlob = null;
window.URL.createObjectURL = (b) => { lastBlob = b; return "blob:test"; };
window.URL.revokeObjectURL = () => {};
window.HTMLAnchorElement.prototype.click = function () {};
const blobText = (b) => new Promise((r) => { const fr = new window.FileReader(); fr.onload = () => r(fr.result); fr.readAsText(b); });

// ---- Hilfen --------------------------------------------------------------------------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const byText = (sel, text, root = document) => $$(sel, root).find((e) => e.textContent.trim().includes(text));
async function waitFor(desc, fn, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    if (errors.length) throw new Error("JavaScript-Fehler: " + errors.join("\n"));
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("Zeitüberschreitung: " + desc + "\n--- Seite " + window.location.pathname + " ---\n" + document.body.textContent.slice(0, 1500));
    await sleep(50);
  }
}
function setValue(el, v) {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value").set.call(el, v); // auch für von React kontrollierte Felder
  el.dispatchEvent(new window.Event("input", { bubbles: true }));
}
const setSelect = (el, v) => { Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, "value").set.call(el, v); el.dispatchEvent(new window.Event("change", { bubbles: true })); };
const click = (el) => el.dispatchEvent(new window.MouseEvent("click", { bubbles: true, cancelable: true, button: 0, view: window }));
const input = (name) => document.querySelector(`input[name=${name}]`);
const submit = async () => click(await waitFor("Absenden", () => document.querySelector("form button[type=submit]:not([disabled])")));
const nav = async (label) => click(await waitFor(`Menü ${label}`, () => $$(".nav-item").find((a) => a.textContent.trim() === label)));
const page = (h1) => waitFor(`Seite ${h1}`, () => byText("h1", h1));
const rowCount = () => $$("tr.grid-row").length;
const row = (text) => $$("tr.grid-row").find((r) => r.textContent.includes(text));
const button = (text, root = document) => waitFor(`Knopf ${text}`, () => $$("button", root).find((b) => b.textContent.trim().includes(text) && !b.disabled));
const fieldIn = (root, label) => [...root.querySelectorAll("label.field")].find((l) => l.querySelector(".field-label")?.textContent.startsWith(label))?.querySelector("input, textarea, select");
const path = (re) => re.test(window.location.pathname);
const apiGet = async (p) => (await window.fetch(p)).json();

function totp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret.replace(/=+$/, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const h = crypto.createHmac("sha1", key).update(msg).digest();
  const off = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(off) & 0x7fffffff) % 1000000).padStart(6, "0");
}

// Neuer Schritt im Aufgaben-Editor (wird aufgeklappt angelegt)
async function addStep(select, type) {
  const before = new Set($$("li.step"));
  setSelect(select, type);
  return waitFor(`Schritt ${type}`, () => $$("li.step").find((li) => !before.has(li) && li.querySelector(".step-body")));
}
// Ausführen-Dialog: Gerät wählen, optional Parameter, starten
async function runOn(params) {
  click(await button("Ausführen"));
  await waitFor("Dialog mit Gerät", () => byText(".devpick", HOST));
  click(byText(".devpick", HOST).querySelector("input"));
  if (params) setValue(document.querySelector(".modal textarea"), params);
  click(await button("Auftrag starten", document.querySelector(".modal")));
  await waitFor("Auftrag angelegt", () => path(/^\/auftraege\/[0-9a-f-]{36}$/));
}

// ---- Ablauf ----------------------------------------------------------------------------
window.eval(bundle);

step("1 Erst-Einrichtung");
await waitFor("Einrichtungsformular", () => input("code"));
setValue(input("code"), SETUP_CODE);
setValue(input("username"), "anna");
setValue(input("displayName"), "Anna Admin");
setValue(input("password"), PASSWORD);
setValue(input("password2"), PASSWORD);
await submit();

step("2 Anmelden (zuerst mit falschem Passwort)");
await waitFor("Hinweis Einrichtung abgeschlossen", () => byText(".notice", "Einrichtung abgeschlossen"));
setValue(input("username"), "anna");
setValue(input("password"), "falsches-passwort-xx");
await submit();
await waitFor("Fehlermeldung bei falschem Passwort", () => byText(".error", "falsch"));
setValue(input("password"), PASSWORD);
await submit();

step("3 Zweiten Faktor einrichten (QR-Code)");
const secretEl = await waitFor("TOTP-Schlüssel", () => document.querySelector("code.secret"));
const totpSecret = secretEl.textContent.trim();
await waitFor("QR-Code", () => document.querySelector("img.qr")?.src.startsWith("data:image/png;base64,"));
setValue(input("code"), totp(totpSecret));
await submit();
await page("Übersicht");
const kpi = (label) => $$(".kpi").find((k) => k.querySelector(".kpi-label")?.textContent === label)?.querySelector(".kpi-value")?.textContent;
await waitFor("leere Übersicht", () => kpi("Geräte") === "0" && byText(".card", "Noch keine Aufträge"));

step("4 Leere Seiten öffnen");
for (const [label, expect] of [["Geräte", "Noch keine Geräte"], ["Aufgaben", "Noch keine Aufgaben"], ["Aufgabenpakete", "Noch keine Pakete"], ["Aufträge", "Noch keine Aufträge"],
  ["Repository", "Noch keine Dateien"], ["Agent-Updates", "Noch keine Agent-Version"], ["Administratoren", "(Sie)"], ["Audit-Log", "Ersteinrichtung abgeschlossen"]]) {
  await nav(label);
  await waitFor(`Seite ${label}`, () => byText("h1", label) && document.querySelector(".content").textContent.includes(expect));
}

step("5 Registrierungstoken erzeugen");
await nav("Registrierung");
await waitFor("Formular", () => input("validHours"));
setValue(input("description"), "Smoke-Test");
setValue(input("maxUses"), "1");
click(await button("Token erzeugen"));
const token = (await waitFor("Token", () => /^pt_/.test(document.querySelector("code[data-token]")?.textContent ?? "") && document.querySelector("code[data-token]"))).textContent.trim();
await waitFor("Befehle", () => byText("pre.code-block", `ENROLLTOKEN=${token}`) && byText("pre.code-block", "msiexec /i edgar-agent-0.1.0-x64.msi /qn BOOTSTRAP="));
await waitFor("Installationsskripte und Downloads", () => byText("pre.code-block", "Invoke-WebRequest") && byText("pre.code-block", "EDGAR_ENDE") && document.querySelector("a[href='/api/v1/agent-packages/edgar-agent-0.1.0-x64.msi']"));
console.log("TOKEN=" + token);

step("6 Gerät erscheint online, Testring");
await nav("Geräte");
await page("Geräte");
for (let i = 0; !(row(HOST)?.textContent.includes("online")); i++) {
  if (i > 60) throw new Error("Gerät erscheint nicht online in der Liste");
  click(await button("Aktualisieren"));
  await sleep(500);
}
click(row(HOST).querySelector("a"));
await waitFor("Gerätedetail", () => document.querySelector("h1")?.textContent === HOST);
click(await button("In den Testring"));
await waitFor("Testring gesetzt", () => byText(".notice", "Update-Ring geändert") && byText("button", "In den Standardring"));

step("7 Datei ins Repository (Upload mit Fortschritt)");
await nav("Repository");
await page("Repository");
setValue(document.querySelector("input[aria-label=Ordner]"), "Smoke");
const up = document.querySelector("input[aria-label='Datei wählen']");
Object.defineProperty(up, "files", { configurable: true, value: [new window.File(["SMOKE-INSTALLER-" + "X".repeat(5000)], "smoke_setup.exe")] });
up.dispatchEvent(new window.Event("change", { bubbles: true }));
await waitFor("Upload fertig", () => byText(".uploads .badge", "hochgeladen"));
await waitFor("Datei in der Liste", () => row("smoke_setup.exe")?.textContent.includes("Smoke"));

step("8 Aufgabe im Editor (Datei, Skript, Wenn/Dann, Fehlermarkierung)");
await nav("Aufgaben");
click(await waitFor("Neue Aufgabe", () => byText("a.button", "Neue Aufgabe")));
await page("Neue Aufgabe");
setValue(input("name"), "Smoke-Aufgabe");
setValue(input("folder"), "Test/Smoke");
const topAdd = () => $$("select.add-step").at(-1);
const work = (process.env.TEMP || "/tmp") + "\\edgar-smoke-" + Date.now();
let li = await addStep(topAdd(), "file.download");
const fileSel = fieldIn(li, "Datei");
setSelect(fileSel, [...fileSel.options].find((o) => o.textContent.includes("smoke_setup.exe")).value);
setValue(fieldIn(li, "Zielordner"), work);
li = await addStep(topAdd(), "script.powershell");
setValue(li.querySelector("textarea.code"), `if (Test-Path "${work}\\smoke_setup.exe") { Write-Output "SMOKE-INSTALLER gefunden, Gruss: $env:EDGAR_VAR_GRUSS" } else { exit 2 }`);
li = await addStep(topAdd(), "if");
setSelect(fieldIn(li, "Bedingung"), "os.is");
setValue(fieldIn(li, "Wert"), "windows");
const inner = await addStep(li.querySelector(".branch select.add-step"), "var.set"); // Name fehlt absichtlich
li = await addStep(topAdd(), "file.delete");
setValue(fieldIn(li, "Pfad"), `${work}\\smoke_setup.exe`);
click(await button("Entwurf speichern"));
await waitFor("Fehler am richtigen Schritt markiert", () => byText(".error", "Schritt 3.dann.1") && document.querySelector("li.step.has-error") === inner);
setValue(fieldIn(inner, "Name"), "GEPRUEFT");
setValue(fieldIn(inner, "Wert"), "ja");
click(await button("Entwurf speichern"));
await waitFor("gespeichert, Versionen sichtbar", () => path(/^\/aufgaben\/[0-9a-f-]{36}$/) && byText("td", "v1") && byText(".badge", "Entwurf"));
const taskUrl = window.location.pathname;
const taskId = taskUrl.split("/").pop();

step("9 Test und Ausführung auf dem Testgerät (mit Parameter)");
click(await button("In den Test"));
await waitFor("im Test", () => byText(".notice", "im Test"));
await runOn("GRUSS=Hallo");
await waitFor("Auftragsseite aktualisiert sich bis Erfolg", () => byText("h1", "Smoke-Aufgabe") && row(HOST)?.querySelector(".badge")?.textContent === "erfolgreich" && !document.querySelector(".live"), 60000);

step("10 Protokollbaum");
click(byText("tr.grid-row a.button", "Protokoll"));
await waitFor("Protokollseite", () => path(/^\/ausfuehrungen\//) && byText(".log-step", "PowerShell"));
click(byText(".log-step .log-head", "PowerShell").querySelector("button"));
await waitFor("Skriptausgabe mit Parameter", () => byText("pre.log-output", "SMOKE-INSTALLER gefunden, Gruss: Hallo"));
click(byText(".log-step .log-head", "Wenn").querySelector("button"));
await waitFor("Bedingung und Zweig", () => byText(".log-line", "Bedingung os.is") && byText(".branch-title", "dann") && byText(".log-step", "Variable setzen"));
click(byText(".log-step .log-head", "Variable setzen").querySelector("button"));
await waitFor("gesetzte Variable", () => byText(".log-line.var", "GEPRUEFT"));
await waitFor("alle Schritte erfolgreich (grün)", () => $$(".log-step").length >= 5 && $$(".log-step").every((l) => l.classList.contains("ok") && l.querySelector(".ico.ok")) && byText(".log-step", "Datei/Ordner löschen"));
click(await button("Als Text"));
const logText = await blobText(await waitFor("Protokoll-Download", () => lastBlob));
if (!logText.includes("SMOKE-INSTALLER gefunden")) throw new Error("Protokoll-Download unvollständig");

step("11 Auftragsliste");
await nav("Aufträge");
await waitFor("Auftragsliste", () => row("Smoke-Aufgabe")?.textContent.includes("abgeschlossen"));
setSelect(document.querySelector("select[aria-label='Filter Stufe']"), "freigegeben");
await waitFor("Filter Stufe", () => rowCount() === 0);
click(await button("Filter zurücksetzen"));

step("12 Freigeben und Aufgabenpaket ausführen");
await nav("Aufgaben");
click(await waitFor("Link zur Aufgabe", () => $$("tr.grid-row a[href^='/aufgaben/']").find((a) => a.textContent === "Smoke-Aufgabe")));
click(await button("Freigeben"));
await waitFor("freigegeben", () => byText(".notice", "freigegeben"));
await nav("Aufgabenpakete");
click(await waitFor("Neues Paket", () => byText("a.button", "Neues Paket")));
await page("Neues Aufgabenpaket");
setValue(input("name"), "Smoke-Paket");
setSelect(document.querySelector("select[aria-label='Aufgabe hinzufügen']"), taskId);
await waitFor("Aufgabe im Paket", () => byText("li.step .badge", "freigegeben v1"));
const paramBox = document.querySelector("li.step textarea");
setValue(paramBox, "GRUSS=aus dem Paket");
click(await button("Speichern"));
await waitFor("Paket gespeichert", () => path(/^\/pakete\/[0-9a-f-]{36}$/) && $$("button").some((b) => b.textContent.includes("Ausführen") && !b.disabled));
await runOn();
await waitFor("Paket-Auftrag erfolgreich", () => byText("h1", "Smoke-Paket") && row(HOST)?.querySelector(".badge")?.textContent === "erfolgreich", 60000);
click(byText("tr.grid-row a.button", "Protokoll"));
const group = await waitFor("Paket-Protokoll gegliedert", () => byText(".log-step.group .log-head", "Aufgabe: Smoke-Aufgabe"));
click(group.querySelector("button"));
click(await waitFor("PowerShell im Abschnitt", () => byText(".log-step.group .log-step .log-head", "PowerShell")).then((h) => h.querySelector("button")));
await waitFor("Paket-Parameter im Skript", () => byText("pre.log-output", "Gruss: aus dem Paket"));
await nav("Aufgabenpakete");
await waitFor("Paket bereit", () => row("Smoke-Paket")?.textContent.includes("bereit"));

step("13 Übersicht mit Kennzahlen");
await nav("Übersicht");
await waitFor("Kennzahlen", () => kpi("Geräte") === "1" && kpi("Online") === "1" && kpi("Ausführungen (7 Tage)") === "2" && byText(".card", "Smoke-Paket"));

step("13b Software-Kiosk (Kategorie, Eintrag, Erscheinungsbild, Vorschau, Start durch Mitarbeiter)");
await nav("Software-Kiosk");
await waitFor("Kiosk-Seite leer", () => byText("h1", "Software-Kiosk") && byText(".empty", "Noch keine Kategorien"));
click(await button("Kategorie"));
await waitFor("Kategorie-Dialog", () => input("catNameDe"));
setValue(input("catNameDe"), "Hilfsmittel");
setValue(input("catNameEn"), "Tools");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Kategorie angelegt", () => !document.querySelector(".modal") && byText(".notice", "Hilfsmittel"));
click(await button("Eintrag"));
await waitFor("Eintrag-Dialog", () => input("nameDe"));
setValue(input("nameDe"), "Smoke-Kiosk");
setValue(document.querySelector("textarea[name=descriptionDe]"), "Testeintrag aus dem Gesamttest");
const taskSel = document.querySelector("select[name=taskId]");
setSelect(taskSel, [...taskSel.options].find((o) => o.textContent.includes("Smoke-Aufgabe")).value);
await waitFor("Hinweis freigegebene Version", () => byText(".field-hint", "freigegebene Version v1"));
click(document.querySelector("button[aria-label=Drucker]"));
setValue(document.querySelector("textarea[name=params]"), "GRUSS=aus dem Kiosk");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Eintrag sichtbar", () => !document.querySelector(".modal") && row("Smoke-Kiosk")?.textContent.includes("sichtbar") && row("Smoke-Kiosk")?.textContent.includes("Hilfsmittel"));
click(byText("button.tab", "Erscheinungsbild"));
await waitFor("Erscheinungsbild", () => input("titleDe"));
setValue(input("titleDe"), "Firmen-Kiosk");
setValue(input("accentColor"), "#0b6e4f");
setValue(input("supportDe"), "Bei Problemen: IT-Hotline 1234");
click(await button("Speichern"));
await waitFor("Erscheinungsbild gespeichert", () => byText(".notice", "Erscheinungsbild gespeichert"));
click(byText("button.tab", "Vorschau"));
await waitFor("Vorschau Windows", () => byText(".kiosk-card", "Smoke-Kiosk") && byText(".kiosk-preview-head", "Firmen-Kiosk") && byText(".kiosk-support", "IT-Hotline 1234"));
setSelect(document.querySelector("select[aria-label='Plattform der Vorschau']"), "darwin");
await waitFor("Vorschau macOS leer", () => byText(".kiosk-preview .empty", "keine Einträge sichtbar"));
const kioskItem = (await apiGet("/api/v1/kiosk")).items.find((i) => i.nameDe === "Smoke-Kiosk");
console.log("KIOSK_RUN=" + kioskItem.id); // Go startet den Eintrag wie ein Mitarbeiter in der Kiosk-App
await nav("Aufträge");
for (let i = 0; !(row("Kiosk")?.textContent.includes("abgeschlossen")); i++) {
  if (i > 120) throw new Error("Kiosk-Auftrag erscheint nicht als abgeschlossen in der Auftragsliste");
  click(await button("Aktualisieren"));
  await sleep(500);
}
click(row("Kiosk").querySelector("a"));
await waitFor("Kiosk-Auftrag", () => byText("h1", "Smoke-Aufgabe") && byText("h1", "Kiosk") && row(HOST)?.querySelector(".badge")?.textContent === "erfolgreich");
click(byText("tr.grid-row a.button", "Protokoll"));
click(await waitFor("PowerShell-Schritt", () => byText(".log-step .log-head", "PowerShell")).then((h) => h.querySelector("button")));
await waitFor("Kiosk-Parameter im Skript", () => byText("pre.log-output", "Gruss: aus dem Kiosk"));

step("13c Updates und Schwachstellen (Suche, Ring, Freigabe, Befund, Installation per Aufgabe, Befund behoben, Compliance)");
await nav("Geräte");
click(await waitFor("Gerät", () => row(HOST)?.querySelector("a")));
await waitFor("Gerätedetail", () => document.querySelector("h1")?.textContent === HOST);
click(byText("button.tab", "Updates"));
await waitFor("Update-Reiter", () => byText(".facts dd", "noch nie"));
click(await button("Jetzt suchen"));
await waitFor("Suche angefordert", () => byText(".notice", "Suche angefordert"));
await waitFor("gemeldete Updates", () => row("Kumulatives Update") && row("Intel - Display"), 60000);
const ringSel = document.querySelector("select[aria-label='Update-Ring des Geräts']");
setSelect(ringSel, [...ringSel.options].find((o) => o.textContent === "Test").value);
await waitFor("Ring zugewiesen", () => byText(".notice", "Update-Ring geändert") && byText(".muted", "Wartungsfenster: Mo, Di, Mi, Do, Fr 12:00 Uhr"));
await nav("Updates");
await waitFor("Update-Übersicht", () => byText("h1", "Updates") && byText(".kpi", "Ring Test · 1 Geräte"));
click(byText("button.tab", "Updates"));
await waitFor("Katalog", () => row("Kumulatives Update"));
click(await waitFor("Freigabe-Knopf Test", () => row("Kumulatives Update").querySelector("button[title='Für Test freigeben']")));
await waitFor("freigegeben", () => byText(".notice", "Freigabe erteilt") && row("Kumulatives Update")?.querySelector("button.approve.on"));
click(row("Intel - Display").querySelector("input[type=checkbox]"));
click(await button("Ablehnen"));
await waitFor("abgelehnt", () => byText(".notice", "1 Update(s) abgelehnt") && row("Intel - Display")?.textContent.includes("abgelehnt"));
// Schwachstelle zum fehlenden Update (MSRC-Feed vom Testserver), verknüpft mit der Freigabe
await nav("Schwachstellen");
await waitFor("Schwachstellen-Übersicht", () => byText("h1", "Schwachstellen") && byText(".kpi-sub", "1 kritisch") && byText(".kpi-sub", "von 1 Geräten"), 30000);
click(byText("button.tab", "Schwachstellen"));
click(await waitFor("CVE in der Liste", () => row("CVE-2026-21001")?.querySelector("a")));
await waitFor("CVE-Detail mit Gerät und Freigabe", () => byText("h1", "CVE-2026-21001") && row(HOST)?.textContent.includes("KB5050001")
  && row(HOST)?.querySelector(".badge.ok")?.textContent === "freigegeben" && row(HOST)?.textContent.includes("sicher"));
click(row(HOST).querySelector("a"));
await waitFor("Gerätereiter Schwachstellen", () => document.querySelector("h1")?.textContent === HOST && row("CVE-2026-21001")?.textContent.includes("Kritisch 8.8"));
// Installation über eine Aufgabe (wie im Patchday-Paket)
await nav("Aufgaben");
click(await waitFor("Neue Aufgabe", () => byText("a.button", "Neue Aufgabe")));
await page("Neue Aufgabe");
setValue(input("name"), "Patchday");
const upd = await addStep($$("select.add-step").at(-1), "updates.install");
setSelect(fieldIn(upd, "Neustart"), "never");
click(await button("Entwurf speichern"));
await waitFor("gespeichert", () => path(/^\/aufgaben\/[0-9a-f-]{36}$/) && byText("td", "v1"));
click(await button("In den Test"));
await waitFor("im Test", () => byText(".notice", "im Test"));
await runOn();
await waitFor("Patchday erfolgreich", () => byText("h1", "Patchday") && row(HOST)?.querySelector(".badge")?.textContent === "erfolgreich", 60000);
click(byText("tr.grid-row a.button", "Protokoll"));
await waitFor("Ergebnis im Protokoll", () => byText(".log-step", "1 von 1 Updates installiert"));
await nav("Updates");
await waitFor("Compliance konform", () => byText(".kpi", "Ring Test · 1 Geräte") && byText(".kpi", "100 %") && row(HOST)?.textContent.includes("konform") && row(HOST)?.textContent.includes("Neustart"), 30000);
// nach der Installation verschwindet der Befund; Feeds und Zuordnungen
await nav("Schwachstellen");
click(await waitFor("Reiter Schwachstellen", () => byText("button.tab", "Schwachstellen")));
await waitFor("Befund nach Update behoben", () => document.body.textContent.includes("Keine offenen Schwachstellen"), 40000);
click(byText("button.tab", "Feeds"));
await waitFor("Feed-Stand MSRC", () => byText("td", "Microsoft (MSRC)")?.closest("tr")?.textContent.includes("aktuell") && byText("td", "Debian (OSV)")?.closest("tr")?.textContent.includes("nicht benötigt"));
click(await button("Jetzt neu laden"));
await waitFor("Neuladen angefordert", () => byText(".notice", "Neuladen angefordert"));
click(byText("button.tab", "Software-Zuordnungen"));
click(await waitFor("Knopf Zuordnung", () => $$("button.primary").find((b) => b.textContent.trim() === "Zuordnung")));
setValue(await waitFor("Muster-Feld", () => input("pattern")), "(");
setValue(input("vendor"), "contoso");
setValue(input("product"), "viewer");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Muster geprüft", () => byText(".modal .error", "regulärer Ausdruck"));
setValue(input("pattern"), "^Contoso Viewer");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Zuordnung angelegt", () => !document.querySelector(".modal") && byText("td code", "^Contoso Viewer"));
click(await waitFor("Löschen-Knopf", () => document.querySelector("button[aria-label='Zuordnung ^Contoso Viewer löschen']")));
await waitFor("Zuordnung gelöscht", () => !byText("td code", "^Contoso Viewer"));
await nav("Updates");
await waitFor("Update-Seite", () => byText("h1", "Updates"));
click(byText("button.tab", "Ringe"));
click(await waitFor("Ring Server", () => byText("tr.grid-row button.link", "Server")));
await waitFor("Ring-Editor", () => input("ringName")?.value === "Server");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Ring gespeichert", () => !document.querySelector(".modal"));
click(byText("button.tab", "Einstellungen"));
setValue(await waitFor("WSUS-Feld", () => input("wsusServer")), "ftp://falsch");
click(await button("Speichern"));
await waitFor("WSUS-Prüfung", () => byText(".error", "WSUS-Adresse"));
setValue(input("wsusServer"), "");
click(await button("Speichern"));
await waitFor("Einstellungen gespeichert", () => byText(".notice", "Gespeichert"));

step("13d Sicherheit (Status, BitLocker aktivieren mit Hinterlegung, Schlüssel abrufen, Suche)");
await nav("Geräte");
click(await waitFor("Gerät", () => row(HOST)?.querySelector("a")));
await waitFor("Gerätedetail", () => document.querySelector("h1")?.textContent === HOST);
click(byText("button.tab", "Sicherheit"));
const badgeIn = (sel, text) => $$(sel + " .badge").some((b) => b.textContent === text);
await waitFor("Sicherheitsstatus", () => badgeIn(".facts dd", "unverschlüsselt") && badgeIn(".facts dd", "aktiv"), 30000);
const secSel = document.querySelector("select[aria-label='Sicherheitsaktion für dieses Gerät']");
setSelect(secSel, [...secSel.options].find((o) => o.textContent === "BitLocker aktivieren (TPM)").value);
await waitFor("BitLocker beauftragt", () => byText(".notice", "„BitLocker aktivieren (TPM)“ für 1 Gerät(e) beauftragt"));
await waitFor("verschlüsselt und Schlüssel hinterlegt", () => badgeIn(".facts dd", "verschlüsselt") && badgeIn(".facts dd", "hinterlegt") && byText("td code", "5A0C1E55-1234-4000-8000-00000000C0DE"), 60000);
click(document.querySelector("button[aria-label='Schlüssel 5A0C1E55 anzeigen']"));
await waitFor("Abruf-Dialog", () => document.querySelector(".modal") && input("reason"));
setValue(input("reason"), "Smoke-Test: Wiederherstellung");
click(await button("Schlüssel anzeigen", document.querySelector(".modal")));
await waitFor("Wiederherstellungsschlüssel angezeigt", () => document.querySelector(".recovery-key")?.textContent === "123354-000011-654357-111111-222222-333333-444444-555555");
click(await button("Schließen", document.querySelector(".modal")));
await waitFor("Abruf gezählt", () => !document.querySelector(".modal") && byText("td", "1× · zuletzt"));
await nav("Defender & Verschlüsselung");
await waitFor("Sicherheitsübersicht", () => byText("h1", "Sicherheit") && byText(".kpi", "Verschlüsselt1 / 1") && row(HOST)?.textContent.includes("hinterlegt"), 30000);
click(byText("button.tab", "BitLocker-Schlüssel"));
setValue(await waitFor("Suchfeld", () => input("keySearch")), "5a0c1e55");
click(await button("Suchen"));
await waitFor("Schlüssel gefunden", () => byText("td code", "5A0C1E55") && byText("td a", HOST));
step("13e OS-Deployment (Medien, Vorlage, Neuinstallation aus den Gerätedetails, Installationsablauf, Protokoll, Kennwort)");
await nav("OS-Deployment");
await waitFor("OSD-Seite", () => byText("h1", "OS-Deployment") && byText(".error", "noch nie gestartet"));
click(byText("button.tab", "Medien"));
await waitFor("Medium erkannt", () => byText("td", "linux/debian-12")?.closest("tr")?.textContent.includes("vollständig"));
click(byText("button.tab", "Vorlagen"));
click(await waitFor("Knopf Vorlage", () => $$("button.primary").find((b) => b.textContent.trim() === "Vorlage")));
setValue(await waitFor("Vorlagenname", () => input("name")), "Debian 12 Server");
setSelect(document.querySelector(".modal select[name=os]"), "debian");
setSelect(await waitFor("Bootmedium", () => [...(document.querySelector(".modal select[name=bootMedia]")?.options ?? [])].some((o) => o.value === "linux/debian-12") && document.querySelector(".modal select[name=bootMedia]")), "linux/debian-12");
click(await button("Speichern", document.querySelector(".modal")));
await waitFor("Vorlage gespeichert", () => !document.querySelector(".modal") && byText("td button.link", "Debian 12 Server"));
await nav("Geräte");
click(await waitFor("Gerät", () => row(HOST)?.querySelector("a")));
await waitFor("Gerätedetail", () => document.querySelector("h1")?.textContent === HOST);
click(await button("Neu installieren"));
await waitFor("Neuinstallation-Dialog", () => document.querySelector(".modal") && input("mac"));
setValue(input("hostname"), "smoke-deb");
setValue(input("mac"), "52-54-00-12-34-56");
click(await button("Zuweisung anlegen", document.querySelector(".modal")));
await waitFor("Zuweisung angelegt", () => !document.querySelector(".modal") && document.body.textContent.includes("Zuweisung angelegt"));
// Installationsprogramm nachspielen (wie GRUB und der Debian-Installer über HTTP)
let r = await fetch(`${OSD_BASE}/osd/boot/grub/edgar-52:54:00:12:34:56.cfg`);
const grub = await r.text();
const preseedUrl = grub.match(/url=(\S+\/preseed\.cfg)/)?.[1];
if (!preseedUrl) throw new Error("grub.cfg ohne Preseed-Adresse: " + grub);
const preseed = await (await fetch(preseedUrl)).text();
if (!preseed.includes("d-i passwd/user-password-crypted password $6$") || !preseed.includes("smoke-deb")) throw new Error("Preseed: " + preseed);
const tokenUrl = preseedUrl.replace(/\/preseed\.cfg$/, "");
const fin = await (await fetch(tokenUrl + "/finish.sh")).text();
if (!/"token":"pt_[A-Za-z0-9_-]+"/.test(fin)) throw new Error("finish.sh ohne Registrierungstoken");
r = await fetch(tokenUrl + "/progress", { method: "POST", body: new URLSearchParams({ stage: "finalizing", message: "Agent installiert, Neustart" }) });
if (r.status !== 204) throw new Error("Fortschritt: " + r.status);
await nav("OS-Deployment");
await waitFor("Zuweisung im Abschluss", () => row("smoke-deb")?.textContent.includes("wird abgeschlossen") && row("smoke-deb")?.textContent.includes("Debian 12 Server"), 20000);
click(row("smoke-deb").querySelector("button.link"));
await waitFor("Protokoll", () => byText(".osd-log", "Bootmenü geladen") && byText(".osd-log", "Antwortdatei") && byText(".osd-log", "Agent installiert, Neustart"));
setValue(input("pwReason"), "Smoke-Test: Erstanmeldung");
click(await button("Kennwort anzeigen", document.querySelector(".modal")));
await waitFor("Kennwort angezeigt", () => document.querySelector(".modal code.recovery-key")?.textContent.length === 20 && byText(".modal code", "lokaladmin"));
if (preseed.includes(document.querySelector(".modal code.recovery-key").textContent)) throw new Error("Kennwort im Klartext im Preseed");
click(document.querySelector(".modal button[aria-label='Schließen']"));
await waitFor("Dialog zu", () => !document.querySelector(".modal"));
step("14 Geräteliste (Suche, Filter, Gruppierung, CSV)");
await nav("Geräte");
await waitFor("Gerät in der Liste", () => rowCount() === 1);
setValue(document.querySelector("input[aria-label=Suchen]"), "zz-gibt-es-nicht");
await waitFor("Suche ohne Treffer", () => rowCount() === 0 && document.body.textContent.includes("Keine Treffer"));
click(await button("Filter zurücksetzen"));
await waitFor("Filter zurückgesetzt", () => rowCount() === 1);
setSelect(document.querySelector("select[aria-label='Filter Status']"), "offline");
await waitFor("Statusfilter offline", () => rowCount() === 0);
setSelect(document.querySelector("select[aria-label='Filter Status']"), "online");
await waitFor("Statusfilter online", () => rowCount() === 1);
setSelect(document.querySelector("select[aria-label='Gruppieren nach']"), "updateRing");
await waitFor("Gruppe Testring", () => byText("tr.group-row", "Agent-Ring: Testring") && rowCount() === 1);
setSelect(document.querySelector("select[aria-label='Gruppieren nach']"), "");
lastBlob = null;
click(await button("CSV"));
const csv = await blobText(await waitFor("CSV erzeugt", () => lastBlob));
if (!csv.includes("Status;Gerät;") || !csv.includes(HOST) || !csv.includes("Testring")) throw new Error("CSV-Export unvollständig:\n" + csv);
click(await button("Filter zurücksetzen"));

step("15 Gerätedetails");
click(row(HOST).querySelector("a"));
await waitFor("Detailseite", () => document.querySelector("h1")?.textContent === HOST);
await waitFor("Inventar", () => byText(".facts dt", "Hersteller") && byText(".facts dd", "Test"));
click(byText("button.tab", "Software"));
await waitFor("Software-Liste", () => document.querySelector(".grid-count")?.textContent.includes("Einträge"));
click(byText("button.tab", "Hardware"));
await waitFor("Hardware", () => byText("h2", "Prozessoren"));
click(byText("button.tab", "Ausführungen"));
await waitFor("Ausführungen des Geräts", () => $$("td").filter((t) => t.textContent.includes("Smoke-")).length >= 2 && byText(".badge", "erfolgreich"));

step("16 Registrierung (Token aufgebraucht, neues widerrufen)");
await nav("Registrierung");
await waitFor("erstes Token aufgebraucht", () => row("Smoke-Test")?.textContent.includes("aufgebraucht"));
setValue(input("description"), "Zweites-Token");
click(await button("Token erzeugen"));
await waitFor("zweites Token aktiv", () => row("Zweites-Token")?.textContent.includes("aktiv"));
click(row("Zweites-Token").querySelector("button"));
await waitFor("Token widerrufen", () => row("Zweites-Token")?.textContent.includes("widerrufen"));

step("17 Agent-Updates");
await nav("Agent-Updates");
await waitFor("Versionsstand", () => byText("h1", "Agent-Updates") && byText("td code", "0.1.0-smoke"));

step("18 Administratoren (anlegen, deaktivieren, aktivieren)");
await nav("Administratoren");
await waitFor("Liste mit eigenem Konto", () => row("(Sie)"));
click(await button("Administrator anlegen"));
await waitFor("Dialog", () => document.querySelector(".modal input[name=username]"));
setValue(document.querySelector(".modal input[name=username]"), "bert");
setValue(document.querySelector(".modal input[name=displayName]"), "Bert Neu");
setValue(document.querySelector(".modal input[name=initialPassword]"), "Start-Passwort-123!");
setValue(document.querySelector(".modal input[name=initialPassword2]"), "Start-Passwort-123!");
click(await button("Anlegen", document.querySelector(".modal")));
await waitFor("bert angelegt", () => !document.querySelector(".modal") && row("bert")?.textContent.includes("ausstehend"));
click(await button("Deaktivieren", row("bert")));
await waitFor("bert deaktiviert", () => row("bert")?.textContent.includes("deaktiviert"));
click(await button("Aktivieren", row("bert")));
await waitFor("bert aktiv", () => row("bert") && !row("bert").textContent.includes("deaktiviert"));

step("18b Agentloses Linux-Gerät (SSH) anlegen und prüfen");
await nav("Agentlose Geräte");
await waitFor("leere Liste", () => byText("h1", "Agentlose Linux-Geräte") && document.querySelector(".content").textContent.includes("Noch keine agentlosen Geräte"));
click(await button("Gerät hinzufügen"));
await waitFor("Formular", () => document.querySelector(".modal input[name=address]"));
setValue(document.querySelector(".modal input[name=address]"), "127.0.0.1");
setValue(document.querySelector(".modal input[name=port]"), "1"); // geschlossen -> sofort "nicht erreichbar"
setValue(document.querySelector(".modal input[name=name]"), "LX-SMOKE");
setSelect(document.querySelector(".modal select[name=level]"), "manage");
click(await button("Anlegen und Schlüssel erzeugen", document.querySelector(".modal")));
const setup = await waitFor("Einrichtungsbefehle", () => byText("pre.code-block", "restrict ssh-ed25519"));
if (!setup.textContent.includes("useradd") || !setup.textContent.includes("/etc/sudoers.d/edgar") || !setup.textContent.includes("edgar:LX-SMOKE")) throw new Error("Einrichtungsbefehle unvollständig:\n" + setup.textContent);
click(await button("Verbindung prüfen", document.querySelector(".modal")));
await waitFor("Prüfergebnis", () => byText(".modal dd", "nein") && byText(".modal p", "nicht möglich"));
click(document.querySelector(".modal button[aria-label=Schließen]"));
await waitFor("Zeile mit Status", () => !document.querySelector(".modal") && row("LX-SMOKE")?.textContent.includes("Host-Key offen"));
await nav("Geräte");
await waitFor("in der Geräteliste als agentlos", () => row("LX-SMOKE")?.textContent.includes("agentlos"));

step("19 Audit-Log (Filter, Integrität)");
await nav("Audit-Log");
await waitFor("Einträge", () => row("Administrator angelegt") && row("Registrierungstoken widerrufen") && row("Version freigegeben") && row("Anmeldung fehlgeschlagen") && row("Agentloses Gerät angelegt"));
setSelect(document.querySelector("select[aria-label='Filter Bereich']"), "Aufgaben");
await waitFor("Filter Bereich", () => rowCount() > 0 && $$("tr.grid-row").every((r) => /Aufgabe|Entwurf|Version/.test(r.textContent)));
click(await button("Integrität prüfen"));
await waitFor("Integrität bestätigt", () => byText(".notice", "Integrität bestätigt"));

step("20 Mein Konto, Abmelden");
click(document.querySelector(".topbar button.user"));
await waitFor("Konto-Dialog", () => document.querySelector(".modal input[name=currentPassword]"));
click(document.querySelector(".modal button[aria-label=Schließen]"));
await waitFor("Dialog zu", () => !document.querySelector(".modal"));
click(await button("Abmelden"));
await waitFor("abgemeldet", () => byText(".notice", "Sie wurden abgemeldet"));

step("21 Erneut anmelden mit Bestätigungscode");
setValue(input("username"), "anna");
setValue(input("password"), PASSWORD);
await submit();
await waitFor("Code-Abfrage", () => byText("h1", "Bestätigungscode") && input("code"));
// Ein Code gilt nur einmal -> nächsten Zeitschritt abwarten
await sleep((30 - (Math.floor(Date.now() / 1000) % 30) + 1) * 1000);
setValue(input("code"), totp(totpSecret));
await submit();
// man landet wieder auf der zuletzt geöffneten Seite
await waitFor("zurück auf der letzten Seite", () => document.querySelector(".topbar") && byText("h1", "Audit-Log"));
await nav("Übersicht");
await page("Übersicht");
click(await button("Abmelden"));
await waitFor("abgemeldet", () => byText(".notice", "Sie wurden abgemeldet"));

if (errors.length) throw new Error(errors.join("\n"));
console.log("SMOKE OK");
process.exit(0);
