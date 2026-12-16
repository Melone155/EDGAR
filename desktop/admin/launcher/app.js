// Startseite des Admin-Clients: Serverprofile verwalten und verbinden.
"use strict";

const $ = (s) => document.querySelector(s);
const list = $("#profiles"), form = $("#form"), errBox = $("#error");

async function call(method, path, body) {
  const res = await fetch("/__client/api/" + path, {
    method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error?.message || "Fehler " + res.status);
  return data;
}

function showError(e) { errBox.textContent = e ? e.message || String(e) : ""; errBox.hidden = !e; }

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "text") n.textContent = v;
    else n.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k) n.append(k);
  return n;
}

async function connect(p, btn) {
  showError(null);
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = "Verbinde …";
  try {
    await call("POST", "connect", { id: p.id });
    location.replace("/");
  } catch (e) {
    showError(e);
    btn.disabled = false;
    btn.textContent = old;
  }
}

function edit(p) {
  form.id.value = p ? p.id : "";
  form.url.value = p ? p.url : "";
  form.name.value = p ? p.name : "";
  $("#form-title").textContent = p ? "Server bearbeiten" : "Server hinzufügen";
  $("#cancel").hidden = !p;
  form.url.focus();
}

async function load() {
  const data = await call("GET", "profiles");
  $("#version").textContent = "Admin-Client " + data.version;
  list.replaceChildren(...data.items.map((p) => {
    const btn = el("button", { class: "primary", type: "button", text: "Verbinden", onclick: () => connect(p, btn) });
    return el("li", { class: "profile" + (p.id === data.current ? " current" : "") },
      el("div", { class: "grow" },
        el("strong", { text: p.name }),
        p.id === data.current ? el("span", { class: "badge", text: "verbunden" }) : p.id === data.last ? el("span", { class: "badge muted-badge", text: "zuletzt" }) : null,
        el("div", { class: "muted small", text: p.url })),
      btn,
      el("button", { type: "button", class: "ghost", text: "Bearbeiten", onclick: () => edit(p) }),
      el("button", { type: "button", class: "ghost", text: "Entfernen", onclick: async () => {
        if (!confirm(`Server „${p.name}“ entfernen? Die gespeicherte Anmeldung wird gelöscht.`)) return;
        try { await call("DELETE", "profiles/" + encodeURIComponent(p.id)); await load(); } catch (e) { showError(e); }
      } }));
  }));
  $("#empty").hidden = data.items.length > 0;
  if (!data.items.length) form.url.focus();
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError(null);
  try {
    const saved = await call("POST", "profiles", { id: form.id.value, url: form.url.value, name: form.name.value });
    const isNew = !form.id.value;
    edit(null);
    await load();
    if (isNew) { // neuen Server gleich verbinden
      const btn = [...list.querySelectorAll("li")].find((li) => li.textContent.includes(saved.url))?.querySelector("button.primary");
      if (btn) connect(saved, btn);
    }
  } catch (ex) { showError(ex); }
});
$("#cancel").addEventListener("click", () => edit(null));

load().catch(showError);
