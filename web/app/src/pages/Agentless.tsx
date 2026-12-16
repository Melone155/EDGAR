// Agentlose Linux-Geräte (Debian/Ubuntu): Verwaltung über SSH ohne Agent.
// Ablauf: anlegen -> Schlüssel auf dem Zielsystem eintragen -> Verbindung
// prüfen -> Host-Key-Fingerabdruck bestätigen -> der Worker übernimmt.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { KeyRound, Plus, RefreshCw, ShieldCheck, Terminal } from "lucide-react";
import { api, get, type AgentlessLevel, type AgentlessProbe, type AgentlessTarget } from "../api";
import { ago, fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";
import { CopyButton } from "./Enrollment";

export const levelLabel: Record<AgentlessLevel, string> = { inventory: "Nur Inventar", manage: "Verwaltung" };

export function targetState(t: AgentlessTarget): { label: string; tone: "ok" | "bad" | "warn" | "" } {
  if (t.revokedAt) return { label: "gesperrt", tone: "bad" };
  if (t.paused) return { label: "pausiert", tone: "" };
  if (!t.hostKeyFingerprint) return { label: "Host-Key offen", tone: "warn" };
  if (t.lastError) return { label: "Fehler", tone: "bad" };
  if (!t.lastContactAt) return { label: "wartet", tone: "" };
  return { label: "bereit", tone: "ok" };
}

const col = createColumnHelper<AgentlessTarget>();

// Befehle für das Zielsystem: Benutzer, Schlüssel, ggf. sudo ohne Kennwort.
export function setupScript(t: AgentlessTarget, key = t.authorizedKey): string {
  const home = t.username === "root" ? "/root" : `/home/${t.username}`;
  const lines = [] as string[];
  if (t.username !== "root") {
    lines.push(`# Benutzer ohne Kennwort (Anmeldung nur mit Schlüssel)`, `id ${t.username} >/dev/null 2>&1 || sudo useradd --system --create-home --shell /bin/bash ${t.username}`);
  }
  lines.push(
    `sudo install -d -m 700 -o ${t.username} -g ${t.username} ${home}/.ssh`,
    `echo '${key}' | sudo tee -a ${home}/.ssh/authorized_keys >/dev/null`,
    `sudo chown ${t.username}: ${home}/.ssh/authorized_keys && sudo chmod 600 ${home}/.ssh/authorized_keys`,
  );
  if (t.level === "manage" && t.username !== "root") {
    lines.push(`# Stufe „Verwaltung“: Updates und Aufgaben brauchen Root-Rechte`, `echo '${t.username} ALL=(root) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/edgar >/dev/null && sudo chmod 440 /etc/sudoers.d/edgar && sudo visudo -cf /etc/sudoers.d/edgar`);
  }
  lines.push(`# Fingerabdruck des Host-Keys (zum Vergleich beim Bestätigen)`, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`);
  return lines.join("\n");
}

export function Agentless() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["agentless"], queryFn: () => get<{ items: AgentlessTarget[] }>("/api/v1/agentless").then((r) => r.items), refetchInterval: 30_000 });
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const data = useMemo(() => q.data ?? [], [q.data]);
  const columns = useMemo(() => [
    col.accessor((t) => targetState(t).label, {
      id: "state", header: "Status", cell: (c) => { const s = targetState(c.row.original); return <Badge tone={s.tone}>{s.label}</Badge>; }, filterFn: "equalsString",
      meta: { label: "Status", filter: "select", options: ["bereit", "wartet", "Host-Key offen", "Fehler", "pausiert", "gesperrt"].map((v) => ({ value: v, label: v })), width: 130 },
    }),
    col.accessor("hostname", {
      header: "Gerät", enableGrouping: false, cell: (c) => <button type="button" className="link" onClick={() => setOpen(c.row.original.deviceId)}>{c.getValue()}</button>,
      meta: { label: "Gerät", filter: "text" },
    }),
    col.accessor((t) => `${t.username}@${t.address}${t.port !== 22 ? ":" + t.port : ""}`, { id: "ssh", header: "SSH", meta: { label: "SSH-Ziel", filter: "text" } }),
    col.accessor((t) => levelLabel[t.level], { id: "level", header: "Stufe", filterFn: "equalsString", meta: { label: "Stufe", filter: "select", options: Object.values(levelLabel).map((v) => ({ value: v, label: v })) } }),
    col.accessor("osName", { header: "Betriebssystem", meta: { label: "Betriebssystem", filter: "text" } }),
    col.accessor((t) => t.lastContactAt ?? "", { id: "contact", header: "Letzter Kontakt", enableGrouping: false, cell: (c) => <span title={fmtTime(c.row.original.lastContactAt)}>{ago(c.row.original.lastContactAt)}</span>, meta: { label: "Letzter Kontakt", csv: (t) => fmtTime(t.lastContactAt) } }),
    col.accessor((t) => t.inventoryAt ?? "", { id: "inv", header: "Inventar", enableGrouping: false, cell: (c) => ago(c.row.original.inventoryAt), meta: { label: "Inventar", csv: (t) => fmtTime(t.inventoryAt) } }),
    col.accessor("lastError", { header: "Letzter Fehler", enableGrouping: false, meta: { label: "Letzter Fehler", filter: "text" } }),
  ], []);

  return (
    <>
      <PageHeader title="Agentlose Linux-Geräte" subtitle="Debian und Ubuntu ohne Agent – Inventar, Updates und Aufgaben über SSH"
        actions={<>
          <button type="button" onClick={() => q.refetch()} disabled={q.isFetching}><RefreshCw size={15} /> Aktualisieren</button>
          <button type="button" className="primary" onClick={() => setCreating(true)}><Plus size={15} /> Gerät hinzufügen</button>
        </>} />
      <div className="notice">
        Der Server verbindet sich per SSH mit einem eigenen Schlüssel je Gerät. Ohne Agent gibt es keinen Kiosk, keine Ausführung als angemeldeter Benutzer und keine Echtzeit-Meldungen;
        Inventar und Update-Suche laufen alle 6 Stunden, Updates im Wartungsfenster des Patch-Rings. Port 22 muss vom Worker zum Zielsystem offen sein.
      </div>
      <ErrorBox error={q.error} />
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="agentless" data={data} columns={columns} getRowId={(t) => t.deviceId} csvName="agentlose-geraete"
          initialSort={[{ id: "hostname", desc: false }]}
          empty={<>Noch keine agentlosen Geräte. <button type="button" className="link" onClick={() => setCreating(true)}>Gerät hinzufügen</button></>} />
      )}
      {creating && <CreateDialog onClose={() => setCreating(false)} onCreated={async (t) => { setCreating(false); await Promise.all([qc.invalidateQueries({ queryKey: ["agentless"] }), qc.invalidateQueries({ queryKey: ["devices"] })]); setOpen(t.deviceId); }} />}
      {open && <TargetDialog id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

function CreateDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (t: AgentlessTarget) => void }) {
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    setBusy(true); setError(null);
    try {
      const t = await api<AgentlessTarget>("POST", "/api/v1/agentless", {
        name: d.name, address: d.address, port: Number(d.port || 22), username: d.username, level: d.level, hostKeyFingerprint: d.hostKeyFingerprint,
      });
      onCreated(t);
    } catch (err) { setError(err); } finally { setBusy(false); }
  }
  return (
    <Modal title="Agentloses Gerät hinzufügen" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={error} />
        <Field label="Adresse" hint="Hostname oder IP-Adresse, vom Worker aus erreichbar"><input name="address" required maxLength={255} autoFocus /></Field>
        <Field label="Name" hint="leer = Adresse"><input name="name" maxLength={255} /></Field>
        <Field label="SSH-Port"><input name="port" type="number" min={1} max={65535} defaultValue={22} /></Field>
        <Field label="Benutzer auf dem Zielsystem" hint="eigener Benutzer empfohlen (z. B. edgar); root nur, wenn kein sudo vorhanden ist"><input name="username" required defaultValue="edgar" pattern="[a-z_][a-z0-9_.\-]{0,31}" /></Field>
        <Field label="Stufe" hint="Nur Inventar: lesen ohne Root-Rechte. Verwaltung: Updates und Aufgaben, braucht sudo ohne Kennwort (faktisch Root-Zugriff).">
          <select name="level" defaultValue="inventory"><option value="inventory">Nur Inventar</option><option value="manage">Verwaltung</option></select>
        </Field>
        <Field label="Host-Key-Fingerabdruck (optional)" hint="Ausgabe von „ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub“ (SHA256:…). Stimmt er beim ersten Kontakt, ist der Host-Key ohne weitere Bestätigung festgelegt.">
          <input name="hostKeyFingerprint" placeholder="SHA256:…" pattern="SHA256:[A-Za-z0-9+/]{43}" />
        </Field>
        <div className="modal-actions"><button type="button" onClick={onClose}>Abbrechen</button><button type="submit" className="primary" disabled={busy}>Anlegen und Schlüssel erzeugen</button></div>
      </form>
    </Modal>
  );
}

const hostKeyLabel: Record<string, string> = {
  confirmed: "bestätigt und unverändert", new: "neu – noch nicht bestätigt", auto_confirmed: "stimmt mit dem angegebenen Fingerabdruck überein – bestätigt", changed: "GEÄNDERT – Vorsicht",
};

function TargetDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["agentless", id], queryFn: () => get<AgentlessTarget>(`/api/v1/agentless/${id}`) });
  const [probe, setProbe] = useState<AgentlessProbe | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [editing, setEditing] = useState(false);

  async function act<T>(label: string, fn: () => Promise<T>, done?: (r: T) => string | void) {
    setBusy(label); setError(null); setNotice("");
    try {
      const r = await fn();
      const msg = done?.(r);
      if (msg) setNotice(msg);
      await qc.invalidateQueries({ queryKey: ["agentless"] });
    } catch (err) { setError(err); } finally { setBusy(""); }
  }
  if (q.isLoading) return <Modal title="Agentloses Gerät" onClose={onClose}><Spinner /></Modal>;
  if (!q.data) return <Modal title="Agentloses Gerät" onClose={onClose}><ErrorBox error={q.error} /></Modal>;
  const t = q.data;
  const st = targetState(t);
  const seen = probe?.hostKeyFingerprint || t.hostKeySeenFingerprint;
  const needsConfirm = !!seen && seen !== t.hostKeyFingerprint && (!probe || probe.hostKeyStatus === "new" || probe.hostKeyStatus === "changed");

  return (
    <Modal wide title={<><Terminal size={18} /> {t.hostname}</>} onClose={onClose}>
      <p className="muted"><Badge tone={st.tone}>{st.label}</Badge> {t.username}@{t.address}:{t.port} · {levelLabel[t.level]} · angelegt von {t.createdBy} am {fmtTime(t.createdAt)}
        {" · "}<Link to={`/geraete/${t.deviceId}`}>Gerätedetails (Inventar, Updates, Aufträge)</Link></p>
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}
      {t.lastError && <div className="error">Letzter Fehler: {t.lastError}{t.nextTryAt ? ` – nächster Versuch ${fmtTime(t.nextTryAt)}` : ""}</div>}

      {!t.revokedAt && <Card title="1. Zielsystem vorbereiten" actions={<CopyButton text={setupScript(t)} label="Befehle kopieren" />}>
        <p className="muted small">Auf dem Zielsystem als Administrator ausführen. Die Zeile mit „restrict“ erlaubt nur Befehle (keine Weiterleitungen, kein Terminal).
          Der private Schlüssel bleibt verschlüsselt auf dem Server.</p>
        <pre className="code-block">{setupScript(t)}</pre>
        {t.nextAuthorizedKey && <>
          <p><strong>Schlüsselwechsel:</strong> neuen Schlüssel zusätzlich eintragen. Er gilt, sobald er sich einmal anmelden konnte; danach die alte Zeile entfernen.</p>
          <div className="snippet"><div className="snippet-head"><strong>Neuer Schlüssel</strong><CopyButton text={t.nextAuthorizedKey} /></div><pre className="code-block">{t.nextAuthorizedKey}</pre></div>
        </>}
      </Card>}

      {!t.revokedAt && <Card title="2. Verbindung prüfen und Host-Key bestätigen" actions={
        <button type="button" disabled={!!busy} onClick={() => act("Prüfen", () => api<AgentlessProbe>("POST", `/api/v1/agentless/${id}/probe`), (r) => { setProbe(r); })}><ShieldCheck size={15} /> Verbindung prüfen</button>}>
        <dl className="facts">
          <dt>Bestätigter Host-Key</dt><dd>{t.hostKeyFingerprint ? <code>{t.hostKeyType} {t.hostKeyFingerprint}</code> : <span className="muted">noch keiner</span>}</dd>
          {probe && <>
            <dt>Erreichbar</dt><dd>{probe.reachable ? "ja" : "nein"}</dd>
            {probe.reachable && <><dt>Angebotener Host-Key</dt><dd><code>{probe.hostKeyType} {probe.hostKeyFingerprint}</code> – {hostKeyLabel[probe.hostKeyStatus] ?? probe.hostKeyStatus}</dd></>}
            <dt>Anmeldung</dt><dd>{probe.authOk ? "in Ordnung" : "abgelehnt"}</dd>
            {probe.root !== "not_needed" && <><dt>Root (sudo)</dt><dd>{probe.root === "ok" ? "in Ordnung" : "fehlt"}</dd></>}
            {probe.osName && <><dt>Betriebssystem</dt><dd>{probe.osName}</dd></>}
          </>}
        </dl>
        {probe?.message && <p className={probe.hostKeyStatus === "changed" ? "error" : "muted"}>{probe.message}</p>}
        {needsConfirm && <div className="notice">
          <p>Vergleichen Sie den Fingerabdruck <code>{seen}</code> mit der Ausgabe von <code>ssh-keygen -lf …</code> auf dem Zielsystem (nicht über dieselbe Netzverbindung ermitteln, z. B. an der Konsole oder aus der VM-Verwaltung).</p>
          <button type="button" className="primary" disabled={!!busy} onClick={() => {
            if (!window.confirm(`Host-Key ${seen} wirklich bestätigen? Danach verbindet sich der Server nur noch mit genau diesem System.`)) return;
            void act("Bestätigen", () => api("POST", `/api/v1/agentless/${id}/hostkey`, { fingerprint: seen }), () => { setProbe(null); return "Host-Key bestätigt. Der Worker holt Inventar und Updates innerhalb einer Minute."; });
          }}>Fingerabdruck stimmt – bestätigen</button>
        </div>}
      </Card>}

      <Card title="3. Betrieb" actions={!t.revokedAt && <>
        <button type="button" disabled={!!busy || !t.hostKeyFingerprint} onClick={() => act("Inventar", () => api("POST", `/api/v1/agentless/${id}/request`, { what: "inventory" }), () => "Inventar beim nächsten Durchlauf (innerhalb einer Minute).")}><RefreshCw size={15} /> Inventar jetzt</button>
        <button type="button" disabled={!!busy || !t.hostKeyFingerprint} onClick={() => act("Suche", () => api("POST", `/api/v1/agentless/${id}/request`, { what: "scan" }), () => "Update-Suche beim nächsten Durchlauf (innerhalb einer Minute).")}>Update-Suche jetzt</button>
        <button type="button" disabled={!!busy} onClick={() => setEditing(true)}>Einstellungen</button>
      </>}>
        <dl className="facts">
          <dt>Letzter Kontakt</dt><dd>{t.lastContactAt ? fmtTime(t.lastContactAt) : "noch keiner"}</dd>
          <dt>Inventar</dt><dd>{t.inventoryAt ? fmtTime(t.inventoryAt) : "–"}</dd>
          <dt>Update-Suche</dt><dd>{t.scanAt ? fmtTime(t.scanAt) : "–"}</dd>
          <dt>Fehlversuche</dt><dd>{t.failCount}</dd>
          {t.keyWiped && <><dt>Schlüssel</dt><dd>gelöscht (Gerät gesperrt)</dd></>}
        </dl>
        {!t.revokedAt && <div className="modal-actions">
          <button type="button" disabled={!!busy} onClick={() => {
            if (!window.confirm("Neuen SSH-Schlüssel erzeugen? Der bisherige gilt, bis sich der neue einmal anmelden konnte.")) return;
            void act("Schlüssel", () => api("POST", `/api/v1/agentless/${id}/rotate-key`), () => "Neuer Schlüssel erzeugt – unter 1. zusätzlich eintragen.");
          }}><KeyRound size={15} /> Schlüssel erneuern</button>
          <button type="button" className="danger" disabled={!!busy || !t.hostKeyFingerprint} onClick={() => {
            if (!window.confirm("Bestätigten Host-Key verwerfen? Nur nach einer Neuinstallation des Zielsystems. Bis zur neuen Bestätigung verbindet sich der Server nicht.")) return;
            void act("Zurücksetzen", () => api("DELETE", `/api/v1/agentless/${id}/hostkey`), () => "Host-Key verworfen. Verbindung prüfen und den neuen bestätigen.");
          }}>Host-Key zurücksetzen</button>
        </div>}
        <p className="muted small">Sperren (Gerätedetails → Sperren) löscht den Schlüssel auf dem Server. Die Zeile in authorized_keys danach auf dem Zielsystem entfernen.</p>
      </Card>
      {editing && <EditDialog t={t} onClose={() => setEditing(false)} onSaved={async () => { setEditing(false); await Promise.all([qc.invalidateQueries({ queryKey: ["agentless"] }), qc.invalidateQueries({ queryKey: ["devices"] })]); }} />}
    </Modal>
  );
}

function EditDialog({ t, onClose, onSaved }: { t: AgentlessTarget; onClose: () => void; onSaved: () => void }) {
  const [error, setError] = useState<unknown>(null);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const d = Object.fromEntries(fd) as Record<string, string>;
    try {
      await api("PUT", `/api/v1/agentless/${t.deviceId}`, { name: d.name, address: d.address, port: Number(d.port || 22), username: d.username, level: d.level, paused: fd.get("paused") === "on" });
      onSaved();
    } catch (err) { setError(err); }
  }
  return (
    <Modal title="Einstellungen" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={error} />
        <Field label="Name"><input name="name" defaultValue={t.hostname} maxLength={255} /></Field>
        <Field label="Adresse" hint="Der Host-Key bleibt fest: zeigt die neue Adresse auf ein anderes System, schlägt die Verbindung fehl."><input name="address" defaultValue={t.address} required /></Field>
        <Field label="SSH-Port"><input name="port" type="number" min={1} max={65535} defaultValue={t.port} /></Field>
        <Field label="Benutzer"><input name="username" defaultValue={t.username} required pattern="[a-z_][a-z0-9_.\-]{0,31}" /></Field>
        <Field label="Stufe"><select name="level" defaultValue={t.level}><option value="inventory">Nur Inventar</option><option value="manage">Verwaltung</option></select></Field>
        <label className="check"><input type="checkbox" name="paused" defaultChecked={t.paused} /> pausiert (keine Verbindungen)</label>
        <div className="modal-actions"><button type="button" onClick={onClose}>Abbrechen</button><button type="submit" className="primary">Speichern</button></div>
      </form>
    </Modal>
  );
}
