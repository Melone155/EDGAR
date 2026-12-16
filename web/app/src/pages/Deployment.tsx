// OS-Deployment: Zuweisungen (Gerät -> Vorlage), Fortschritt, Vorlagen, Medien, unbekannte PXE-Geräte.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { HardDriveDownload, KeyRound, Plus, Trash2 } from "lucide-react";
import { api, get, type OsdAssignment, type OsdEvent, type OsdOverview, type OsdTemplate } from "../api";
import { ago, fmtSize, fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, Empty, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";

export const osdStateLabel: Record<string, string> = {
  pending: "wartet auf Netzwerkstart", booting: "startet", installing: "wird installiert", finalizing: "wird abgeschlossen", done: "fertig", failed: "fehlgeschlagen", canceled: "abgebrochen",
};
const osdTone = (s: string) => (s === "done" ? "ok" : s === "failed" ? "bad" : s === "canceled" ? "" : "warn");
export const OsdBadge = ({ s }: { s: string }) => <Badge tone={osdTone(s)}>{osdStateLabel[s] ?? s}</Badge>;
const osLabel: Record<string, string> = { windows: "Windows", ubuntu: "Ubuntu", debian: "Debian" };
const open = (s: string) => ["pending", "booting", "installing", "finalizing"].includes(s);

type Tab = "zuweisungen" | "vorlagen" | "medien" | "unbekannt";

export function Deployment() {
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "zuweisungen";
  const q = useQuery({ queryKey: ["osd"], queryFn: () => get<OsdOverview>("/api/v1/osd/overview"), refetchInterval: 5_000 });
  const reload = () => qc.invalidateQueries({ queryKey: ["osd"] });
  const [prefill, setPrefill] = useState<Partial<NewAsg> | null>(null);
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const ov = q.data;
  const st = ov.status;
  const tabs: [Tab, string, number?][] = [["zuweisungen", "Zuweisungen", ov.assignments.filter((a) => open(a.state)).length], ["vorlagen", "Vorlagen", ov.templates.length], ["medien", "Medien", ov.media.length], ["unbekannt", "Unbekannte PXE-Geräte", ov.seen.length]];
  return (
    <>
      <PageHeader title="OS-Deployment" subtitle="Windows, Ubuntu und Debian über das Netzwerk neu installieren – vom leeren Gerät bis zum registrierten Agenten"
        actions={<button type="button" className="primary" disabled={!ov.templates.length} onClick={() => setPrefill({})}><Plus size={15} /> Zuweisung</button>} />
      <div className={st.running ? "notice" : "error"} role="status">
        {st.running ? <>OSD-Dienst läuft auf <strong>{st.ip}</strong> ({st.base}) · DHCP-Proxy {st.proxyDhcp ? "an" : "aus"} · Lebenszeichen {ago(st.at)}</>
          : st.at ? <>OSD-Dienst antwortet nicht (letztes Lebenszeichen {ago(st.at)}). Zuweisungen werden erst ausgeführt, wenn er läuft.</>
          : <>OSD-Dienst wurde noch nie gestartet (Profil „osd“, siehe Server-Handbuch Abschnitt 8). Vorlagen und Zuweisungen lassen sich schon anlegen.</>}
      </div>
      <nav className="tabs" role="tablist">
        {tabs.map(([key, label, n]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "zuweisungen" ? {} : { tab: key }, { replace: true })}>{label}{n ? <span className="count"> {n}</span> : null}</button>
        ))}
      </nav>
      {tab === "zuweisungen" && <Assignments ov={ov} onChanged={reload} />}
      {tab === "vorlagen" && <Templates ov={ov} onChanged={reload} />}
      {tab === "medien" && <Media ov={ov} />}
      {tab === "unbekannt" && <Seen ov={ov} onAssign={(mac, uuid) => setPrefill({ mac, uuid })} />}
      {prefill && <AssignmentDialog templates={ov.templates} initial={prefill} onClose={() => setPrefill(null)} onSaved={() => { setPrefill(null); reload(); setParams({}, { replace: true }); }} />}
    </>
  );
}

function Assignments({ ov, onChanged }: { ov: OsdOverview; onChanged: () => void }) {
  const [detail, setDetail] = useState<string | null>(null);
  const columns = useMemo(() => {
    const c = createColumnHelper<OsdAssignment>();
    return [
      c.accessor("hostname", { header: "Gerätename", enableGrouping: false, cell: (x) => <button type="button" className="link" onClick={() => setDetail(x.row.original.id)}>{x.getValue()}</button>, meta: { label: "Gerätename", filter: "text" } }),
      c.accessor((a) => [a.mac, a.uuid].filter(Boolean).join(" · "), { id: "ident", header: "MAC / UUID", enableGrouping: false, cell: (x) => <span className="small mono">{x.getValue()}</span>, meta: { label: "MAC / UUID", filter: "text" } }),
      c.accessor("template", { header: "Vorlage", meta: { label: "Vorlage", filter: "text" } }),
      c.accessor((a) => osdStateLabel[a.state] ?? a.state, { id: "state", header: "Stand", filterFn: "equalsString", cell: (x) => <OsdBadge s={x.row.original.state} />, meta: { label: "Stand", filter: "select", options: Object.values(osdStateLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor("progress", { header: "Fortschritt", enableGrouping: false, cell: (x) => open(x.row.original.state) || x.row.original.state === "done" ? <Progress pct={x.getValue()} /> : "", meta: { label: "Fortschritt (%)" } }),
      c.accessor("message", { header: "Letzte Meldung", enableGrouping: false, cell: (x) => <span className="small" title={x.getValue()}>{x.getValue().slice(0, 90)}</span>, meta: { label: "Letzte Meldung" } }),
      c.accessor((a) => a.lastEventAt ?? a.createdAt, { id: "at", header: "Zuletzt", enableGrouping: false, cell: (x) => ago(x.getValue()), meta: { label: "Zuletzt", csv: (a) => fmtTime(a.lastEventAt ?? a.createdAt) } }),
      c.accessor((a) => (a.deviceId ? "ja" : ""), { id: "device", header: "Gerät", enableGrouping: false, cell: (x) => (x.row.original.deviceId ? <Link to={`/geraete/${x.row.original.deviceId}`}>öffnen</Link> : ""), meta: { label: "Registriert" } }),
    ];
  }, []);
  return (
    <>
      <DataGrid id="osd-assignments" data={ov.assignments} columns={columns} getRowId={(a) => a.id} csvName="os-deployment"
        empty={ov.templates.length ? "Noch keine Zuweisungen. „Zuweisung“ anlegen, dann das Gerät per Netzwerk starten (meist F12)." : "Zuerst unter „Vorlagen“ eine Rollout-Vorlage anlegen."} />
      {detail && <AssignmentDetail id={detail} onClose={() => setDetail(null)} onChanged={onChanged} />}
    </>
  );
}

const Progress = ({ pct }: { pct: number }) => (
  <span className="osd-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} title={`${pct} %`}>
    <span style={{ width: `${Math.max(2, pct)}%` }} /><em>{pct} %</em>
  </span>
);

function AssignmentDetail({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => void }) {
  const q = useQuery({ queryKey: ["osd-asg", id], queryFn: () => get<{ assignment: OsdAssignment; events: OsdEvent[] }>(`/api/v1/osd/assignments/${id}`), refetchInterval: 3_000 });
  const [error, setError] = useState<unknown>(null);
  const [reason, setReason] = useState("");
  const [pw, setPw] = useState<{ user: string; password: string } | null>(null);
  async function act(method: string, path: string, confirmText?: string) {
    if (confirmText && !window.confirm(confirmText)) return;
    setError(null);
    try { await api(method, path); onChanged(); if (method === "DELETE") onClose(); else await q.refetch(); } catch (e) { setError(e); }
  }
  async function reveal(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { setPw(await api<{ user: string; password: string }>("POST", `/api/v1/osd/assignments/${id}/password`, { reason })); } catch (err) { setError(err); }
  }
  const a = q.data?.assignment;
  return (
    <Modal title={a ? `${a.hostname} – ${a.template}` : "Zuweisung"} onClose={onClose} wide>
      {!a ? <Spinner /> : (
        <>
          <dl className="facts">
            <div><dt>Stand</dt><dd><OsdBadge s={a.state} /> {(open(a.state) || a.state === "done") && <Progress pct={a.progress} />}</dd></div>
            <div><dt>MAC / UUID</dt><dd className="mono small">{a.mac || "–"} · {a.uuid || "–"}</dd></div>
            <div><dt>Domänenbeitritt</dt><dd>{a.domainJoin ? "ja (Offline-Domänenbeitritt)" : "nein"}</dd></div>
            <div><dt>Angelegt</dt><dd>{fmtTime(a.createdAt)} von {a.createdBy} · gültig bis {fmtTime(a.expiresAt)}</dd></div>
            {a.clientIp && <div><dt>IP-Adresse</dt><dd>{a.clientIp}</dd></div>}
            {a.deviceId && <div><dt>Gerät</dt><dd><Link to={`/geraete/${a.deviceId}`} onClick={onClose}>Gerätedetails öffnen</Link></dd></div>}
          </dl>
          <h3>Protokoll</h3>
          <table className="table osd-log">
            <tbody>{(q.data?.events ?? []).map((e, i) => <tr key={i}><td className="small">{fmtTime(e.at)}</td><td><strong>{e.stage}</strong></td><td className="small">{e.message}</td></tr>)}</tbody>
          </table>
          <h3>Lokaler Administrator</h3>
          {pw ? <p>Benutzer <code>{pw.user}</code>, Kennwort <code className="recovery-key">{pw.password}</code><br /><span className="muted small">Abruf protokolliert. Nach der Erstanmeldung ändern bzw. per LAPS verwalten.</span></p> : (
            <form onSubmit={reveal} className="row-inline">
              <input name="pwReason" aria-label="Grund für den Kennwortabruf" placeholder="Grund (wird protokolliert)" value={reason} onChange={(e) => setReason(e.target.value)} />
              <button type="submit" disabled={reason.trim().length < 5}><KeyRound size={14} /> Kennwort anzeigen</button>
            </form>
          )}
          <ErrorBox error={error} />
          <div className="row-inline modal-actions">
            {open(a.state) && <button type="button" onClick={() => act("POST", `/api/v1/osd/assignments/${id}/cancel`, "Zuweisung abbrechen? Das Gerät wird beim nächsten Netzwerkstart nicht mehr installiert.")}>Abbrechen</button>}
            {!open(a.state) && <button type="button" onClick={() => act("POST", `/api/v1/osd/assignments/${id}/retry`, "Zuweisung wiederholen? Das Gerät wird beim nächsten Netzwerkstart neu installiert (alle Daten werden gelöscht).")}>Wiederholen</button>}
            {!["booting", "installing", "finalizing"].includes(a.state) && <button type="button" className="danger" onClick={() => act("DELETE", `/api/v1/osd/assignments/${id}`, "Zuweisung samt Protokoll löschen?")}><Trash2 size={14} /> Löschen</button>}
          </div>
        </>
      )}
    </Modal>
  );
}

type NewAsg = { mac: string; uuid: string; hostname: string; templateId: string; odj: string };

export function AssignmentDialog({ templates, initial, onClose, onSaved }: { templates: OsdTemplate[]; initial: Partial<NewAsg>; onClose: () => void; onSaved: () => void }) {
  const [s, setS] = useState<NewAsg>({ mac: "", uuid: "", hostname: "", templateId: templates[0]?.id ?? "", odj: "", ...initial });
  const [error, setError] = useState<unknown>(null);
  const tpl = templates.find((t) => t.id === s.templateId);
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { await api("POST", "/api/v1/osd/assignments", s); onSaved(); } catch (err) { setError(err); }
  }
  return (
    <Modal title="Gerät neu installieren" onClose={onClose}>
      <form onSubmit={save}>
        <p className="error small">Beim nächsten Netzwerkstart (PXE, meist F12) wird die erste interne Festplatte des Geräts gelöscht und neu installiert.</p>
        <Field label="Vorlage"><select name="templateId" value={s.templateId} onChange={(e) => setS({ ...s, templateId: e.target.value })}>{templates.map((t) => <option key={t.id} value={t.id}>{t.name} ({osLabel[t.os]})</option>)}</select></Field>
        <Field label="Gerätename" hint={tpl?.os === "windows" ? "max. 15 Zeichen: Buchstaben, Ziffern, Bindestrich" : "Buchstaben, Ziffern, Bindestrich"}><input name="hostname" value={s.hostname} onChange={(e) => setS({ ...s, hostname: e.target.value })} required /></Field>
        <Field label="MAC-Adresse" hint="der Netzwerkkarte, über die das Gerät startet, z. B. 00:15:5D:0A:0B:0C"><input name="mac" value={s.mac} onChange={(e) => setS({ ...s, mac: e.target.value })} /></Field>
        <Field label="UUID (optional)" hint="SMBIOS-UUID; reicht allein, wenn die MAC unbekannt ist"><input name="uuid" value={s.uuid} onChange={(e) => setS({ ...s, uuid: e.target.value })} /></Field>
        {tpl?.os === "windows" && (
          <Field label="Domänenbeitritt (optional)" hint="Inhalt der Datei aus: djoin /provision /domain example.com /machine NAME /savefile datei.txt – ohne Kennwort in der Antwortdatei">
            <textarea name="odj" rows={3} value={s.odj} onChange={(e) => setS({ ...s, odj: e.target.value })} />
          </Field>
        )}
        <ErrorBox error={error} />
        <button type="submit" className="primary">Zuweisung anlegen</button>
      </form>
    </Modal>
  );
}

const emptyTpl: Partial<OsdTemplate> = { os: "windows", imageIndex: 1, locale: "de-DE", keyboard: "de", timezone: "Europe/Berlin", adminUser: "lokaladmin", installDrivers: true, productKey: "" };

function Templates({ ov, onChanged }: { ov: OsdOverview; onChanged: () => void }) {
  const [edit, setEdit] = useState<Partial<OsdTemplate> | null>(null);
  const [error, setError] = useState<unknown>(null);
  async function remove(t: OsdTemplate) {
    if (!window.confirm(`Vorlage „${t.name}“ löschen?`)) return;
    setError(null);
    try { await api("DELETE", `/api/v1/osd/templates/${t.id}`); onChanged(); } catch (e) { setError(e); }
  }
  return (
    <>
      <ErrorBox error={error} />
      <Card title="Rollout-Vorlagen" actions={<button type="button" className="primary" onClick={() => setEdit({ ...emptyTpl })}><Plus size={14} /> Vorlage</button>}>
        {ov.templates.length === 0 ? <Empty>Noch keine Vorlagen. Eine Vorlage verbindet Bootmedium, Image und Einstellungen (Sprache, Zeitzone, lokaler Admin).</Empty> : (
          <table className="table">
            <thead><tr><th>Name</th><th>System</th><th>Bootmedium</th><th>Image</th><th>Sprache / Zeitzone</th><th>Offen</th><th /></tr></thead>
            <tbody>{ov.templates.map((t) => (
              <tr key={t.id}>
                <td><button type="button" className="link" onClick={() => setEdit(t)}>{t.name}</button></td>
                <td>{osLabel[t.os]}</td><td className="small">{t.bootMedia}</td>
                <td className="small">{t.imageMedia ? `${t.imageMedia} (Index ${t.imageIndex})` : "–"}</td>
                <td className="small">{t.locale} · {t.keyboard} · {t.timezone}</td><td>{t.assignments}</td>
                <td><button type="button" className="ghost icon" aria-label={`Vorlage ${t.name} löschen`} onClick={() => remove(t)}><Trash2 size={14} /></button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {edit && <TemplateEditor t={edit} ov={ov} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChanged(); }} />}
    </>
  );
}

function TemplateEditor({ t, ov, onClose, onSaved }: { t: Partial<OsdTemplate>; ov: OsdOverview; onClose: () => void; onSaved: () => void }) {
  const [s, setS] = useState<Partial<OsdTemplate>>(t);
  const [error, setError] = useState<unknown>(null);
  const boot = ov.media.filter((m) => (s.os === "windows" ? m.kind === "winpe" : m.kind === "linux" && (!m.distro || m.distro === s.os)));
  const images = ov.media.filter((m) => m.kind === "windows");
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { await api(t.id ? "PUT" : "POST", t.id ? `/api/v1/osd/templates/${t.id}` : "/api/v1/osd/templates", s); onSaved(); } catch (err) { setError(err); }
  }
  const sel = (name: keyof OsdTemplate, list: { path: string; ok: boolean }[]) => (
    <select name={name} value={String(s[name] ?? "")} onChange={(e) => setS({ ...s, [name]: e.target.value })} required>
      <option value="">– auswählen –</option>
      {list.map((m) => <option key={m.path} value={m.path}>{m.path}{m.ok ? "" : " (unvollständig)"}</option>)}
    </select>
  );
  return (
    <Modal title={t.id ? "Vorlage bearbeiten" : "Neue Vorlage"} onClose={onClose}>
      <form onSubmit={save}>
        <Field label="Name"><input name="name" value={s.name ?? ""} onChange={(e) => setS({ ...s, name: e.target.value })} required /></Field>
        <Field label="Betriebssystem">
          <select name="os" value={s.os} onChange={(e) => setS({ ...s, os: e.target.value as OsdTemplate["os"], bootMedia: "" })}>
            <option value="windows">Windows</option><option value="ubuntu">Ubuntu</option><option value="debian">Debian</option>
          </select>
        </Field>
        <Field label="Bootmedium" hint={s.os === "windows" ? "WinPE aus prepare-winpe.ps1 (winpe/…)" : "shim, GRUB, Kernel und initrd der Distribution (linux/…)"}>{sel("bootMedia", boot)}</Field>
        {s.os === "windows" && <>
          <Field label="Windows-Image" hint="install.wim/install.esd aus Ihrem Installationsmedium (windows/…)">{sel("imageMedia", images)}</Field>
          <Field label="Image-Index" hint="Edition im Image, z. B. 3 für Pro (dism /Get-WimInfo)"><input name="imageIndex" type="number" min={1} max={99} value={s.imageIndex ?? 1} onChange={(e) => setS({ ...s, imageIndex: Number(e.target.value) })} /></Field>
          <Field label="Produktschlüssel (optional)" hint="z. B. KMS-Client-Schlüssel; leer = digitale Lizenz/Aktivierung später"><input name="productKey" value={s.productKey ?? ""} onChange={(e) => setS({ ...s, productKey: e.target.value })} /></Field>
          <label className="check"><input type="checkbox" checked={!!s.installDrivers} onChange={(e) => setS({ ...s, installDrivers: e.target.checked })} /> Treiber passend zum Modell einbinden (drivers/Hersteller/Modell)</label>
        </>}
        <Field label="Sprache"><input name="locale" value={s.locale ?? ""} onChange={(e) => setS({ ...s, locale: e.target.value })} /></Field>
        <Field label="Tastatur"><input name="keyboard" value={s.keyboard ?? ""} onChange={(e) => setS({ ...s, keyboard: e.target.value })} /></Field>
        <Field label="Zeitzone"><input name="timezone" value={s.timezone ?? ""} onChange={(e) => setS({ ...s, timezone: e.target.value })} /></Field>
        <Field label="Lokaler Administrator" hint="Kennwort wird je Installation zufällig erzeugt und verschlüsselt gespeichert"><input name="adminUser" value={s.adminUser ?? ""} onChange={(e) => setS({ ...s, adminUser: e.target.value })} /></Field>
        <ErrorBox error={error} />
        <button type="submit" className="primary">Speichern</button>
      </form>
    </Modal>
  );
}

function Media({ ov }: { ov: OsdOverview }) {
  return (
    <>
      <p className="muted small">Medienverzeichnis auf dem Server: <code>{ov.mediaDir}</code> (Compose: <code>EDGAR_OSD_MEDIA_DIR</code>). Ordnerstruktur und Bezugsquellen: OSD-Handbuch.</p>
      <Card>
        {ov.media.length === 0 ? <Empty>Keine Medien gefunden. Ordner winpe/, linux/, windows/ und drivers/ anlegen.</Empty> : (
          <table className="table">
            <thead><tr><th>Medium</th><th>Art</th><th>Größe</th><th>Stand</th></tr></thead>
            <tbody>{ov.media.map((m) => (
              <tr key={m.path}>
                <td><HardDriveDownload size={14} /> {m.path}</td>
                <td>{{ winpe: "WinPE (Boot)", linux: `Linux-Netboot${m.distro ? ` (${m.distro})` : ""}`, windows: "Windows-Image", drivers: "Treiber" }[m.kind] ?? m.kind}</td>
                <td>{fmtSize(m.size)}</td>
                <td>{m.ok ? <Badge tone="ok">vollständig</Badge> : <><Badge tone="bad">unvollständig</Badge> <span className="small">{m.problems.join(" · ")}</span></>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function Seen({ ov, onAssign }: { ov: OsdOverview; onAssign: (mac: string, uuid: string) => void }) {
  return (
    <Card>
      <p className="muted small">Geräte, die in den letzten 7 Tagen per Netzwerk starten wollten, aber keine Zuweisung haben. Sie werden nicht beantwortet.</p>
      {ov.seen.length === 0 ? <Empty>Keine.</Empty> : (
        <table className="table">
          <thead><tr><th>MAC</th><th>UUID</th><th>Firmware</th><th>Bekanntes Gerät</th><th>Zuletzt</th><th /></tr></thead>
          <tbody>{ov.seen.map((x) => (
            <tr key={x.mac}>
              <td className="mono">{x.mac}</td><td className="mono small">{x.uuid}</td>
              <td className="small">{x.arch === 7 || x.arch === 9 ? "UEFI x64" : x.arch === 16 ? "UEFI x64 (HTTP)" : x.arch === 0 ? "BIOS (nicht unterstützt)" : `Arch ${x.arch}`}</td>
              <td>{x.device}</td><td>{ago(x.lastSeen)} ({x.count}×)</td>
              <td><button type="button" disabled={!ov.templates.length} onClick={() => onAssign(x.mac, x.uuid)}>Zuweisen</button></td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

// ReinstallButton für die Gerätedetails: Zuweisung mit MAC/UUID aus dem Inventar.
export function ReinstallButton({ deviceId }: { deviceId: string }) {
  const [state, setState] = useState<{ templates: OsdTemplate[]; initial: Partial<NewAsg> } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  async function start() {
    setError(null);
    try {
      const [ov, id] = await Promise.all([get<OsdOverview>("/api/v1/osd/overview"), get<{ hostname: string; macs: string[]; uuid: string }>(`/api/v1/devices/${deviceId}/osd-identity`)]);
      if (!ov.templates.length) throw new Error("Noch keine OS-Deployment-Vorlage angelegt (OS-Deployment → Vorlagen).");
      setState({ templates: ov.templates, initial: { hostname: id.hostname.slice(0, 15), mac: id.macs[0] ?? "", uuid: id.uuid } });
    } catch (e) { setError(e); }
  }
  return (
    <>
      <button type="button" onClick={start}><HardDriveDownload size={15} /> Neu installieren</button>
      {error ? <span className="error small">{error instanceof Error ? error.message : String(error)}</span> : null}
      {done && <span className="small"> Zuweisung angelegt – Gerät per Netzwerk starten.</span>}
      {state && <AssignmentDialog templates={state.templates} initial={state.initial} onClose={() => setState(null)} onSaved={() => { setState(null); setDone(true); }} />}
    </>
  );
}
