// Update-Management: Compliance, Katalog mit Freigaben je Ring, Ringe, Einstellungen.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { Plus, Trash2 } from "lucide-react";
import { api, get, type CatalogItem, type ComplianceDevice, type PatchOverview, type PatchRing, type PatchSettings } from "../api";
import { ago, fmtSize, fmtTime, osLabel } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";

export const classLabel: Record<string, string> = {
  Security: "Sicherheit", Critical: "Kritisch", Definition: "Definition", Update: "Update", Driver: "Treiber", Feature: "Feature", Upgrade: "Upgrade",
};
const classTone = (c: string) => (c === "Security" || c === "Critical" ? "bad" : c === "Definition" ? "" : c === "Upgrade" ? "warn" : "");
export const ClassBadge = ({ c }: { c: string }) => <Badge tone={classTone(c)}>{classLabel[c] ?? c}</Badge>;
const days = ["", "Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];
export const windowText = (r: PatchRing) =>
  r.window.days.length ? `${r.window.days.map((d) => days[d]).join(", ")} ${r.window.start} Uhr, ${r.window.hours} h` : "kein automatisches Installieren";

type Tab = "uebersicht" | "katalog" | "ringe" | "einstellungen";

export function Updates() {
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "uebersicht";
  const q = useQuery({ queryKey: ["patch-overview"], queryFn: () => get<PatchOverview>("/api/v1/updates/overview"), refetchInterval: 60_000 });
  const reload = () => { qc.invalidateQueries({ queryKey: ["patch-overview"] }); qc.invalidateQueries({ queryKey: ["patch-catalog"] }); qc.invalidateQueries({ queryKey: ["patch-compliance"] }); };
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const ov = q.data;
  const tabs: [Tab, string][] = [["uebersicht", "Übersicht"], ["katalog", "Updates"], ["ringe", "Ringe"], ["einstellungen", "Einstellungen"]];
  return (
    <>
      <PageHeader title="Updates" subtitle="Windows- und Linux-Updates kontrolliert über Ringe verteilen – installiert wird nur, was freigegeben ist" />
      <nav className="tabs" role="tablist">
        {tabs.map(([key, label]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "uebersicht" ? {} : { tab: key }, { replace: true })}>{label}</button>
        ))}
      </nav>
      {tab === "uebersicht" && <Overview ov={ov} />}
      {tab === "katalog" && <Catalog rings={ov.rings} onChanged={reload} />}
      {tab === "ringe" && <Rings ov={ov} onChanged={reload} />}
      {tab === "einstellungen" && <SettingsForm settings={ov.settings} onSaved={reload} />}
    </>
  );
}

function Overview({ ov }: { ov: PatchOverview }) {
  const q = useQuery({ queryKey: ["patch-compliance"], queryFn: () => get<{ devices: ComplianceDevice[] }>("/api/v1/updates/compliance").then((r) => r.devices), refetchInterval: 60_000 });
  const columns = useMemo(() => {
    const c = createColumnHelper<ComplianceDevice>();
    return [
      c.accessor("hostname", { header: "Gerät", enableGrouping: false, cell: (x) => <Link to={`/geraete/${x.row.original.deviceId}?tab=updates`}>{x.getValue()}</Link>, meta: { label: "Gerät", filter: "text" } }),
      c.accessor((d) => osLabel[d.osFamily] ?? d.osFamily, { id: "os", header: "Plattform", meta: { label: "Plattform", filter: "text" } }),
      c.accessor("ring", { header: "Ring", filterFn: "equalsString", meta: { label: "Ring", filter: "select", options: ov.rings.map((r) => ({ value: r.name, label: r.name })) } }),
      c.accessor((d) => (d.scanError ? "Fehler" : !d.scannedAt ? "nie gesucht" : d.missingApproved ? "offen" : "konform"), {
        id: "state", header: "Stand", filterFn: "equalsString",
        cell: (x) => <Badge tone={x.getValue() === "konform" ? "ok" : x.getValue() === "offen" || x.getValue() === "Fehler" ? "bad" : "warn"}>{x.getValue()}</Badge>,
        meta: { label: "Stand", filter: "select", options: ["konform", "offen", "nie gesucht", "Fehler"].map((v) => ({ value: v, label: v })) },
      }),
      c.accessor("missingApproved", { header: "Freigegeben offen", enableGrouping: false, meta: { label: "Freigegeben offen" } }),
      c.accessor("missingAll", { header: "Verfügbar", enableGrouping: false, meta: { label: "Verfügbar gesamt" } }),
      c.accessor("failed", { header: "Fehlgeschlagen", enableGrouping: false, meta: { label: "Fehlgeschlagen" } }),
      c.accessor((d) => (d.rebootPending ? "ja" : "nein"), { id: "reboot", header: "Neustart offen", cell: (x) => (x.getValue() === "ja" ? <Badge tone="warn">Neustart</Badge> : ""), filterFn: "equalsString", meta: { label: "Neustart offen", filter: "select", options: [{ value: "ja", label: "ja" }, { value: "nein", label: "nein" }] } }),
      c.accessor((d) => d.scannedAt ?? "", { id: "scanned", header: "Letzte Suche", enableGrouping: false, cell: (x) => (x.row.original.scanError ? <span className="small" title={x.row.original.scanError}>Fehler: {x.row.original.scanError.slice(0, 60)}</span> : ago(x.row.original.scannedAt)), meta: { label: "Letzte Suche", csv: (d) => fmtTime(d.scannedAt) } }),
    ];
  }, [ov.rings]);
  return (
    <>
      <div className="kpis">
        {ov.compliance.map((r) => {
          const pct = r.devices ? Math.round((r.compliant / r.devices) * 100) : 100;
          return (
            <div key={r.ringId} className="kpi ring-kpi">
              <div className="kpi-label">Ring {r.ring} · {r.devices} Geräte</div>
              <div className={`kpi-value ${pct === 100 ? "ok" : pct >= 80 ? "warn" : "bad"}`}>{pct} %</div>
              <div className="kpi-sub">{r.missingApproved} freigegebene Updates offen auf {r.missingDevices} Gerät(en)</div>
              <div className="kpi-sub">{r.rebootPending} Neustart offen · {r.failedDevices} mit Fehlern · {r.noScan} ohne aktuelle Suche</div>
            </div>
          );
        })}
      </div>
      {q.isLoading ? <Spinner /> : <DataGrid id="patch-compliance" data={q.data ?? []} columns={columns} getRowId={(d) => d.deviceId} csvName="update-compliance"
        initialSort={[{ id: "missingApproved", desc: true }]} empty="Noch keine Geräte." />}
    </>
  );
}

function Catalog({ rings, onChanged }: { rings: PatchRing[]; onChanged: () => void }) {
  const [platform, setPlatform] = useState("");
  const [ringSel, setRingSel] = useState(rings[0]?.id ?? "");
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const q = useQuery({ queryKey: ["patch-catalog", platform], queryFn: () => get<{ items: CatalogItem[] }>(`/api/v1/updates/catalog?platform=${platform}`).then((r) => r.items) });

  async function act(path: string, body: unknown, msg: (n: number) => string, clear?: () => void) {
    setError(null); setNotice("");
    try {
      const r = await api<{ changed: number }>("POST", path, body);
      setNotice(msg(r.changed));
      clear?.();
      onChanged();
      await q.refetch();
    } catch (e) { setError(e); }
  }
  const toggle = (u: CatalogItem, ringId: string, approved: boolean) =>
    act("/api/v1/updates/approve", { updateIds: [u.id], ringId, approve: !approved }, () => `${u.kb || u.title}: Freigabe ${approved ? "zurückgenommen" : "erteilt"}.`);

  const columns = useMemo(() => {
    const c = createColumnHelper<CatalogItem>();
    return [
      c.accessor("title", {
        header: "Update", enableGrouping: false,
        cell: (x) => <span className={x.row.original.declined ? "declined" : ""}><strong>{x.getValue()}</strong>{x.row.original.kb && <span className="muted"> · {x.row.original.kb}</span>}</span>,
        meta: { label: "Update", filter: "text", csv: (u) => u.title },
      }),
      c.accessor("kb", { header: "KB", enableGrouping: false, meta: { label: "KB", filter: "text" } }),
      c.accessor((u) => classLabel[u.classification] ?? u.classification, { id: "class", header: "Klassifizierung", filterFn: "equalsString", cell: (x) => <ClassBadge c={x.row.original.classification} />, meta: { label: "Klassifizierung", filter: "select", options: Object.values(classLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor((u) => osLabel[u.platform] ?? u.platform, { id: "platform", header: "Plattform", meta: { label: "Plattform" } }),
      c.accessor("severity", { header: "Schweregrad", meta: { label: "Schweregrad", filter: "text" } }),
      c.accessor("missing", { header: "Fehlt", enableGrouping: false, meta: { label: "Fehlt auf Geräten" } }),
      c.accessor("installed", { header: "Installiert", enableGrouping: false, meta: { label: "Installiert" } }),
      c.accessor("failed", { header: "Fehler", enableGrouping: false, meta: { label: "Fehlgeschlagen" } }),
      ...rings.map((r) => c.accessor((u) => ((u.approvedRings ?? []).includes(r.id) ? "frei" : u.declined ? "abgelehnt" : "–"), {
        id: "ring_" + r.id, header: r.name, filterFn: "equalsString",
        cell: (x) => {
          const u = x.row.original;
          if (u.declined) return <Badge>abgelehnt</Badge>;
          const on = (u.approvedRings ?? []).includes(r.id);
          return <button type="button" className={on ? "approve on" : "approve"} aria-pressed={on} title={on ? `Freigabe für ${r.name} zurücknehmen` : `Für ${r.name} freigeben`} onClick={() => toggle(u, r.id, on)}>{on ? "✓ frei" : "freigeben"}</button>;
        },
        meta: { label: `Ring ${r.name}`, filter: "select", options: [{ value: "frei", label: "freigegeben" }, { value: "–", label: "nicht freigegeben" }, { value: "abgelehnt", label: "abgelehnt" }] },
      })),
      c.accessor("sizeBytes", { header: "Größe", enableGrouping: false, cell: (x) => (x.getValue() ? fmtSize(x.getValue()) : ""), meta: { label: "Größe (Byte)" } }),
      c.accessor("firstSeen", { header: "Erstmals gesehen", enableGrouping: false, cell: (x) => fmtTime(x.getValue()), meta: { label: "Erstmals gesehen", csv: (u) => fmtTime(u.firstSeen) } }),
    ];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rings]);

  return (
    <>
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}
      <div className="row-inline">
        <select aria-label="Plattform" value={platform} onChange={(e) => setPlatform(e.target.value)} style={{ width: "auto" }}>
          <option value="">Alle Plattformen</option><option value="windows">Windows</option><option value="linux">Linux</option>
        </select>
        <span className="muted small">Updates erscheinen, sobald ein Gerät sie meldet. Regeln geben Updates automatisch frei (siehe Ringe); hier lässt sich jede Freigabe einzeln setzen oder zurücknehmen.</span>
      </div>
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="patch-catalog" data={q.data ?? []} columns={columns} getRowId={(u) => u.id} selectable csvName="updates"
          initialSort={[{ id: "missing", desc: true }]} initialHidden={["kb", "severity", "sizeBytes", "platform"]}
          empty="Noch keine Updates gemeldet. Die Agenten suchen kurz nach dem Start und danach alle 6 Stunden."
          toolbar={(sel, clear) => <>
            <select aria-label="Ring für Freigabe" value={ringSel} onChange={(e) => setRingSel(e.target.value)} style={{ width: "auto" }}>
              {rings.map((r) => <option key={r.id} value={r.id}>Ring {r.name}</option>)}
            </select>
            <button type="button" className="primary" onClick={() => act("/api/v1/updates/approve", { updateIds: sel.map((u) => u.id), ringId: ringSel, approve: true }, (n) => `${n} Freigabe(n) erteilt.`, clear)}>Freigeben</button>
            <button type="button" onClick={() => act("/api/v1/updates/approve", { updateIds: sel.map((u) => u.id), ringId: ringSel, approve: false }, (n) => `${n} Freigabe(n) zurückgenommen.`, clear)}>Freigabe zurücknehmen</button>
            <button type="button" className="danger" onClick={() => { if (window.confirm(`${sel.length} Update(s) ablehnen? Sie werden auf keinem Gerät installiert, bestehende Freigaben entfallen.`)) act("/api/v1/updates/decline", { updateIds: sel.map((u) => u.id), declined: true }, (n) => `${n} Update(s) abgelehnt.`, clear); }}>Ablehnen</button>
            <button type="button" className="ghost" onClick={() => act("/api/v1/updates/decline", { updateIds: sel.map((u) => u.id), declined: false }, (n) => `${n} Ablehnung(en) aufgehoben.`, clear)}>Ablehnung aufheben</button>
          </>} />
      )}
    </>
  );
}

function Rings({ ov, onChanged }: { ov: PatchOverview; onChanged: () => void }) {
  const [edit, setEdit] = useState<Partial<PatchRing> | null>(null);
  const [error, setError] = useState<unknown>(null);
  async function remove(r: PatchRing) {
    if (!window.confirm(`Ring „${r.name}“ löschen? Seine Geräte kommen in den Standard-Ring.`)) return;
    setError(null);
    try { await api("DELETE", `/api/v1/updates/rings/${r.id}`); onChanged(); } catch (e) { setError(e); }
  }
  return (
    <>
      <ErrorBox error={error} />
      <Card title="Freigaberinge" actions={<button type="button" className="primary" onClick={() => setEdit({ name: "", sort: (ov.rings.at(-1)?.sort ?? 0) + 10, autoRules: [], window: { days: [1, 2, 3, 4, 5], start: "12:00", hours: 2 }, reboot: "none", rebootDelayMin: 15 })}><Plus size={15} /> Ring</button>}>
        <p className="muted small">Die Reihenfolge bestimmt die Staffelung: Regeln des ersten Rings zählen ab dem ersten Auftreten eines Updates, jeder weitere Ring ab der Freigabe im vorherigen Ring. Geräte ohne Zuordnung gehören zum Standard-Ring. Zuordnen: Geräteliste (Auswahl) oder Gerätedetails.</p>
        <table className="table">
          <thead><tr><th>Ring</th><th>Geräte</th><th>Automatische Freigabe</th><th>Wartungsfenster</th><th>Neustart</th><th /></tr></thead>
          <tbody>{ov.rings.map((r) => (
            <tr key={r.id} className="grid-row">
              <td><button type="button" className="link" onClick={() => setEdit(r)}><strong>{r.name}</strong></button> {r.isDefault && <Badge>Standard</Badge>}</td>
              <td>{r.devices}</td>
              <td className="small">{r.autoRules.length ? r.autoRules.map((x, i) => <div key={i}>{x.classifications.map((c) => classLabel[c] ?? c).join(", ")}: nach {x.delayDays} Tag(en)</div>) : <span className="muted">nur manuell</span>}</td>
              <td className="small">{windowText(r)}</td>
              <td className="small">{r.reboot === "auto" ? `automatisch (Ankündigung ${r.rebootDelayMin} min)` : "nicht automatisch"}</td>
              <td className="actions"><button type="button" className="ghost" onClick={() => setEdit(r)}>Bearbeiten</button>{!r.isDefault && <button type="button" className="ghost icon" title="Löschen" onClick={() => remove(r)}><Trash2 size={15} /></button>}</td>
            </tr>
          ))}</tbody>
        </table>
      </Card>
      {edit && <RingEditor ring={edit} classes={ov.classifications} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChanged(); }} />}
    </>
  );
}

function RingEditor({ ring, classes, onClose, onSaved }: { ring: Partial<PatchRing>; classes: string[]; onClose: () => void; onSaved: () => void }) {
  const [r, setR] = useState<Partial<PatchRing>>({ ...ring, autoRules: ring.autoRules?.map((x) => ({ ...x, classifications: [...x.classifications] })) ?? [], window: { ...(ring.window ?? { days: [], start: "12:00", hours: 2 }) } });
  const [error, setError] = useState<unknown>(null);
  const win = r.window!;
  const rules = r.autoRules!;
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await (r.id ? api("PUT", `/api/v1/updates/rings/${r.id}`, r) : api("POST", "/api/v1/updates/rings", r));
      onSaved();
    } catch (err) { setError(err); }
  }
  return (
    <Modal title={r.id ? `Ring „${ring.name}“ bearbeiten` : "Ring anlegen"} onClose={onClose} wide>
      <form onSubmit={save}>
        <div className="form-grid">
          <Field label="Name *"><input name="ringName" required maxLength={60} value={r.name ?? ""} onChange={(e) => setR({ ...r, name: e.target.value })} /></Field>
          <Field label="Reihenfolge" hint="kleiner = früher in der Staffelung"><input name="ringSort" type="number" value={r.sort ?? 0} onChange={(e) => setR({ ...r, sort: Number(e.target.value) })} /></Field>
        </div>
        <label className="check"><input type="checkbox" checked={!!r.isDefault} disabled={ring.isDefault} onChange={(e) => setR({ ...r, isDefault: e.target.checked })} /> Standard-Ring (für Geräte ohne Zuordnung)</label>

        <h3 className="section-title">Automatische Freigabe</h3>
        {rules.map((rule, i) => (
          <div key={i} className="rule-row">
            {classes.map((c) => (
              <label key={c} className="check"><input type="checkbox" checked={rule.classifications.includes(c)} onChange={(e) => {
                const n = [...rules];
                n[i] = { ...rule, classifications: e.target.checked ? [...rule.classifications, c] : rule.classifications.filter((x) => x !== c) };
                setR({ ...r, autoRules: n });
              }} /> {classLabel[c] ?? c}</label>
            ))}
            <label className="check">nach <input type="number" min={0} max={365} className="num" aria-label="Tage" value={rule.delayDays} onChange={(e) => { const n = [...rules]; n[i] = { ...rule, delayDays: Number(e.target.value) }; setR({ ...r, autoRules: n }); }} /> Tag(en)</label>
            <button type="button" className="ghost icon" title="Regel entfernen" onClick={() => setR({ ...r, autoRules: rules.filter((_, j) => j !== i) })}><Trash2 size={15} /></button>
          </div>
        ))}
        <button type="button" className="ghost" onClick={() => setR({ ...r, autoRules: [...rules, { classifications: ["Security", "Critical"], delayDays: 0 }] })}><Plus size={15} /> Regel</button>

        <h3 className="section-title">Wartungsfenster (Ortszeit des Geräts)</h3>
        <div className="row-inline">
          {[1, 2, 3, 4, 5, 6, 7].map((d) => (
            <label key={d} className="check"><input type="checkbox" checked={win.days.includes(d)} onChange={(e) => setR({ ...r, window: { ...win, days: e.target.checked ? [...win.days, d].sort() : win.days.filter((x) => x !== d) } })} /> {days[d]}</label>
          ))}
          <label className="check">ab <input type="time" aria-label="Beginn" value={win.start} onChange={(e) => setR({ ...r, window: { ...win, start: e.target.value } })} /></label>
          <label className="check">für <input type="number" min={1} max={24} className="num" aria-label="Stunden" value={win.hours} onChange={(e) => setR({ ...r, window: { ...win, hours: Number(e.target.value) } })} /> Stunde(n)</label>
        </div>
        <p className="muted small">Ohne Wochentage installiert der Ring nicht automatisch – dann nur über eine Aufgabe „Freigegebene Updates installieren“.</p>

        <h3 className="section-title">Neustart</h3>
        <div className="row-inline">
          <label className="check"><input type="radio" name="reboot" checked={r.reboot !== "auto"} onChange={() => setR({ ...r, reboot: "none" })} /> nicht automatisch (als „Neustart offen“ melden)</label>
          <label className="check"><input type="radio" name="reboot" checked={r.reboot === "auto"} onChange={() => setR({ ...r, reboot: "auto" })} /> automatisch, Ankündigung <input type="number" min={0} max={1440} className="num" aria-label="Minuten" value={r.rebootDelayMin ?? 15} onChange={(e) => setR({ ...r, rebootDelayMin: Number(e.target.value) })} /> Minuten vorher</label>
        </div>
        <ErrorBox error={error} />
        <div className="modal-actions"><button type="button" onClick={onClose}>Abbrechen</button><button type="submit" className="primary">Speichern</button></div>
      </form>
    </Modal>
  );
}

function SettingsForm({ settings, onSaved }: { settings: PatchSettings; onSaved: () => void }) {
  const [s, setS] = useState(settings);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null); setNotice("");
    try { setS(await api<PatchSettings>("PUT", "/api/v1/updates/settings", s)); setNotice("Gespeichert – die Agenten übernehmen die Einstellungen in wenigen Sekunden."); onSaved(); } catch (err) { setError(err); }
  }
  return (
    <div className="grid-2">
      <Card title="Quelle und Steuerung">
        <form onSubmit={save}>
          <label className="check"><input type="checkbox" checked={s.controlWindowsUpdate} onChange={(e) => setS({ ...s, controlWindowsUpdate: e.target.checked })} /> Plattform steuert die Installation</label>
          <p className="muted small">Empfohlen. Windows installiert dann nicht mehr selbst (Richtlinie „Automatische Updates“ aus), unter Linux ist unattended-upgrades abgeschaltet. Installiert wird nur, was hier freigegeben ist.</p>
          <Field label="WSUS-Server (optional)" hint="leer = Microsoft Update direkt (Standard, mit Update-Cache). Mit WSUS: z. B. http://wsus.example.com:8530 – Freigaben bleiben in der Plattform, im WSUS automatisch genehmigen.">
            <input name="wsusServer" placeholder="http://wsus.example.com:8530" value={s.wsusServer} onChange={(e) => setS({ ...s, wsusServer: e.target.value })} />
          </Field>
          <Field label="apt-Proxy für Linux (optional)" hint="z. B. apt-cacher-ng aus dem Server-Stack: http://<server>:3142">
            <input name="aptProxy" placeholder="http://edgar-agent.example.com:3142" value={s.aptProxy} onChange={(e) => setS({ ...s, aptProxy: e.target.value })} />
          </Field>
          <ErrorBox error={error} />
          {notice && <div className="notice">{notice}</div>}
          <button type="submit" className="primary">Speichern</button>
        </form>
      </Card>
      <Card title="Update-Cache (Microsoft Update)">
        <p className="small">Der Server-Stack enthält einen Cache für Windows-Update-Downloads (<code>update-cache</code>). Damit die Geräte ihn nutzen, im internen DNS die Download-Domains auf den Cache zeigen lassen – Anleitung und Trefferquote: <code>docs/installation.md</code>, Abschnitt Update-Cache.</p>
        <p className="muted small">Die Signaturprüfung der Update-Dateien durch Windows bzw. apt bleibt dabei unverändert aktiv.</p>
      </Card>
    </div>
  );
}

export function RingSelect({ rings, value, onChange, label = "Update-Ring" }: { rings: PatchRing[]; value: string; onChange: (v: string) => void; label?: string }) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} style={{ width: "auto" }}>
      <option value="">Standard-Ring{rings.find((r) => r.isDefault) ? ` (${rings.find((r) => r.isDefault)!.name})` : ""}</option>
      {rings.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
    </select>
  );
}

export function useRings() {
  return useQuery({ queryKey: ["patch-overview"], queryFn: () => get<PatchOverview>("/api/v1/updates/overview") });
}

