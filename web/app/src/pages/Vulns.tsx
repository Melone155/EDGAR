// Schwachstellenmanagement: Lage, Schwachstellen je CVE, Software-Zuordnungen, Feeds.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { api, get, type CpeMapping, type Severity, type VulnAffected, type VulnDetail, type VulnFeed, type VulnOverview, type VulnRow, type VulnSettings } from "../api";
import { ago, fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, Empty, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";

export const sevLabel: Record<Severity, string> = { critical: "Kritisch", high: "Hoch", medium: "Mittel", low: "Niedrig", unknown: "Unbekannt" };
const sevOrder: Severity[] = ["critical", "high", "medium", "low", "unknown"];
export function SevBadge({ s, cvss }: { s: Severity; cvss?: number | null }) {
  const tone = s === "critical" || s === "high" ? "bad" : s === "medium" ? "warn" : "";
  return <Badge tone={tone}>{sevLabel[s] ?? s}{cvss != null ? ` ${cvss.toFixed(1)}` : ""}</Badge>;
}
export const ConfBadge = ({ c }: { c: string }) =>
  c === "sicher" ? <Badge tone="bad">sicher</Badge> : <span title="Zuordnung über Softwarename und Version (CPE) – bitte prüfen"><Badge tone="warn">wahrscheinlich</Badge></span>;
export const kindLabel: Record<string, string> = { package: "Paket", kb: "Windows-Update", cpe: "Software" };
const feedLabel: Record<string, string> = { "osv-debian": "Debian (OSV)", "osv-ubuntu": "Ubuntu (OSV)", msrc: "Microsoft (MSRC)", nvd: "Drittsoftware (NVD)" };

type Tab = "uebersicht" | "liste" | "zuordnungen" | "einstellungen";

export function Vulns() {
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "uebersicht";
  const q = useQuery({ queryKey: ["vuln-overview"], queryFn: () => get<VulnOverview>("/api/v1/vulns/overview"), refetchInterval: 60_000 });
  const reload = () => { qc.invalidateQueries({ queryKey: ["vuln-overview"] }); qc.invalidateQueries({ queryKey: ["vulns"] }); qc.invalidateQueries({ queryKey: ["vuln-mappings"] }); };
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const tabs: [Tab, string][] = [["uebersicht", "Übersicht"], ["liste", "Schwachstellen"], ["zuordnungen", "Software-Zuordnungen"], ["einstellungen", "Feeds"]];
  return (
    <>
      <PageHeader title="Schwachstellen" subtitle="Installierte Pakete, Software und fehlende Updates im Abgleich mit öffentlichen Schwachstellendaten" />
      <nav className="tabs" role="tablist">
        {tabs.map(([key, label]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "uebersicht" ? {} : { tab: key }, { replace: true })}>{label}</button>
        ))}
      </nav>
      {tab === "uebersicht" && <Overview data={q.data} />}
      {tab === "liste" && <VulnList />}
      {tab === "zuordnungen" && <Mappings onChanged={reload} />}
      {tab === "einstellungen" && <Feeds data={q.data} onChanged={reload} />}
    </>
  );
}

function Overview({ data }: { data: VulnOverview }) {
  const o = data.overview;
  const list = useQuery({ queryKey: ["vulns"], queryFn: () => get<{ items: VulnRow[] }>("/api/v1/vulns").then((r) => r.items) });
  const stale = o.feeds.filter((f) => f.needed && (f.lastError || !f.lastSuccess));
  return (
    <>
      {stale.length > 0 && <div className="error" role="alert">Feed ohne aktuellen Stand: {stale.map((f) => `${feedLabel[f.feed] ?? f.feed}${f.lastError ? ` (${f.lastError.slice(0, 120)})` : " (noch nicht geladen)"}`).join(" · ")}</div>}
      <div className="kpis">
        <div className="kpi"><div className="kpi-label">Offene Schwachstellen</div><div className={`kpi-value ${o.openVulns ? "bad" : "ok"}`}>{o.openVulns}</div>
          <div className="kpi-sub">{o.bySeverity.critical} kritisch · {o.bySeverity.high} hoch · {o.bySeverity.medium} mittel</div></div>
        <div className="kpi"><div className="kpi-label">Betroffene Geräte</div><div className={`kpi-value ${o.affectedDevices ? "warn" : "ok"}`}>{o.affectedDevices}</div>
          <div className="kpi-sub">von {o.devices} Geräten</div></div>
        <div className="kpi"><div className="kpi-label">Befunde</div><div className="kpi-value">{o.certain + o.probable}</div>
          <div className="kpi-sub">{o.certain} sicher · {o.probable} wahrscheinlich</div></div>
        <div className="kpi"><div className="kpi-label">Behebbar</div><div className="kpi-value">{o.fixable}</div>
          <div className="kpi-sub">Befunde mit bekanntem Update bzw. Version</div></div>
      </div>
      <div className="grid-2">
        <Card title="Nach Schweregrad">
          <div className="bars">
            {sevOrder.map((s) => {
              const max = Math.max(1, ...sevOrder.map((x) => o.bySeverity[x] ?? 0));
              const n = o.bySeverity[s] ?? 0;
              return (
                <div key={s} className="bar-row">
                  <span className="bar-label">{sevLabel[s]}</span>
                  <span className={`bar sev-${s}`} style={{ width: `${Math.max(2, (n / max) * 100)}%` }} />
                  <span className="bar-value">{n}</span>
                </div>
              );
            })}
          </div>
        </Card>
        <Card title="Am weitesten verbreitet (kritisch/hoch)" actions={<Link to="/schwachstellen?tab=liste">alle anzeigen</Link>}>
          {list.isLoading ? <Spinner /> : (() => {
            const top = (list.data ?? []).filter((v) => v.severity === "critical" || v.severity === "high").sort((a, b) => b.devices - a.devices).slice(0, 8);
            return top.length === 0 ? <Empty>Keine kritischen oder hohen Schwachstellen offen.</Empty> : (
              <table className="table">
                <thead><tr><th>Schwachstelle</th><th>Schweregrad</th><th>Geräte</th><th>Betrifft</th></tr></thead>
                <tbody>{top.map((v) => (
                  <tr key={v.id}><td><Link to={`/schwachstellen/${encodeURIComponent(v.id)}`}>{v.id}</Link></td><td><SevBadge s={v.severity} cvss={v.cvss} /></td><td>{v.devices}</td><td className="small">{v.items.slice(0, 3).join(", ")}{v.items.length > 3 ? " …" : ""}</td></tr>
                ))}</tbody>
              </table>
            );
          })()}
        </Card>
      </div>
      <p className="muted small">„Sicher“: Paketversion bzw. fehlendes Windows-Update laut Hersteller betroffen. „Wahrscheinlich“: Drittsoftware über Name und Version zugeordnet (CPE) – Zuordnung prüfen. Abgleich alle 10 Minuten, Feeds täglich.</p>
    </>
  );
}

function VulnList() {
  const q = useQuery({ queryKey: ["vulns"], queryFn: () => get<{ items: VulnRow[] }>("/api/v1/vulns").then((r) => r.items), refetchInterval: 15_000 });
  const columns = useMemo(() => {
    const c = createColumnHelper<VulnRow>();
    return [
      c.accessor("id", { header: "Schwachstelle", enableGrouping: false, cell: (x) => <Link to={`/schwachstellen/${encodeURIComponent(x.getValue())}`}>{x.getValue()}</Link>, meta: { label: "Schwachstelle", filter: "text" } }),
      c.accessor((v) => sevLabel[v.severity], { id: "severity", header: "Schweregrad", filterFn: "equalsString", sortingFn: (a, b) => sevOrder.indexOf(a.original.severity) - sevOrder.indexOf(b.original.severity),
        cell: (x) => <SevBadge s={x.row.original.severity} />, meta: { label: "Schweregrad", filter: "select", options: sevOrder.map((s) => ({ value: sevLabel[s], label: sevLabel[s] })) } }),
      c.accessor((v) => v.cvss ?? 0, { id: "cvss", header: "CVSS", enableGrouping: false, cell: (x) => (x.row.original.cvss != null ? x.row.original.cvss.toFixed(1) : ""), meta: { label: "CVSS" } }),
      c.accessor("summary", { header: "Beschreibung", enableGrouping: false, cell: (x) => <span className="small" title={x.getValue()}>{x.getValue().slice(0, 140)}</span>, meta: { label: "Beschreibung", filter: "text" } }),
      c.accessor("devices", { header: "Geräte", enableGrouping: false, meta: { label: "Geräte" } }),
      c.accessor((v) => v.items.join(", "), { id: "items", header: "Betrifft", enableGrouping: false, meta: { label: "Betrifft", filter: "text" } }),
      c.accessor((v) => v.kinds.map((k) => kindLabel[k] ?? k).join(", "), { id: "kinds", header: "Art", filterFn: "includesString", meta: { label: "Art", filter: "select", options: Object.values(kindLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor((v) => (v.certain ? "sicher" : "wahrscheinlich"), { id: "conf", header: "Erkennung", filterFn: "equalsString", cell: (x) => <ConfBadge c={x.getValue()} />, meta: { label: "Erkennung", filter: "select", options: [{ value: "sicher", label: "sicher" }, { value: "wahrscheinlich", label: "wahrscheinlich" }] } }),
      c.accessor((v) => (v.fixedBy.length ? v.fixedBy.join(", ") : "kein Fix bekannt"), { id: "fix", header: "Behoben durch", enableGrouping: false, cell: (x) => (x.row.original.fixedBy.length ? <span className="small">{x.getValue()}</span> : <span className="muted small">kein Fix bekannt</span>), meta: { label: "Behoben durch", filter: "text" } }),
      c.accessor("firstSeen", { header: "Erstmals erkannt", enableGrouping: false, cell: (x) => fmtTime(x.getValue()), meta: { label: "Erstmals erkannt", csv: (v) => fmtTime(v.firstSeen) } }),
    ];
  }, []);
  if (q.isLoading) return <Spinner />;
  return (
    <>
      <ErrorBox error={q.error} />
      <DataGrid id="vulns" data={q.data ?? []} columns={columns} getRowId={(v) => v.id} csvName="schwachstellen" initialSort={[{ id: "severity", desc: false }]}
        empty="Keine offenen Schwachstellen – oder die Feeds wurden noch nicht geladen (Reiter „Feeds“)." />
    </>
  );
}

export function VulnDetailPage() {
  const { id = "" } = useParams();
  const q = useQuery({ queryKey: ["vuln", id], queryFn: () => get<VulnDetail>(`/api/v1/vulns/item/${encodeURIComponent(id)}`) });
  const columns = useMemo(() => {
    const c = createColumnHelper<VulnAffected>();
    return [
      c.accessor("hostname", { header: "Gerät", enableGrouping: false, cell: (x) => <Link to={`/geraete/${x.row.original.deviceId}?tab=schwachstellen`}>{x.getValue()}</Link>, meta: { label: "Gerät", filter: "text" } }),
      c.accessor("osName", { header: "Betriebssystem", meta: { label: "Betriebssystem", filter: "text" } }),
      c.accessor("item", { header: "Betroffen", meta: { label: "Betroffen", filter: "text" } }),
      c.accessor("installed", { header: "Installiert", enableGrouping: false, meta: { label: "Installierte Version" } }),
      c.accessor("confidence", { header: "Erkennung", cell: (x) => <ConfBadge c={x.getValue()} />, filterFn: "equalsString", meta: { label: "Erkennung", filter: "select", options: [{ value: "sicher", label: "sicher" }, { value: "wahrscheinlich", label: "wahrscheinlich" }] } }),
      c.accessor((a) => a.fixedBy, { id: "fix", header: "Behoben durch", enableGrouping: false, cell: (x) => <FixCell a={x.row.original} />, meta: { label: "Behoben durch" } }),
      c.accessor("firstSeen", { header: "Erstmals erkannt", enableGrouping: false, cell: (x) => ago(x.getValue()), meta: { label: "Erstmals erkannt", csv: (a) => fmtTime(a.firstSeen) } }),
    ];
  }, []);
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const v = q.data;
  return (
    <>
      <PageHeader title={<>{v.id} <SevBadge s={v.severity} cvss={v.cvss} /></>} subtitle={<Link to="/schwachstellen?tab=liste">← Schwachstellen</Link>} />
      <Card>
        <p>{v.summary || <span className="muted">Keine Beschreibung.</span>}</p>
        <dl className="facts">
          <div><dt>Veröffentlicht</dt><dd>{v.published ? fmtTime(v.published) : "–"}</dd></div>
          <div><dt>Geändert</dt><dd>{v.modified ? fmtTime(v.modified) : "–"}</dd></div>
          {v.aliases.length > 0 && <div><dt>Auch bekannt als</dt><dd className="small">{v.aliases.join(", ")}</dd></div>}
          {v.kbs.length > 0 && <div><dt>Behoben durch (Microsoft)</dt><dd>{v.kbs.join(", ")}</dd></div>}
          {v.url && <div><dt>Quelle</dt><dd><a href={v.url} target="_blank" rel="noreferrer noopener">{v.url}</a></dd></div>}
        </dl>
      </Card>
      <Card title={`Betroffene Geräte (${v.devices})`}>
        <DataGrid id="vuln-affected" data={v.affected} columns={columns} getRowId={(a) => a.deviceId + "|" + a.item} csvName={`betroffen-${v.id}`} empty="Kein Gerät betroffen." />
      </Card>
    </>
  );
}

// FixCell: „behoben durch“ mit Verknüpfung zum Update-Management (Windows-KB).
export function FixCell({ a }: { a: VulnAffected }) {
  if (!a.fixedBy) return <span className="muted small">kein Fix bekannt</span>;
  if (a.kind === "kb") {
    return (
      <span className="small">
        {a.updateId ? <Link to={`/updates?tab=katalog`}>{a.fixedBy}</Link> : `${a.fixedBy} oder neuer`}{" "}
        {a.updateId ? (a.approved ? <Badge tone="ok">freigegeben</Badge> : <Badge tone="warn">nicht freigegeben</Badge>) : null}
      </span>
    );
  }
  return <span className="small">{a.kind === "cpe" ? `Version ${a.fixedBy} oder neuer` : `Paketversion ${a.fixedBy}`}</span>;
}

function Mappings({ onChanged }: { onChanged: () => void }) {
  const q = useQuery({ queryKey: ["vuln-mappings"], queryFn: () => get<{ items: CpeMapping[] }>("/api/v1/vulns/mappings").then((r) => r.items) });
  const [edit, setEdit] = useState<Partial<CpeMapping> | null>(null);
  const [error, setError] = useState<unknown>(null);
  async function toggle(m: CpeMapping) {
    setError(null);
    try { await api("PUT", `/api/v1/vulns/mappings/${m.id}`, { ...m, enabled: !m.enabled }); await q.refetch(); onChanged(); } catch (e) { setError(e); }
  }
  async function remove(m: CpeMapping) {
    if (!confirm(`Zuordnung „${m.pattern}“ löschen?`)) return;
    setError(null);
    try { await api("DELETE", `/api/v1/vulns/mappings/${m.id}`); await q.refetch(); onChanged(); } catch (e) { setError(e); }
  }
  if (q.isLoading) return <Spinner />;
  return (
    <>
      <p className="muted small">Windows-Drittsoftware wird über diese Zuordnungen mit der NVD abgeglichen: Softwarename (regulärer Ausdruck, Groß/Klein egal) → Hersteller und Produkt im CPE-Namen (z. B. <code>cpe:2.3:a:<b>7-zip</b>:<b>7-zip</b></code>). Treffer gelten als „wahrscheinlich“. Neue Zuordnungen wirken nach dem nächsten Laden des NVD-Feeds.</p>
      <ErrorBox error={error} />
      <Card title="Zuordnungen" actions={<button type="button" className="primary" onClick={() => setEdit({ enabled: true })}><Plus size={14} /> Zuordnung</button>}>
        <table className="table">
          <thead><tr><th>Softwarename (Muster)</th><th>Hersteller</th><th>Produkt</th><th>Geräte</th><th>Aktiv</th><th /></tr></thead>
          <tbody>{(q.data ?? []).map((m) => (
            <tr key={m.id}>
              <td><code>{m.pattern}</code>{m.builtin && <span className="muted small"> · Vorgabe</span>}</td>
              <td>{m.vendor}</td><td>{m.product}</td><td>{m.matches}</td>
              <td><input type="checkbox" aria-label={`Zuordnung ${m.pattern} aktiv`} checked={m.enabled} onChange={() => toggle(m)} /></td>
              <td>{!m.builtin && <><button type="button" className="link" onClick={() => setEdit(m)}>bearbeiten</button>{" "}
                <button type="button" className="ghost icon" title="Löschen" aria-label={`Zuordnung ${m.pattern} löschen`} onClick={() => remove(m)}><Trash2 size={14} /></button></>}</td>
            </tr>
          ))}</tbody>
        </table>
      </Card>
      {edit && <MappingEditor m={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); q.refetch(); onChanged(); }} />}
    </>
  );
}

function MappingEditor({ m, onClose, onSaved }: { m: Partial<CpeMapping>; onClose: () => void; onSaved: () => void }) {
  const [s, setS] = useState({ pattern: m.pattern ?? "", vendor: m.vendor ?? "", product: m.product ?? "", enabled: m.enabled ?? true });
  const [error, setError] = useState<unknown>(null);
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { await api(m.id ? "PUT" : "POST", m.id ? `/api/v1/vulns/mappings/${m.id}` : "/api/v1/vulns/mappings", s); onSaved(); } catch (err) { setError(err); }
  }
  return (
    <Modal title={m.id ? "Zuordnung bearbeiten" : "Neue Zuordnung"} onClose={onClose}>
      <form onSubmit={save}>
        <Field label="Softwarename (regulärer Ausdruck)" hint="z. B. ^Contoso Viewer – wie in der Softwareliste der Geräte"><input name="pattern" value={s.pattern} onChange={(e) => setS({ ...s, pattern: e.target.value })} required /></Field>
        <Field label="Hersteller (CPE)" hint="Kleinbuchstaben, wie in der NVD, z. B. contoso"><input name="vendor" value={s.vendor} onChange={(e) => setS({ ...s, vendor: e.target.value })} required /></Field>
        <Field label="Produkt (CPE)" hint="z. B. viewer"><input name="product" value={s.product} onChange={(e) => setS({ ...s, product: e.target.value })} required /></Field>
        <ErrorBox error={error} />
        <button type="submit" className="primary">Speichern</button>
      </form>
    </Modal>
  );
}

function Feeds({ data, onChanged }: { data: VulnOverview; onChanged: () => void }) {
  const [s, setS] = useState<VulnSettings>(data.settings);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null); setNotice("");
    try { setS(await api<VulnSettings>("PUT", "/api/v1/vulns/settings", s)); setNotice("Gespeichert."); onChanged(); } catch (err) { setError(err); }
  }
  async function refresh() {
    setError(null); setNotice("");
    try { await api("POST", "/api/v1/vulns/refresh"); setNotice("Neuladen angefordert – der Worker lädt die Feeds im nächsten Durchlauf (spätestens in 10 Minuten)."); } catch (err) { setError(err); }
  }
  const sw: [keyof VulnSettings, string, string][] = [
    ["osvDebian", "Debian (OSV)", "Debian Security Tracker über OSV, je Quellpaket"],
    ["osvUbuntu", "Ubuntu (OSV)", "Ubuntu-Sicherheitshinweise (USN/OVAL) über OSV"],
    ["msrc", "Microsoft (MSRC)", "Windows-Schwachstellen mit den behebenden KB-Updates"],
    ["nvd", "Drittsoftware (NVD)", "CPE-Bereiche für die Software-Zuordnungen"],
  ];
  return (
    <div className="grid-2">
      <Card title="Stand der Feeds" actions={<button type="button" onClick={refresh}><RefreshCw size={14} /> Jetzt neu laden</button>}>
        <table className="table">
          <thead><tr><th>Feed</th><th>Zuletzt erfolgreich</th><th>Einträge</th><th>Stand</th></tr></thead>
          <tbody>{data.overview.feeds.map((f: VulnFeed) => (
            <tr key={f.feed}>
              <td>{feedLabel[f.feed] ?? f.feed}</td>
              <td>{f.lastSuccess ? ago(f.lastSuccess) : "–"}</td>
              <td>{f.items}</td>
              <td>{!f.needed ? <span className="muted small">nicht benötigt</span> : f.lastError ? <span title={f.lastError}><Badge tone="bad">Fehler</Badge> <span className="small">{f.lastError.slice(0, 80)}</span></span> : f.lastSuccess ? <Badge tone="ok">aktuell</Badge> : <Badge tone="warn">ausstehend</Badge>}</td>
            </tr>
          ))}</tbody>
        </table>
        <p className="muted small">Feeds werden täglich geladen, aber nur, wenn es passende Geräte gibt. Downloads ausschließlich über HTTPS; Proxy über <code>HTTPS_PROXY</code>. Für die NVD beschleunigt ein API-Schlüssel (<code>EDGAR_NVD_API_KEY_FILE</code>) das Laden.</p>
        {notice && <div className="notice">{notice}</div>}
      </Card>
      <Card title="Feeds verwenden">
        <form onSubmit={save}>
          {sw.map(([k, label, hint]) => (
            <div key={k}>
              <label className="check"><input type="checkbox" checked={Boolean(s[k])} onChange={(e) => setS({ ...s, [k]: e.target.checked })} /> {label}</label>
              <p className="muted small">{hint}</p>
            </div>
          ))}
          <Field label="Microsoft: Monate zurück" hint="1–120; ältere Monatsdokumente werden nicht geladen">
            <input name="msrcMonths" type="number" min={1} max={120} value={s.msrcMonths} onChange={(e) => setS({ ...s, msrcMonths: Number(e.target.value) })} />
          </Field>
          <ErrorBox error={error} />
          <button type="submit" className="primary">Speichern</button>
        </form>
      </Card>
    </div>
  );
}
