// Aufgabenpakete: mehrere freigegebene Aufgaben nacheinander in einem Auftrag.
import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { ArrowDown, ArrowLeft, ArrowUp, Play, Plus, Save, Trash2 } from "lucide-react";
import { api, get, type Bundle, type BundleItem, type JobResult, type Platform, type Task } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { formatParams, parseParams, RunDialog } from "../run";
import { Badge, Card, ErrorBox, Field, PageHeader, Spinner, platformLabel } from "../ui";

const col = createColumnHelper<Bundle>();
const columns = [
  col.accessor("folder", { header: "Ordner", meta: { label: "Ordner", filter: "text", groupLabel: (v) => String(v || "(ohne Ordner)") } }),
  col.accessor("name", {
    header: "Name", enableGrouping: false,
    cell: (c) => <><Link to={`/pakete/${c.row.original.id}`}><strong>{c.getValue()}</strong></Link>{c.row.original.description && <div className="muted small cell-sub">{c.row.original.description}</div>}</>,
    meta: { label: "Name", filter: "text" },
  }),
  col.accessor((b) => b.items.length, { id: "count", header: "Aufgaben", enableGrouping: false, meta: { label: "Anzahl Aufgaben" } }),
  col.accessor((b) => (b.items.length && !b.unreleased ? "bereit" : "unvollständig"), {
    id: "ready", header: "Stand", filterFn: "equalsString",
    cell: (c) => (c.getValue() === "bereit" ? <Badge tone="ok">bereit</Badge> : <Badge tone="bad">{c.row.original.items.length ? `${c.row.original.unreleased} ohne Freigabe` : "leer"}</Badge>),
    meta: { label: "Stand", filter: "select", options: [{ value: "bereit", label: "bereit" }, { value: "unvollständig", label: "unvollständig" }] },
  }),
  col.accessor("updatedAt", { header: "Geändert", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Geändert", csv: (b) => fmtTime(b.updatedAt) } }),
];

export function Bundles() {
  const q = useQuery({ queryKey: ["bundles"], queryFn: () => get<{ items: Bundle[] }>("/api/v1/bundles").then((r) => r.items) });
  return (
    <>
      <PageHeader title="Aufgabenpakete" subtitle="Mehrere freigegebene Aufgaben nacheinander als ein Auftrag"
        actions={<Link className="button primary" to="/pakete/neu"><Plus size={15} /> Neues Paket</Link>} />
      <ErrorBox error={q.error} />
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="bundles" data={q.data ?? []} columns={columns} getRowId={(b) => b.id} csvName="aufgabenpakete"
          initialSort={[{ id: "folder", desc: false }, { id: "name", desc: false }]}
          empty={<>Noch keine Pakete. <Link to="/pakete/neu">Paket anlegen</Link></>} />
      )}
    </>
  );
}

interface EditItem extends BundleItem { key: string; paramText: string }
let keySeq = 0;
const toEdit = (it: BundleItem): EditItem => ({ ...it, key: `i${++keySeq}`, paramText: formatParams(it.params) });

export function BundleEditor() {
  const { id = "neu" } = useParams();
  const isNew = id === "neu";
  const navigate = useNavigate();
  const qc = useQueryClient();
  const tasks = useQuery({ queryKey: ["tasks"], queryFn: () => get<{ items: Task[] }>("/api/v1/tasks").then((r) => r.items) });
  const bundle = useQuery({ queryKey: ["bundle", id], enabled: !isNew, queryFn: () => get<Bundle>(`/api/v1/bundles/${id}`), refetchOnWindowFocus: false });
  const [meta, setMeta] = useState({ name: "", folder: "", description: "" });
  const [items, setItems] = useState<EditItem[]>([]);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const [running, setRunning] = useState(false);

  useEffect(() => {
    if (!bundle.data) return;
    setMeta({ name: bundle.data.name, folder: bundle.data.folder, description: bundle.data.description });
    setItems(bundle.data.items.map(toEdit));
    setDirty(false);
  }, [bundle.data]);

  const taskById = useMemo(() => Object.fromEntries((tasks.data ?? []).map((t) => [t.id, t])), [tasks.data]);
  if (tasks.isLoading || (!isNew && bundle.isLoading)) return <Spinner />;
  if (!isNew && !bundle.data) return <ErrorBox error={bundle.error ?? "Paket nicht gefunden"} />;

  const update = (next: EditItem[]) => { setItems(next); setDirty(true); };
  const platforms = items.reduce<Platform[]>((acc, it) => acc.filter((p) => (taskById[it.taskId]?.platforms ?? []).includes(p)), ["windows", "linux", "darwin"]);
  const incomplete = items.filter((it) => !taskById[it.taskId]?.released);

  async function save() {
    setError(null); setNotice("");
    const body = { ...meta, items: items.map((it) => ({ taskId: it.taskId, params: parseParams(it.paramText), continueOnError: it.continueOnError })) };
    try {
      const saved = isNew ? await api<Bundle>("POST", "/api/v1/bundles", body) : await api<Bundle>("PUT", `/api/v1/bundles/${id}`, body);
      setDirty(false);
      await qc.invalidateQueries({ queryKey: ["bundles"] });
      if (isNew) navigate(`/pakete/${saved.id}`, { replace: true });
      else { setNotice("Paket gespeichert."); await qc.invalidateQueries({ queryKey: ["bundle", id] }); }
    } catch (e) { setError(e); }
  }

  async function archive() {
    if (!window.confirm(`Paket „${meta.name}“ archivieren?`)) return;
    try { await api("POST", `/api/v1/bundles/${id}/archive`); await qc.invalidateQueries({ queryKey: ["bundles"] }); navigate("/pakete"); } catch (e) { setError(e); }
  }

  return (
    <>
      <Link to="/pakete" className="back"><ArrowLeft size={15} /> Aufgabenpakete</Link>
      <PageHeader title={isNew ? "Neues Aufgabenpaket" : meta.name || "Paket"}
        subtitle="Die Aufgaben laufen nacheinander mit ihrer jeweils freigegebenen Version. Schlägt eine fehl, endet das Paket – außer bei „bei Fehler weitermachen“."
        actions={<>
          {dirty && <span className="badge warn">ungespeichert</span>}
          {!isNew && <button type="button" disabled={dirty || !items.length || incomplete.length > 0} title={dirty ? "Erst speichern" : incomplete.length ? "Alle Aufgaben brauchen eine freigegebene Version" : ""} onClick={() => setRunning(true)}><Play size={15} /> Ausführen …</button>}
          <button type="button" className="primary" onClick={save}><Save size={15} /> Speichern</button>
        </>} />
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}
      <Card title="Angaben">
        <div className="form-grid">
          <Field label="Name *"><input name="name" value={meta.name} onChange={(e) => { setMeta({ ...meta, name: e.target.value }); setDirty(true); }} /></Field>
          <Field label="Ordner"><input name="folder" value={meta.folder} onChange={(e) => { setMeta({ ...meta, folder: e.target.value }); setDirty(true); }} /></Field>
          <Field label="Beschreibung"><input name="description" value={meta.description} onChange={(e) => { setMeta({ ...meta, description: e.target.value }); setDirty(true); }} /></Field>
        </div>
      </Card>
      <Card title={`Aufgaben (${items.length})`} actions={items.length > 0 && <span className="muted small">gemeinsame Plattformen: {platforms.map((p) => platformLabel[p]).join(", ") || "keine"}</span>}>
        {items.length > 0 && (
          <ol className="steps">
            {items.map((it, i) => {
              const t = taskById[it.taskId];
              return (
                <li key={it.key} className="step">
                  <div className="step-head">
                    <span className="step-no">{i + 1}</span>
                    <strong>{t ? <Link to={`/aufgaben/${t.id}`}>{t.name}</Link> : it.taskName || it.taskId}</strong>
                    {t ? (t.released ? <Badge tone="ok">freigegeben v{t.released}</Badge> : <Badge tone="bad">keine freigegebene Version</Badge>) : <Badge tone="bad">Aufgabe fehlt</Badge>}
                    <span className="grow" />
                    <label className="check"><input type="checkbox" checked={it.continueOnError} onChange={(e) => update(items.map((x) => (x === it ? { ...x, continueOnError: e.target.checked } : x)))} /> bei Fehler weitermachen</label>
                    <button type="button" className="ghost icon" title="Nach oben" disabled={i === 0} onClick={() => { const n = [...items]; [n[i - 1], n[i]] = [n[i]!, n[i - 1]!]; update(n); }}><ArrowUp size={15} /></button>
                    <button type="button" className="ghost icon" title="Nach unten" disabled={i === items.length - 1} onClick={() => { const n = [...items]; [n[i + 1], n[i]] = [n[i]!, n[i + 1]!]; update(n); }}><ArrowDown size={15} /></button>
                    <button type="button" className="ghost icon" title="Entfernen" onClick={() => update(items.filter((x) => x !== it))}><Trash2 size={15} /></button>
                  </div>
                  <div className="step-body">
                    <textarea rows={2} aria-label="Parameter" placeholder="Parameter NAME=WERT, je Zeile (optional)" value={it.paramText} onChange={(e) => update(items.map((x) => (x === it ? { ...x, paramText: e.target.value } : x)))} />
                  </div>
                </li>
              );
            })}
          </ol>
        )}
        <select className="add-step" aria-label="Aufgabe hinzufügen" value="" onChange={(e) => {
          if (e.target.value) update([...items, toEdit({ taskId: e.target.value, params: {}, continueOnError: false })]);
        }}>
          <option value="">+ Aufgabe hinzufügen …</option>
          {(tasks.data ?? []).map((t) => <option key={t.id} value={t.id}>{t.folder ? `${t.folder}/` : ""}{t.name}{t.released ? "" : " (nicht freigegeben)"}</option>)}
        </select>
      </Card>
      {!isNew && <div className="danger-zone"><button type="button" className="danger" onClick={archive}><Trash2 size={15} /> Paket archivieren</button></div>}
      {running && (
        <RunDialog title={`Paket „${meta.name}“ ausführen`} platforms={platforms} testOnly={false} withParams={false}
          run={(deviceIds) => api<JobResult>("POST", `/api/v1/bundles/${id}/run`, { deviceIds })} onClose={() => setRunning(false)} />
      )}
    </>
  );
}
