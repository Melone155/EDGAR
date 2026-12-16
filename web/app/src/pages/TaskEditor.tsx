// Aufgaben-Editor: Angaben, Schrittfolge (mit Wenn/Dann/Sonst), Versionen
// und Ausführen. Gespeichert wird immer in den Entwurf der Aufgabe.
import { useEffect, useMemo, useReducer, useRef, useState, type KeyboardEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowDown, ArrowLeft, ArrowUp, ChevronDown, ChevronRight, Copy, Download, Play, Save, Trash2 } from "lucide-react";
import { api, get, type JobResult, type Platform, type RepoFile, type Step, type StepField, type StepType, type Task, type TaskVersion } from "../api";
import { fmtSize, fmtTime, statusLabel } from "../format";
import { RunDialog } from "../run";
import { Card, ErrorBox, Field, PageHeader, Spinner, StatusBadge, platformLabel } from "../ui";

const ALL: Platform[] = ["windows", "linux", "darwin"];
const newId = () => "s" + Math.random().toString(36).slice(2, 10);

function defaultsOf(t: StepType): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  for (const f of t.fields) if (f.default !== undefined && f.default !== "") p[f.name] = Array.isArray(f.default) ? [...f.default] : f.default;
  return p;
}

// Kopie ohne Bezug zum Original (für "Duplizieren" und das Laden einer Version)
const cloneSteps = (list: Step[], freshIds = false): Step[] =>
  list.map((s) => ({ ...s, id: freshIds ? newId() : s.id, params: structuredClone(s.params ?? {}), then: s.then ? cloneSteps(s.then, freshIds) : undefined, else: s.else ? cloneSteps(s.else, freshIds) : undefined }));

function countSteps(list: Step[]): number {
  return list.reduce((n, s) => n + 1 + countSteps(s.then ?? []) + countSteps(s.else ?? []), 0);
}

export function TaskEditor() {
  const { id = "neu" } = useParams();
  const isNew = id === "neu";
  const navigate = useNavigate();
  const qc = useQueryClient();
  const types = useQuery({ queryKey: ["step-types"], queryFn: () => get<{ items: StepType[] }>("/api/v1/task-step-types").then((r) => r.items), staleTime: Infinity });
  const files = useQuery({ queryKey: ["repo"], queryFn: () => get<{ items: RepoFile[] }>("/api/v1/repo").then((r) => r.items) });
  const task = useQuery({ queryKey: ["task", id], enabled: !isNew, queryFn: () => get<{ task: Task; versions: TaskVersion[] }>(`/api/v1/tasks/${id}`), refetchOnWindowFocus: false, staleTime: Infinity });

  // Bearbeitungszustand
  const [meta, setMeta] = useState({ name: "", folder: "", description: "", platforms: ["windows"] as Platform[] });
  const steps = useRef<Step[]>([]);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [, rerender] = useReducer((x: number) => x + 1, 0);
  const [dirty, setDirty] = useState(false);
  const [comment, setComment] = useState("");
  const [base, setBase] = useState<TaskVersion | null>(null);
  const [loadedFor, setLoadedFor] = useState<string>("");
  const [error, setError] = useState<unknown>(null);
  const [errStep, setErrStep] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState<TaskVersion | null>(null);

  const changed = () => { setDirty(true); rerender(); };

  async function loadVersion(v: TaskVersion | undefined) {
    if (!v) { steps.current = []; setBase(null); return; }
    const full = await get<TaskVersion>(`/api/v1/task-versions/${v.id}`);
    steps.current = cloneSteps(full.steps ?? []);
    setBase(full);
    setOpen(new Set());
    setDirty(false);
    rerender();
  }

  // Beim Öffnen (und nach dem Speichern) den passenden Stand laden
  useEffect(() => {
    if (isNew || !task.data) return;
    const key = `${id}:${task.dataUpdatedAt}`;
    if (loadedFor === key || dirty) return;
    setLoadedFor(key);
    const t = task.data.task, vs = task.data.versions;
    setMeta({ name: t.name, folder: t.folder, description: t.description, platforms: t.platforms });
    const pick = vs.find((v) => v.status === "draft") ?? vs.find((v) => v.status === "test") ?? vs.find((v) => v.status === "released") ?? vs[0];
    loadVersion(pick).catch(setError);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [task.data, task.dataUpdatedAt, isNew, id]);

  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => { e.preventDefault(); };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const typeOf = useMemo(() => Object.fromEntries((types.data ?? []).map((t) => [t.name, t])), [types.data]);

  if (types.isLoading || (!isNew && task.isLoading)) return <Spinner />;
  if (!isNew && !task.data) return <ErrorBox error={task.error ?? "Aufgabe nicht gefunden"} />;

  const versions = task.data?.versions ?? [];
  const hasDraft = versions.some((v) => v.status === "draft");

  async function save() {
    setSaving(true); setError(null); setErrStep(""); setNotice("");
    const body = { ...meta, steps: steps.current, comment };
    try {
      if (isNew) {
        const t = await api<Task>("POST", "/api/v1/tasks", body);
        setDirty(false);
        await qc.invalidateQueries({ queryKey: ["tasks"] });
        navigate(`/aufgaben/${t.id}`, { replace: true });
        return;
      }
      const v = await api<TaskVersion>("PUT", `/api/v1/tasks/${id}/draft`, body);
      setDirty(false); setComment("");
      setNotice(`Entwurf v${v.version} gespeichert.`);
      await qc.invalidateQueries({ queryKey: ["tasks"] });
      await qc.invalidateQueries({ queryKey: ["task", id] });
    } catch (e) {
      setError(e);
      // Der Server nennt die Position, z. B. "Schritt 2.dann.1: …" -> Schritt markieren und aufklappen (samt Eltern)
      const m = /Schritt ([\d.a-z]+):/.exec((e as Error).message ?? "");
      const chain = m?.[1] ? resolvePath(steps.current, m[1]) : [];
      const target = chain.at(-1);
      if (target) { setErrStep(target.id); setOpen((o) => { const n = new Set(o); chain.forEach((s) => n.add(s.id)); return n; }); }
    } finally { setSaving(false); }
  }

  async function versionAction(v: TaskVersion, action: "test" | "release" | "reject", msg: string) {
    if (dirty && !window.confirm("Es gibt ungespeicherte Änderungen. Trotzdem fortfahren? Die Änderungen gehen verloren.")) return;
    setError(null); setNotice("");
    try {
      await api("POST", `/api/v1/task-versions/${v.id}/${action}`);
      setDirty(false);
      setNotice(msg);
      await qc.invalidateQueries({ queryKey: ["tasks"] });
      await qc.invalidateQueries({ queryKey: ["task", id] });
    } catch (e) { setError(e); }
  }

  async function archive() {
    if (!window.confirm(`Aufgabe „${meta.name}“ archivieren?\n\nSie verschwindet aus der Liste und kann nicht mehr ausgeführt werden. Protokolle bleiben erhalten.`)) return;
    try { await api("POST", `/api/v1/tasks/${id}/archive`); await qc.invalidateQueries({ queryKey: ["tasks"] }); navigate("/aufgaben"); } catch (e) { setError(e); }
  }

  const n = countSteps(steps.current);
  return (
    <>
      <Link to="/aufgaben" className="back"><ArrowLeft size={15} /> Aufgaben</Link>
      <PageHeader title={isNew ? "Neue Aufgabe" : meta.name || "Aufgabe"}
        subtitle={isNew ? "Angaben und Schritte festlegen, dann als Entwurf speichern" : base ? <>Bearbeitet wird <strong>v{base.version}</strong> ({statusLabel[base.status]}) · Speichern {hasDraft ? "ändert den Entwurf" : "legt einen neuen Entwurf an"}</> : "Noch keine Version"}
        actions={<>
          {dirty && <span className="badge warn">ungespeichert</span>}
          <button type="button" className="primary" onClick={save} disabled={saving}><Save size={15} /> {saving ? "Speichert …" : "Entwurf speichern"}</button>
        </>} />
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}

      <Card title="Angaben">
        <div className="form-grid">
          <Field label="Name *"><input name="name" value={meta.name} maxLength={200} onChange={(e) => { setMeta({ ...meta, name: e.target.value }); setDirty(true); }} /></Field>
          <Field label="Ordner" hint="Gliederung in der Liste, z. B. Software/Adobe"><input name="folder" value={meta.folder} onChange={(e) => { setMeta({ ...meta, folder: e.target.value }); setDirty(true); }} /></Field>
          <Field label="Beschreibung"><input name="description" value={meta.description} onChange={(e) => { setMeta({ ...meta, description: e.target.value }); setDirty(true); }} /></Field>
        </div>
        <div className="field">
          <span className="field-label">Plattformen</span>
          <div className="badges">
            {ALL.map((p) => (
              <label key={p} className="check">
                <input type="checkbox" checked={meta.platforms.includes(p)} onChange={(e) => {
                  setMeta({ ...meta, platforms: e.target.checked ? [...meta.platforms, p] : meta.platforms.filter((x) => x !== p) }); setDirty(true);
                }} /> {platformLabel[p]}
              </label>
            ))}
          </div>
        </div>
      </Card>

      <Card title={`Schritte (${n})`} actions={n > 0 && <>
        <button type="button" className="ghost" onClick={() => setOpen(new Set(allIds(steps.current)))}>alle aufklappen</button>
        <button type="button" className="ghost" onClick={() => setOpen(new Set())}>alle zuklappen</button>
      </>}>
        <p className="muted small">
          Variablen: in markierten Feldern als <code>{"${NAME}"}</code>, in Skripten als Umgebungsvariable <code>EDGAR_VAR_NAME</code>.
          Vordefiniert: DEVICE_ID, EXECUTION_ID, TASK_NAME, HOSTNAME, WORK_DIR.
        </p>
        <StepList list={steps.current} depth={0} ctx={{ typeOf, types: types.data ?? [], files: files.data ?? [], platforms: meta.platforms, open, setOpen, changed, errStep }} />
        <div className="row-inline save-row">
          <input aria-label="Kommentar zur Änderung" placeholder="Kommentar zur Änderung (optional)" value={comment} onChange={(e) => setComment(e.target.value)} />
          <button type="button" className="primary" onClick={save} disabled={saving}><Save size={15} /> Entwurf speichern</button>
        </div>
      </Card>

      {!isNew && (
        <Card title="Versionen">
          <p className="muted small">Ablauf: <strong>Entwurf</strong> → <strong>Test</strong> (nur Geräte im Testring) → <strong>Freigegeben</strong> (alle passenden Geräte). Freigeben geht nur aus dem Test; „Ablehnen“ macht aus der Testversion wieder einen Entwurf.</p>
          <table className="table">
            <thead><tr><th>Version</th><th>Status</th><th>Erstellt</th><th>Test</th><th>Freigabe</th><th>Kommentar</th><th /></tr></thead>
            <tbody>{versions.map((v) => (
              <tr key={v.id} className={base?.id === v.id ? "current" : ""}>
                <td><strong>v{v.version}</strong>{base?.id === v.id && <span className="muted small"> (im Editor)</span>}</td>
                <td><StatusBadge status={v.status} /></td>
                <td>{fmtTime(v.createdAt)} <span className="muted">{v.createdBy}</span></td>
                <td>{v.testAt ? <>{fmtTime(v.testAt)} <span className="muted">{v.testBy}</span></> : ""}</td>
                <td>{v.releasedAt ? <>{fmtTime(v.releasedAt)} <span className="muted">{v.releasedBy}</span></> : ""}</td>
                <td className="small">{v.comment}</td>
                <td className="actions">
                  {v.status === "draft" && <button type="button" className="secondary" onClick={() => versionAction(v, "test", `v${v.version} ist jetzt im Test.`)}>In den Test</button>}
                  {v.status === "test" && <>
                    <button type="button" className="primary" onClick={() => versionAction(v, "release", `v${v.version} ist freigegeben.`)}>Freigeben</button>
                    <button type="button" onClick={() => versionAction(v, "reject", `v${v.version} ist wieder ein Entwurf.`)}>Ablehnen</button>
                  </>}
                  {(v.status === "test" || v.status === "released") && <button type="button" onClick={() => setRunning(v)}><Play size={14} /> Ausführen …</button>}
                  {base?.id !== v.id && <button type="button" className="ghost" title="Schritte dieser Version in den Editor laden" onClick={() => {
                    if (dirty && !window.confirm("Ungespeicherte Änderungen verwerfen?")) return;
                    loadVersion(v).then(() => { setDirty(true); setNotice(`v${v.version} geladen. Speichern übernimmt sie in den Entwurf.`); }).catch(setError);
                  }}>Laden</button>}
                  <a className="button ghost" href={`/api/v1/task-versions/${v.id}/export`} title="Als JSON exportieren"><Download size={14} /></a>
                </td>
              </tr>
            ))}</tbody>
          </table>
        </Card>
      )}
      {!isNew && <div className="danger-zone"><button type="button" className="danger" onClick={archive}><Trash2 size={15} /> Aufgabe archivieren</button></div>}

      {running && task.data && (
        <RunDialog title={`„${task.data.task.name}“ v${running.version} ausführen`} platforms={task.data.task.platforms} testOnly={running.status === "test"} withParams
          run={(deviceIds, params) => api<JobResult>("POST", "/api/v1/jobs", { versionId: running.id, deviceIds, params })} onClose={() => setRunning(null)} />
      )}
    </>
  );
}

// resolvePath übersetzt "2.dann.1" in die Kette der Schritte von außen nach innen.
function resolvePath(list: Step[], path: string): Step[] {
  const chain: Step[] = [];
  let cur: Step[] | undefined = list;
  for (const part of path.split(".").filter(Boolean)) {
    if (part === "dann" || part === "sonst") { cur = part === "dann" ? chain.at(-1)?.then : chain.at(-1)?.else; continue; }
    const s: Step | undefined = cur?.[Number(part) - 1];
    if (!s) break;
    chain.push(s);
  }
  return chain;
}

function allIds(list: Step[]): string[] {
  return list.flatMap((s) => [s.id, ...allIds(s.then ?? []), ...allIds(s.else ?? [])]);
}

interface Ctx {
  typeOf: Record<string, StepType>; types: StepType[]; files: RepoFile[]; platforms: Platform[];
  open: Set<string>; setOpen: (f: (o: Set<string>) => Set<string>) => void; changed: () => void; errStep: string;
}

function StepList({ list, depth, ctx }: { list: Step[]; depth: number; ctx: Ctx }) {
  const groups = [...new Set(ctx.types.map((t) => t.group))];
  const fits = (t: StepType) => ctx.platforms.every((p) => t.platforms.includes(p));
  return (
    <>
      {list.length > 0 && (
        <ol className={`steps depth${depth}`}>
          {list.map((s, i) => <StepItem key={s.id} s={s} i={i} list={list} depth={depth} ctx={ctx} />)}
        </ol>
      )}
      <select className="add-step" aria-label="Schritt hinzufügen" value="" onChange={(e) => {
        const t = ctx.typeOf[e.target.value];
        if (!t) return;
        const s: Step = { id: newId(), type: t.name, description: "", enabled: true, ignoreError: false, params: defaultsOf(t), ...(t.container ? { then: [], else: [] } : {}) };
        list.push(s);
        ctx.setOpen((o) => new Set(o).add(s.id));
        ctx.changed();
      }}>
        <option value="">+ Schritt hinzufügen …</option>
        {groups.map((g) => (
          <optgroup key={g} label={g}>
            {ctx.types.filter((t) => t.group === g).map((t) => (
              <option key={t.name} value={t.name} disabled={!fits(t)}>{t.label}{fits(t) ? (ctx.platforms.includes("linux") && !t.agentless ? " (nicht auf agentlosen Geräten)" : "") : ` (nur ${t.platforms.map((p) => platformLabel[p]).join("/")})`}</option>
            ))}
          </optgroup>
        ))}
      </select>
    </>
  );
}

function summary(s: Step, t: StepType | undefined, files: RepoFile[]): string {
  const p = s.params ?? {};
  if (!t) return "";
  const f = t.fields.find((x) => x.kind === "file");
  if (f && p[f.name]) { const file = files.find((x) => x.sha256 === p[f.name]); return file ? file.name : "Datei fehlt im Repository"; }
  if (s.type === "if") return `${p.negate ? "NICHT " : ""}${String(p.condition ?? "")} ${String(p.arg ?? "")}`.trim();
  for (const k of ["path", "key", "name", "target", "productCode"]) if (p[k]) return String(p[k]);
  const code = p.script ? String(p.script).split("\n").find((l) => l.trim()) : "";
  return code ? code.trim().slice(0, 80) : "";
}

function StepItem({ s, i, list, depth, ctx }: { s: Step; i: number; list: Step[]; depth: number; ctx: Ctx }) {
  const t = ctx.typeOf[s.type];
  const isOpen = ctx.open.has(s.id);
  const toggle = () => ctx.setOpen((o) => { const n = new Set(o); if (n.has(s.id)) n.delete(s.id); else n.add(s.id); return n; });
  const move = (d: number) => { const j = i + d; [list[i], list[j]] = [list[j]!, list[i]!]; ctx.changed(); };
  const unsupported = t && !ctx.platforms.every((p) => t.platforms.includes(p));
  return (
    <li className={`step${s.enabled ? "" : " disabled"}${ctx.errStep === s.id ? " has-error" : ""}`}>
      <div className="step-head">
        <button type="button" className="ghost icon" aria-label={isOpen ? "Zuklappen" : "Aufklappen"} aria-expanded={isOpen} onClick={toggle}>
          {isOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
        <span className="step-no">{i + 1}</span>
        <button type="button" className="step-title" onClick={toggle}>
          <strong>{t?.label ?? s.type}</strong>
          {!isOpen && <span className="muted small step-summary">{s.description || summary(s, t, ctx.files)}</span>}
        </button>
        {unsupported && <span className="badge bad" title="Dieser Schritt passt nicht zu allen gewählten Plattformen">Plattform</span>}
        {s.ignoreError && <span className="badge">Fehler ignorieren</span>}
        {!s.enabled && <span className="badge">inaktiv</span>}
        <span className="grow" />
        <button type="button" className="ghost icon" title="Nach oben" disabled={i === 0} onClick={() => move(-1)}><ArrowUp size={15} /></button>
        <button type="button" className="ghost icon" title="Nach unten" disabled={i === list.length - 1} onClick={() => move(1)}><ArrowDown size={15} /></button>
        <button type="button" className="ghost icon" title="Duplizieren" onClick={() => { list.splice(i + 1, 0, cloneSteps([s], true)[0]!); ctx.changed(); }}><Copy size={15} /></button>
        <button type="button" className="ghost icon" title="Entfernen" onClick={() => { if (window.confirm(`Schritt „${t?.label ?? s.type}“ entfernen?`)) { list.splice(i, 1); ctx.changed(); } }}><Trash2 size={15} /></button>
      </div>
      {isOpen && (
        <div className="step-body">
          <div className="form-grid">
            <Field label="Beschreibung"><input value={s.description} placeholder="wofür ist dieser Schritt?" onChange={(e) => { s.description = e.target.value; ctx.changed(); }} /></Field>
            <div className="field step-flags">
              <label className="check"><input type="checkbox" checked={s.enabled} onChange={(e) => { s.enabled = e.target.checked; ctx.changed(); }} /> Schritt aktiv</label>
              <label className="check"><input type="checkbox" checked={s.ignoreError} onChange={(e) => { s.ignoreError = e.target.checked; ctx.changed(); }} /> Bei Fehler weitermachen</label>
            </div>
          </div>
          {t?.fields.map((f) => <ParamField key={f.name} s={s} f={f} ctx={ctx} />)}
          {t?.container && (
            <div className="branches">
              <div className="branch"><div className="branch-title">dann</div><StepList list={s.then ?? (s.then = [])} depth={depth + 1} ctx={ctx} /></div>
              <div className="branch"><div className="branch-title">sonst</div><StepList list={s.else ?? (s.else = [])} depth={depth + 1} ctx={ctx} /></div>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function ParamField({ s, f, ctx }: { s: Step; f: StepField; ctx: Ctx }) {
  const p = s.params ?? (s.params = {});
  const val = p[f.name];
  const set = (v: unknown) => { if (v === undefined || v === "") delete p[f.name]; else p[f.name] = v; ctx.changed(); };
  const hint = [f.help, f.vars ? "${NAME} für Variablen möglich" : ""].filter(Boolean).join(" · ") || undefined;
  if (f.kind === "bool") {
    return <div className="field"><label className="check"><input type="checkbox" checked={!!val} onChange={(e) => set(e.target.checked)} /> {f.label}</label>{f.help && <span className="field-hint">{f.help}</span>}</div>;
  }
  let input;
  switch (f.kind) {
    case "number":
      input = <input type="number" min={0} max={f.max || undefined} value={val === undefined ? "" : String(val)} onChange={(e) => set(e.target.value === "" ? undefined : Number(e.target.value))} />;
      break;
    case "code": case "textarea":
      input = <textarea className={f.kind === "code" ? "code" : ""} rows={f.kind === "code" ? 10 : 4} spellCheck={false} value={String(val ?? "")} onChange={(e) => set(e.target.value)} onKeyDown={f.kind === "code" ? tabIndent : undefined} />;
      break;
    case "select":
      input = <select value={String(val ?? "")} onChange={(e) => set(e.target.value)}>{(f.options ?? []).map((o) => <option key={o} value={o}>{o || "(unverändert)"}</option>)}</select>;
      break;
    case "file": {
      const known = ctx.files.some((x) => x.sha256 === val);
      input = (
        <select aria-label={f.label} value={String(val ?? "")} onChange={(e) => set(e.target.value || undefined)}>
          <option value="">— Datei aus dem Repository wählen —</option>
          {!!val && !known && <option value={String(val)}>Unbekannte Datei {String(val).slice(0, 12)}…</option>}
          {ctx.files.map((x) => <option key={x.sha256} value={x.sha256}>{x.folder ? `${x.folder}/` : ""}{x.name} ({fmtSize(x.size)})</option>)}
        </select>
      );
      break;
    }
    case "list":
      input = <ListInput value={Array.isArray(val) ? (val as string[]) : []} onChange={(v) => set(v.length ? v : undefined)} />;
      break;
    default:
      input = <input value={String(val ?? "")} maxLength={f.max || undefined} onChange={(e) => set(e.target.value)} />;
  }
  return <Field label={f.label + (f.required ? " *" : "")} hint={hint}>{input}</Field>;
}

// Kommagetrennte Liste; der Text bleibt beim Tippen erhalten (auch ein abschließendes Komma).
function ListInput({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const [text, setText] = useState(value.join(", "));
  return <input value={text} placeholder="z. B. 0, 3010" onChange={(e) => { setText(e.target.value); onChange(e.target.value.split(",").map((x) => x.trim()).filter(Boolean)); }} />;
}

function tabIndent(e: KeyboardEvent<HTMLTextAreaElement>) {
  if (e.key !== "Tab" || e.shiftKey) return;
  e.preventDefault();
  const el = e.currentTarget;
  const { selectionStart: a, selectionEnd: b, value } = el;
  const next = value.slice(0, a) + "    " + value.slice(b);
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(el, next);
  el.selectionStart = el.selectionEnd = a + 4;
  el.dispatchEvent(new Event("input", { bubbles: true }));
}
