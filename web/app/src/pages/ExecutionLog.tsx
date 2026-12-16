// Protokoll einer Ausführung als Baum entlang der Schritte, live solange sie läuft.
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, CheckCircle2, ChevronDown, ChevronRight, CircleDashed, CircleSlash, Download, Loader2, XCircle } from "lucide-react";
import { api, get, OPEN_STATES, type ExecutionDetail, type LogEntry, type Step } from "../api";
import { fmtTime, statusLabel } from "../format";
import { Card, ErrorBox, PageHeader, Spinner, StatusBadge } from "../ui";

interface StepLog { start?: LogEntry; end?: LogEntry; entries: LogEntry[] }

// Einträge den Schritten zuordnen. Ausgaben tragen keine Schritt-ID, sie
// gehören zum zuletzt begonnenen, noch nicht beendeten Schritt.
function attribute(logs: LogEntry[]) {
  const by: Record<string, StepLog> = {};
  const general: LogEntry[] = [];
  const stack: string[] = [];
  const get = (id: string) => (by[id] ??= { entries: [] });
  for (const l of [...logs].sort((a, b) => a.seq - b.seq)) {
    if (l.kind === "step.start" && l.stepId) { get(l.stepId).start = l; stack.push(l.stepId); continue; }
    if (l.kind === "step.end" && l.stepId) {
      get(l.stepId).end = l;
      const i = stack.lastIndexOf(l.stepId);
      if (i >= 0) stack.splice(i);
      continue;
    }
    const owner = l.stepId || stack.at(-1);
    if (owner) get(owner).entries.push(l); else general.push(l);
  }
  return { by, general };
}

const durOf = (l?: LogEntry) => {
  const ms = (l?.data as { dauerMs?: number } | undefined)?.dauerMs;
  return ms == null ? "" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
};

function StatusIcon({ log, running }: { log: StepLog | undefined; running: boolean }) {
  const s = log?.end?.status;
  // Schritte melden "ok", die Ausführung insgesamt "succeeded"
  if (s === "ok" || s === "succeeded") return <CheckCircle2 size={17} className="ico ok" aria-label="erfolgreich" />;
  if (s === "failed") return <XCircle size={17} className="ico bad" aria-label="fehlgeschlagen" />;
  if (s === "ignored") return <XCircle size={17} className="ico warn" aria-label="Fehler ignoriert" />;
  if (s === "skipped" || s === "canceled") return <CircleSlash size={17} className="ico muted" aria-label={statusLabel[s]} />;
  if (log?.start && running) return <Loader2 size={17} className="ico warn spin" aria-label="läuft" />;
  return <CircleDashed size={17} className="ico muted" aria-label="nicht ausgeführt" />;
}

function Entry({ l }: { l: LogEntry }) {
  if (l.kind === "output") return <pre className="log-output">{l.message}</pre>;
  const vars = l.kind === "var" ? (l.data as { name?: string; value?: string } | undefined) : undefined;
  return (
    <div className={`log-line ${l.kind}`}>
      <span className="log-time">{new Date(l.ts).toLocaleTimeString("de-DE")}</span>
      <span className="log-kind">{l.kind === "error" ? "Fehler" : l.kind === "var" ? "Variable" : "Info"}</span>
      <span>{vars?.name ? <><code>{vars.name}</code> = <code>{vars.value}</code></> : l.message}</span>
    </div>
  );
}

function Tree({ list, by, running, open, toggle }: { list: Step[]; by: Record<string, StepLog>; running: boolean; open: Set<string>; toggle: (id: string) => void }) {
  return (
    <ol className="logtree">
      {list.map((s) => {
        const log = by[s.id];
        const label = log?.start?.message || (s.description ? `${s.type}: ${s.description}` : s.type);
        const failed = log?.end?.status === "failed";
        const hasKids = !!(s.then?.length || s.else?.length);
        const hasBody = hasKids || !!log?.entries.length || !!log?.end?.message;
        const isOpen = open.has(s.id) !== failed; // fehlgeschlagene Schritte sind standardmäßig offen
        const isGroup = s.type === "group";
        return (
          <li key={s.id} className={`log-step ${log?.end?.status ?? (log?.start ? "running" : "none")}${isGroup ? " group" : ""}`}>
            <div className="log-head">
              {hasBody ? (
                <button type="button" className="ghost icon" aria-expanded={isOpen} onClick={() => toggle(s.id)}>{isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</button>
              ) : <span className="icon-spacer" />}
              <StatusIcon log={log} running={running} />
              <strong>{isGroup ? `Aufgabe: ${(s.params as { taskName?: string })?.taskName ?? label}` : label}</strong>
              {log?.end?.message && <span className="muted log-msg">{log.end.message}</span>}
              <span className="grow" />
              <span className="muted small">{durOf(log?.end)}</span>
            </div>
            {isOpen && hasBody && (
              <div className="log-body">
                {log?.entries.map((l) => <Entry key={l.seq} l={l} />)}
                {hasKids && (isGroup || s.type !== "if"
                  ? <Tree list={s.then ?? []} by={by} running={running} open={open} toggle={toggle} />
                  : <>
                    <div className="branch-title">dann</div>
                    {s.then?.length ? <Tree list={s.then} by={by} running={running} open={open} toggle={toggle} /> : <div className="muted small">–</div>}
                    <div className="branch-title">sonst</div>
                    {s.else?.length ? <Tree list={s.else} by={by} running={running} open={open} toggle={toggle} /> : <div className="muted small">–</div>}
                  </>)}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

function asText(d: ExecutionDetail) {
  const e = d.execution;
  const head = [`Gerät: ${e.hostname}`, `Aufgabe: ${e.taskName} ${e.label}`, `Status: ${statusLabel[e.status] ?? e.status}`, `Meldung: ${e.message}`,
    `Angelegt: ${fmtTime(e.createdAt)}`, `Gestartet: ${fmtTime(e.startedAt)}`, `Beendet: ${fmtTime(e.finishedAt)}`, ""];
  const lines = d.logs.map((l) => `${new Date(l.ts).toISOString()}  ${l.stepId.padEnd(10)} ${l.kind.padEnd(10)} ${(l.status || "").padEnd(10)} ${l.message}`);
  return head.concat(lines).join("\r\n");
}

export function ExecutionLog() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [error, setError] = useState<unknown>(null);
  const q = useQuery({
    queryKey: ["execution", id], queryFn: () => get<ExecutionDetail>(`/api/v1/executions/${id}`),
    refetchInterval: (query) => (query.state.data && OPEN_STATES.includes(query.state.data.execution.status) ? 2000 : false),
  });
  const att = useMemo(() => attribute(q.data?.logs ?? []), [q.data]);
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error ?? "Ausführung nicht gefunden"} />;
  const { execution: e, steps } = q.data;
  const running = OPEN_STATES.includes(e.status);
  const toggle = (sid: string) => setOpen((o) => { const n = new Set(o); if (n.has(sid)) n.delete(sid); else n.add(sid); return n; });

  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob(["﻿" + asText(q.data!)], { type: "text/plain;charset=utf-8" }));
    a.download = `protokoll-${e.hostname}-${id.slice(0, 8)}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  async function cancel() {
    if (!window.confirm("Ausführung abbrechen?")) return;
    try { await api("POST", `/api/v1/executions/${id}/cancel`); await qc.invalidateQueries({ queryKey: ["execution", id] }); } catch (err) { setError(err); }
  }

  const timeline: [string, string | null][] = [["Angelegt", e.createdAt], ["Zugestellt", e.deliveredAt], ["Gestartet", e.startedAt], ["Beendet", e.finishedAt]];
  return (
    <>
      <Link to={`/auftraege/${e.jobId}`} className="back"><ArrowLeft size={15} /> Auftrag</Link>
      <PageHeader title={<>{e.taskName} <span className="muted">auf</span> {e.hostname}</>}
        subtitle={<><StatusBadge status={e.status} /> {e.message}{running && <> · <span className="live">aktualisiert sich live</span></>}</>}
        actions={<>
          <button type="button" onClick={download}><Download size={15} /> Als Text</button>
          {running && <button type="button" className="danger" onClick={cancel}>Abbrechen</button>}
        </>} />
      <ErrorBox error={error} />
      <div className="timeline card">
        {timeline.map(([label, t]) => (
          <div key={label} className={`tl-item${t ? " done" : ""}`}><span className="tl-dot" /><div><div className="muted small">{label}</div><div>{t ? fmtTime(t) : "–"}</div></div></div>
        ))}
        <div className="tl-item"><span className="tl-dot" /><div><div className="muted small">Gültig bis</div><div>{fmtTime(e.expiresAt)}</div></div></div>
      </div>
      <Card title="Ablauf" actions={<>
        <button type="button" className="ghost" onClick={() => setOpen(new Set(Object.keys(att.by).filter((k) => att.by[k]?.end?.status !== "failed")))}>alle aufklappen</button>
        <button type="button" className="ghost" onClick={() => setOpen(new Set(Object.keys(att.by).filter((k) => att.by[k]?.end?.status === "failed")))}>alle zuklappen</button>
      </>}>
        {steps.length ? <Tree list={steps} by={att.by} running={running} open={open} toggle={toggle} /> : <p className="muted">Keine Schritte übermittelt.</p>}
      </Card>
      {att.general.length > 0 && (
        <Card title="Allgemein">
          {att.general.map((l) => <Entry key={l.seq} l={l} />)}
        </Card>
      )}
    </>
  );
}
