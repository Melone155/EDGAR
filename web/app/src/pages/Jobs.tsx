// Aufträge: Liste und Details mit Live-Status je Gerät.
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { api, get, OPEN_STATES, type Execution, type JobSummary } from "../api";
import { fmtTime, statusLabel } from "../format";
import { DataGrid } from "../grid";
import { Badge, ErrorBox, PageHeader, Spinner, StatusBadge } from "../ui";

// Reihenfolge der Segmente im Fortschrittsbalken
const ORDER = ["succeeded", "ignored", "failed", "expired", "canceled", "skipped", "running", "delivered", "pending"];

export function Progress({ counts, total }: { counts: Record<string, number>; total: number }) {
  const parts = ORDER.filter((s) => counts[s]).map((s) => [s, counts[s]!] as const);
  return (
    <div className="progress" title={parts.map(([s, n]) => `${statusLabel[s] ?? s}: ${n}`).join(" · ")}>
      {parts.map(([s, n]) => <span key={s} className={`seg ${s}`} style={{ width: `${(n / Math.max(total, 1)) * 100}%` }} />)}
    </div>
  );
}

const openCount = (c: Record<string, number>) => OPEN_STATES.reduce((n, s) => n + (c[s] ?? 0), 0);
export const jobState = (j: JobSummary) => {
  const c = j.counts ?? {};
  if (openCount(c)) return "läuft";
  if (c.failed || c.expired || c.canceled) return "mit Fehlern";
  return "abgeschlossen";
};
const jobTone = { "läuft": "warn", "mit Fehlern": "bad", abgeschlossen: "ok" } as const;
const stageLabel = (s: string) => (s === "test" ? "Test" : "freigegeben");

const col = createColumnHelper<JobSummary>();
const columns = [
  col.accessor("createdAt", { header: "Angelegt", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Angelegt", csv: (j) => fmtTime(j.createdAt) } }),
  col.accessor("name", {
    header: "Aufgabe", cell: (c) => <><Link to={`/auftraege/${c.row.original.id}`}><strong>{c.getValue()}</strong></Link> <span className="muted">{c.row.original.label}</span></>,
    meta: { label: "Aufgabe", filter: "text" },
  }),
  col.accessor((j) => (j.source === "kiosk" ? "Kiosk" : j.kind === "bundle" ? "Paket" : "Aufgabe"), {
    id: "kind", header: "Art", filterFn: "equalsString", cell: (c) => (c.getValue() === "Kiosk" ? <Badge>Kiosk</Badge> : c.getValue()),
    meta: { label: "Art", filter: "select", options: ["Aufgabe", "Paket", "Kiosk"].map((v) => ({ value: v, label: v })) },
  }),
  col.accessor((j) => stageLabel(j.stage), {
    id: "stage", header: "Stufe", filterFn: "equalsString", cell: (c) => (c.getValue() === "Test" ? <Badge tone="warn">Test</Badge> : "freigegeben"),
    meta: { label: "Stufe", filter: "select", options: ["Test", "freigegeben"].map((v) => ({ value: v, label: v })) },
  }),
  col.accessor("createdBy", { header: "Von", meta: { label: "Angelegt von", filter: "text" } }),
  col.accessor("total", { header: "Geräte", enableGrouping: false, meta: { label: "Geräte" } }),
  col.accessor(jobState, {
    id: "state", header: "Stand", filterFn: "equalsString",
    cell: (c) => <div className="job-state"><Badge tone={jobTone[c.getValue() as keyof typeof jobTone]}>{c.getValue()}</Badge><Progress counts={c.row.original.counts ?? {}} total={c.row.original.total} /></div>,
    meta: { label: "Stand", filter: "select", options: Object.keys(jobTone).map((v) => ({ value: v, label: v })), csv: (j) => Object.entries(j.counts ?? {}).map(([s, n]) => `${statusLabel[s] ?? s} ${n}`).join(", ") },
  }),
];

export function Jobs() {
  const q = useQuery({
    queryKey: ["jobs"], queryFn: () => get<{ items: JobSummary[] }>("/api/v1/jobs?limit=500").then((r) => r.items), refetchOnMount: "always",
    refetchInterval: (query) => ((query.state.data ?? []).some((j) => openCount(j.counts ?? {})) ? 5000 : 30_000),
  });
  return (
    <>
      <PageHeader title="Aufträge" subtitle="Gestartete Aufgaben und Pakete mit dem Stand je Gerät (Aufbewahrung 30 Tage)"
        actions={<button type="button" onClick={() => q.refetch()} disabled={q.isFetching}><RefreshCw size={15} /> Aktualisieren</button>} />
      <ErrorBox error={q.error} />
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="jobs" data={q.data ?? []} columns={columns} getRowId={(j) => j.id} csvName="auftraege"
          initialSort={[{ id: "createdAt", desc: true }]} initialHidden={["createdBy"]}
          empty="Noch keine Aufträge. Aufgaben werden im Aufgaben-Editor über „Ausführen …“ gestartet." />
      )}
    </>
  );
}

const dur = (e: Execution) => {
  if (!e.startedAt) return "";
  const ms = (e.finishedAt ? new Date(e.finishedAt).getTime() : Date.now()) - new Date(e.startedAt).getTime();
  return ms < 60_000 ? `${Math.round(ms / 1000)} s` : `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`;
};

export function JobDetail() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const q = useQuery({
    queryKey: ["job", id], queryFn: () => get<{ items: Execution[] }>(`/api/v1/jobs/${id}`).then((r) => r.items),
    refetchInterval: (query) => ((query.state.data ?? []).some((e) => OPEN_STATES.includes(e.status)) ? 3000 : false),
  });
  const items = useMemo(() => q.data ?? [], [q.data]);
  const counts = useMemo(() => items.reduce<Record<string, number>>((m, e) => ({ ...m, [e.status]: (m[e.status] ?? 0) + 1 }), {}), [items]);

  async function cancel(list: Execution[], clear?: () => void) {
    const open = list.filter((e) => OPEN_STATES.includes(e.status));
    if (!open.length || !window.confirm(`${open.length} Ausführung(en) abbrechen?\n\nLaufende Ausführungen werden auf dem Gerät beendet, wartende nicht mehr zugestellt.`)) return;
    setError(null); setNotice("");
    const res = await Promise.allSettled(open.map((e) => api("POST", `/api/v1/executions/${e.id}/cancel`)));
    const failed = res.map((r, i) => (r.status === "rejected" ? `${open[i]?.hostname}: ${(r.reason as Error).message}` : "")).filter(Boolean);
    setNotice(`Abbruch angefordert: ${open.length - failed.length} von ${open.length}.`);
    if (failed.length) setError(new Error(failed.join("\n")));
    clear?.();
    await qc.invalidateQueries({ queryKey: ["job", id] });
    await qc.invalidateQueries({ queryKey: ["jobs"] });
  }

  const columns = useMemo(() => {
    const c = createColumnHelper<Execution>();
    return [
      c.accessor("hostname", { header: "Gerät", enableGrouping: false, cell: (x) => <Link to={`/geraete/${x.row.original.deviceId}`}>{x.getValue()}</Link>, meta: { label: "Gerät", filter: "text" } }),
      c.accessor("status", {
        header: "Status", filterFn: "equalsString", cell: (x) => <Link to={`/ausfuehrungen/${x.row.original.id}`} title="Protokoll öffnen"><StatusBadge status={x.getValue()} /></Link>,
        meta: { label: "Status", filter: "select", options: ORDER.map((s) => ({ value: s, label: statusLabel[s] ?? s })), groupLabel: (v) => statusLabel[String(v)] ?? String(v), csv: (e) => statusLabel[e.status] ?? e.status },
      }),
      c.accessor("message", { header: "Meldung", enableGrouping: false, meta: { label: "Meldung", filter: "text" } }),
      c.accessor((e) => e.deliveredAt ?? "", { id: "delivered", header: "Zugestellt", enableGrouping: false, cell: (x) => fmtTime(x.row.original.deliveredAt), meta: { label: "Zugestellt", csv: (e) => fmtTime(e.deliveredAt) } }),
      c.accessor((e) => e.startedAt ?? "", { id: "started", header: "Gestartet", enableGrouping: false, cell: (x) => fmtTime(x.row.original.startedAt), meta: { label: "Gestartet", csv: (e) => fmtTime(e.startedAt) } }),
      c.accessor((e) => e.finishedAt ?? "", { id: "finished", header: "Beendet", enableGrouping: false, cell: (x) => fmtTime(x.row.original.finishedAt), meta: { label: "Beendet", csv: (e) => fmtTime(e.finishedAt) } }),
      c.accessor(dur, { id: "duration", header: "Dauer", enableGrouping: false, enableSorting: false, meta: { label: "Dauer" } }),
      c.display({
        id: "actions", header: "", enableHiding: false,
        cell: (x) => (
          <span className="actions">
            <Link className="button ghost" to={`/ausfuehrungen/${x.row.original.id}`}>Protokoll</Link>
            {OPEN_STATES.includes(x.row.original.status) && <button type="button" className="ghost" onClick={() => cancel([x.row.original])}>Abbrechen</button>}
          </span>
        ),
      }),
    ];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  if (q.isLoading) return <Spinner />;
  const first = items[0];
  const open = items.filter((e) => OPEN_STATES.includes(e.status)).length;
  return (
    <>
      <Link to="/auftraege" className="back"><ArrowLeft size={15} /> Aufträge</Link>
      <PageHeader title={first ? <>{first.taskName} <span className="muted">{first.label}</span></> : "Auftrag"}
        subtitle={first ? <>angelegt {fmtTime(first.createdAt)} · gültig bis {fmtTime(first.expiresAt)} · {items.length} Gerät(e){open ? <> · <span className="live">aktualisiert sich live</span></> : ""}</> : undefined}
        actions={open > 0 && <button type="button" className="danger" onClick={() => cancel(items)}>Alle offenen abbrechen</button>} />
      <ErrorBox error={q.error ?? error} />
      {notice && <div className="notice">{notice}</div>}
      {items.length > 0 && (
        <div className="job-summary card">
          <Progress counts={counts} total={items.length} />
          <div className="badges">{ORDER.filter((s) => counts[s]).map((s) => <span key={s}><StatusBadge status={s} /> {counts[s]}</span>)}</div>
        </div>
      )}
      <DataGrid id="job-executions" data={items} columns={columns} getRowId={(e) => e.id} selectable csvName={`auftrag-${id.slice(0, 8)}`}
        initialSort={[{ id: "hostname", desc: false }]} initialHidden={["delivered"]} empty="Dieser Auftrag hat keine Ausführungen."
        toolbar={(sel, clear) => <button type="button" className="danger" disabled={!sel.some((e) => OPEN_STATES.includes(e.status))} onClick={() => cancel(sel, clear)}>Auswahl abbrechen</button>} />
    </>
  );
}
