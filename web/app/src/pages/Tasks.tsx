import { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { Plus, Upload } from "lucide-react";
import { api, get, type Task } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, ErrorBox, PageHeader, Spinner, platformLabel } from "../ui";

export function VersionBadges({ t }: { t: Pick<Task, "draft" | "test" | "released"> }) {
  return (
    <span className="badges">
      {t.released > 0 && <Badge tone="ok">v{t.released} freigegeben</Badge>}
      {t.test > 0 && <Badge tone="warn">v{t.test} Test</Badge>}
      {t.draft > 0 && <Badge>v{t.draft} Entwurf</Badge>}
    </span>
  );
}

const stage = (t: Task) => (t.released ? "freigegeben" : t.test ? "im Test" : "nur Entwurf");
const col = createColumnHelper<Task>();
const columns = [
  col.accessor("folder", { header: "Ordner", meta: { label: "Ordner", filter: "text", groupLabel: (v) => String(v || "(ohne Ordner)") } }),
  col.accessor("name", {
    header: "Name", enableGrouping: false,
    cell: (c) => <><Link to={`/aufgaben/${c.row.original.id}`}><strong>{c.getValue()}</strong></Link>{c.row.original.description && <div className="muted small cell-sub">{c.row.original.description}</div>}</>,
    meta: { label: "Name", filter: "text" },
  }),
  col.accessor((t) => t.platforms.map((p) => platformLabel[p]).join(", "), { id: "platforms", header: "Plattformen", meta: { label: "Plattformen", filter: "text" } }),
  col.accessor(stage, {
    id: "stage", header: "Versionen", cell: (c) => <VersionBadges t={c.row.original} />, filterFn: "equalsString",
    meta: { label: "Stand", filter: "select", options: ["freigegeben", "im Test", "nur Entwurf"].map((v) => ({ value: v, label: v })), csv: (t) => `freigegeben ${t.released || "-"} / Test ${t.test || "-"} / Entwurf ${t.draft || "-"}` },
  }),
  col.accessor("createdBy", { header: "Angelegt von", meta: { label: "Angelegt von", filter: "text" } }),
  col.accessor("createdAt", { header: "Angelegt", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Angelegt", csv: (t) => fmtTime(t.createdAt) } }),
];

export function Tasks() {
  const navigate = useNavigate();
  const q = useQuery({ queryKey: ["tasks"], queryFn: () => get<{ items: Task[] }>("/api/v1/tasks").then((r) => r.items) });
  const fileRef = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<unknown>(null);

  async function importFile(f: File) {
    setError(null);
    try {
      const data = JSON.parse(await f.text());
      const t = await api<Task>("POST", "/api/v1/tasks/import", data);
      navigate(`/aufgaben/${t.id}`);
    } catch (e) { setError(e instanceof SyntaxError ? new Error("Die Datei ist kein gültiger Aufgaben-Export (JSON).") : e); }
  }

  return (
    <>
      <PageHeader title="Aufgaben" subtitle="Abläufe für die Softwareverteilung: Entwurf → Test → Freigabe"
        actions={<>
          <input ref={fileRef} type="file" accept=".json,application/json" hidden aria-label="Aufgabe importieren"
            onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) importFile(f); }} />
          <button type="button" onClick={() => fileRef.current?.click()}><Upload size={15} /> Importieren</button>
          <Link className="button primary" to="/aufgaben/neu"><Plus size={15} /> Neue Aufgabe</Link>
        </>} />
      <ErrorBox error={q.error ?? error} />
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="tasks" data={q.data ?? []} columns={columns} getRowId={(t) => t.id} csvName="aufgaben"
          initialSort={[{ id: "folder", desc: false }, { id: "name", desc: false }]} initialHidden={["createdBy", "createdAt"]}
          empty={<>Noch keine Aufgaben. <Link to="/aufgaben/neu">Erste Aufgabe anlegen</Link></>} />
      )}
    </>
  );
}
