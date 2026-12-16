// Repository: Dateien für Aufgaben (Installationspakete, Skripte …).
import { useRef, useState, type DragEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { Download, Trash2, UploadCloud } from "lucide-react";
import { api, get, uploadProgress, type RepoFile } from "../api";
import { fmtSize, fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Card, ErrorBox, Field, PageHeader, Spinner } from "../ui";

interface Upload { name: string; pct: number; done?: boolean; error?: string }

export function Repository() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["repo"], queryFn: () => get<{ items: RepoFile[] }>("/api/v1/repo").then((r) => r.items) });
  const [folder, setFolder] = useState("");
  const [description, setDescription] = useState("");
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [over, setOver] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  async function uploadAll(list: File[]) {
    setError(null);
    const start = uploads.length;
    setUploads((u) => [...u, ...list.map((f) => ({ name: f.name, pct: 0 }))]);
    const patch = (i: number, p: Partial<Upload>) => setUploads((u) => u.map((x, j) => (j === start + i ? { ...x, ...p } : x)));
    // nacheinander, damit große Dateien die Leitung nicht gegenseitig ausbremsen
    for (const [i, f] of list.entries()) {
      try {
        await uploadProgress<RepoFile>("/api/v1/repo", { folder, description }, f, (pct) => patch(i, { pct }));
        patch(i, { pct: 100, done: true });
      } catch (e) { patch(i, { error: (e as Error).message }); }
    }
    await qc.invalidateQueries({ queryKey: ["repo"] });
  }

  async function remove(f: RepoFile) {
    if (!window.confirm(`„${f.name}“ aus dem Repository löschen?\n\nDas geht nur, wenn keine Aufgabe die Datei mehr verwendet.`)) return;
    setError(null);
    try { await api("DELETE", `/api/v1/repo/${f.sha256}`); await qc.invalidateQueries({ queryKey: ["repo"] }); } catch (e) { setError(e); }
  }

  const onDrop = (e: DragEvent) => { e.preventDefault(); setOver(false); const fs = [...e.dataTransfer.files]; if (fs.length) uploadAll(fs); };
  const col = createColumnHelper<RepoFile>();
  const columns = [
    col.accessor("folder", { header: "Ordner", meta: { label: "Ordner", filter: "text", groupLabel: (v) => String(v || "(ohne Ordner)") } }),
    col.accessor("name", { header: "Name", enableGrouping: false, cell: (c) => <strong>{c.getValue()}</strong>, meta: { label: "Name", filter: "text" } }),
    col.accessor("size", { header: "Größe", enableGrouping: false, cell: (c) => fmtSize(c.getValue()), meta: { label: "Größe (Byte)" } }),
    col.accessor("description", { header: "Beschreibung", enableGrouping: false, meta: { label: "Beschreibung", filter: "text" } }),
    col.accessor("uploadedBy", { header: "Hochgeladen von", meta: { label: "Hochgeladen von", filter: "text" } }),
    col.accessor("uploadedAt", { header: "Hochgeladen", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Hochgeladen", csv: (f) => fmtTime(f.uploadedAt) } }),
    col.accessor("sha256", { header: "SHA-256", enableGrouping: false, cell: (c) => <code title={c.getValue()}>{c.getValue().slice(0, 16)}…</code>, meta: { label: "SHA-256" } }),
    col.display({
      id: "actions", header: "", enableHiding: false,
      cell: (c) => (
        <span className="actions">
          <a className="button ghost icon" href={`/api/v1/repo/${c.row.original.sha256}/download`} title="Herunterladen"><Download size={15} /></a>
          <button type="button" className="ghost icon" title="Löschen" onClick={() => remove(c.row.original)}><Trash2 size={15} /></button>
        </span>
      ),
    }),
  ];

  return (
    <>
      <PageHeader title="Repository" subtitle="Dateien für Aufgaben. Gespeichert wird unter der Prüfsumme – gleiche Dateien liegen nur einmal vor." />
      <ErrorBox error={q.error ?? error} />
      <Card title="Dateien hochladen">
        <div className="form-grid">
          <Field label="Ordner" hint="z. B. Adobe/Reader"><input aria-label="Ordner" value={folder} onChange={(e) => setFolder(e.target.value)} /></Field>
          <Field label="Beschreibung"><input aria-label="Beschreibung" value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        </div>
        <div className={`dropzone${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={onDrop}
          onClick={() => fileRef.current?.click()} role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") fileRef.current?.click(); }}>
          <UploadCloud size={28} />
          <div><strong>Dateien hierher ziehen</strong> oder klicken zum Auswählen</div>
          <div className="muted small">bis 8 GB je Datei</div>
          <input ref={fileRef} type="file" multiple hidden aria-label="Datei wählen" onChange={(e) => { const fs = [...(e.target.files ?? [])]; e.target.value = ""; if (fs.length) uploadAll(fs); }} />
        </div>
        {uploads.length > 0 && (
          <ul className="uploads">
            {uploads.map((u, i) => (
              <li key={i}>
                <span className="grow">{u.name}</span>
                {u.error ? <span className="badge bad" title={u.error}>Fehler: {u.error}</span> : u.done ? <span className="badge ok">hochgeladen</span> : <span className="muted">{u.pct} %</span>}
                {!u.error && !u.done && <div className="meter"><span style={{ width: `${u.pct}%` }} /></div>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="repo" data={q.data ?? []} columns={columns} getRowId={(f) => f.sha256} csvName="repository"
          initialSort={[{ id: "folder", desc: false }, { id: "name", desc: false }]} initialHidden={["uploadedBy", "sha256"]} empty="Noch keine Dateien." />
      )}
    </>
  );
}
