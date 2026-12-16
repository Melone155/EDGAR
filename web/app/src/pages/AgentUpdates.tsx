// Agent-Updates: signierte Agent-Versionen hochladen und stufenweise verteilen.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { UploadCloud } from "lucide-react";
import { api, get, uploadProgress, type AgentRelease, type Device } from "../api";
import { fmtSize, fmtTime, osLabel } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, ErrorBox, Field, PageHeader, Spinner } from "../ui";

const rolloutLabel = { none: "nicht verteilt", test: "Testring", all: "alle Geräte" } as const;
const rolloutTone = { none: "", test: "warn", all: "ok" } as const;

export function AgentUpdates() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["agent-releases"], queryFn: () => get<{ items: AgentRelease[]; keysConfigured: boolean }>("/api/v1/agent-releases") });
  const devices = useQuery({ queryKey: ["devices", false], queryFn: () => get<{ items: Device[] }>("/api/v1/devices").then((r) => r.items) });
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const [pct, setPct] = useState<number | null>(null);

  // Versionsstand der Geräte (zeigt, wie weit eine Verteilung ist)
  const versions = useMemo(() => {
    const m: Record<string, { total: number; test: number }> = {};
    for (const d of devices.data ?? []) {
      const v = (m[d.agentVersion] ??= { total: 0, test: 0 });
      v.total++; if (d.updateRing === "test") v.test++;
    }
    return Object.entries(m).sort((a, b) => b[1].total - a[1].total);
  }, [devices.data]);
  const testRing = (devices.data ?? []).filter((d) => d.updateRing === "test").length;

  async function upload(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const file = (form.elements.namedItem("file") as HTMLInputElement).files?.[0];
    const sig = (form.elements.namedItem("signature") as HTMLInputElement).files?.[0];
    if (!file || !sig) return;
    setError(null); setNotice(""); setPct(0);
    try {
      // Reihenfolge wichtig: Signatur vor der Datei (der Server prüft beim Einlesen)
      const r = await uploadProgress<AgentRelease>("/api/v1/agent-releases", { signature: sig }, file, setPct);
      setNotice(`Version ${r.version} (${osLabel[r.os] ?? r.os}/${r.arch}) hochgeladen und geprüft.`);
      form.reset();
      await qc.invalidateQueries({ queryKey: ["agent-releases"] });
    } catch (err) { setError(err); } finally { setPct(null); }
  }

  async function rollout(r: AgentRelease, to: AgentRelease["rollout"]) {
    if (to === "all" && !window.confirm(`Version ${r.version} an ALLE Geräte (${osLabel[r.os] ?? r.os}/${r.arch}) verteilen?`)) return;
    if (to === "test" && testRing === 0 && !window.confirm("Es ist kein Gerät im Testring. Trotzdem an den Testring freigeben?")) return;
    setError(null); setNotice("");
    try { await api("POST", `/api/v1/agent-releases/${r.id}/rollout`, { rollout: to }); setNotice(`Version ${r.version}: ${rolloutLabel[to]}.`); await qc.invalidateQueries({ queryKey: ["agent-releases"] }); } catch (err) { setError(err); }
  }
  async function remove(r: AgentRelease) {
    if (!window.confirm(`Version ${r.version} löschen?`)) return;
    try { await api("DELETE", `/api/v1/agent-releases/${r.id}`); await qc.invalidateQueries({ queryKey: ["agent-releases"] }); } catch (err) { setError(err); }
  }

  const col = createColumnHelper<AgentRelease>();
  const columns = [
    col.accessor("version", { header: "Version", enableGrouping: false, cell: (c) => <code>{c.getValue()}</code>, meta: { label: "Version", filter: "text" } }),
    col.accessor((r) => `${osLabel[r.os] ?? r.os}/${r.arch}`, { id: "platform", header: "System", meta: { label: "System", filter: "text" } }),
    col.accessor("fileName", { header: "Datei", enableGrouping: false, cell: (c) => <code>{c.getValue()}</code>, meta: { label: "Datei" } }),
    col.accessor("size", { header: "Größe", enableGrouping: false, cell: (c) => fmtSize(c.getValue()), meta: { label: "Größe (Byte)" } }),
    col.accessor("keyId", { header: "Schlüssel", cell: (c) => <code>{c.getValue()}</code>, meta: { label: "Schlüssel" } }),
    col.accessor("uploadedAt", { header: "Hochgeladen", enableGrouping: false, cell: (c) => <>{fmtTime(c.getValue())} <span className="muted">{c.row.original.uploadedBy}</span></>, meta: { label: "Hochgeladen", csv: (r) => fmtTime(r.uploadedAt) } }),
    col.accessor("rollout", {
      header: "Verteilung", filterFn: "equalsString", cell: (c) => <Badge tone={rolloutTone[c.getValue()]}>{rolloutLabel[c.getValue()]}</Badge>,
      meta: { label: "Verteilung", filter: "select", options: Object.entries(rolloutLabel).map(([value, label]) => ({ value, label })), groupLabel: (v) => rolloutLabel[v as keyof typeof rolloutLabel], csv: (r) => rolloutLabel[r.rollout] },
    }),
    col.display({
      id: "actions", header: "", enableHiding: false,
      cell: (c) => {
        const r = c.row.original;
        return (
          <span className="actions">
            {r.rollout !== "test" && <button type="button" className="secondary" onClick={() => rollout(r, "test")}>An Testring</button>}
            {r.rollout !== "all" && <button type="button" className="primary" onClick={() => rollout(r, "all")}>An alle</button>}
            {r.rollout !== "none" && <button type="button" onClick={() => rollout(r, "none")}>Stoppen</button>}
            {r.rollout === "none" && <button type="button" className="ghost" onClick={() => remove(r)}>Löschen</button>}
          </span>
        );
      },
    }),
  ];

  if (q.isLoading) return <Spinner />;
  const keys = q.data?.keysConfigured ?? false;
  return (
    <>
      <PageHeader title="Agent-Updates" subtitle="Neue Agent-Versionen signiert hochladen und stufenweise verteilen: erst Testring, dann alle" />
      <ErrorBox error={q.error ?? error} />
      {notice && <div className="notice">{notice}</div>}
      {!keys && <div className="error">Auf dem Server ist kein Update-Schlüssel hinterlegt (<code>EDGAR_UPDATE_PUBLIC_KEYS</code>). Hochladen ist erst danach möglich – siehe <code>docs/agent-updates.md</code>.</div>}
      <div className="grid-2">
        <Card title="Neue Version hochladen">
          <p className="muted small">Die Datei muss vorher offline mit <code>edgar-release sign</code> signiert werden. Der Server prüft Signatur und Prüfsumme; jeder Agent prüft beides vor der Installation noch einmal selbst.</p>
          <form onSubmit={upload}>
            <Field label="Installationsdatei (.msi, .deb, .pkg)"><input name="file" type="file" accept=".msi,.deb,.pkg" required disabled={!keys} /></Field>
            <Field label="Signatur (.sig.json)"><input name="signature" type="file" accept=".json" required disabled={!keys} /></Field>
            <button type="submit" className="primary" disabled={!keys || pct !== null}><UploadCloud size={15} /> {pct !== null ? `Wird hochgeladen … ${pct} %` : "Hochladen und prüfen"}</button>
          </form>
        </Card>
        <Card title="Versionsstand der Geräte" actions={<Link to="/geraete">Geräte</Link>}>
          {versions.length === 0 ? <p className="muted">Keine Geräte.</p> : (
            <table className="table">
              <thead><tr><th>Agent-Version</th><th>Geräte</th><th>davon Testring</th></tr></thead>
              <tbody>{versions.map(([v, n]) => <tr key={v}><td><code>{v}</code></td><td>{n.total}</td><td>{n.test}</td></tr>)}</tbody>
            </table>
          )}
          <p className="muted small">Im Testring: {testRing} Gerät(e). Geräte kommen über die Geräteliste oder die Gerätedetails in den Testring.</p>
        </Card>
      </div>
      <h2 className="section-title">Versionen</h2>
      <DataGrid id="agent-releases" data={q.data?.items ?? []} columns={columns} getRowId={(r) => r.id} csvName="agent-versionen"
        initialSort={[{ id: "uploadedAt", desc: true }]} initialHidden={["keyId", "fileName"]} empty="Noch keine Agent-Version hochgeladen." height="480px" />
    </>
  );
}
