import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { RefreshCw } from "lucide-react";
import { api, get, type Device } from "../api";
import { ago, fmtTime, osLabel } from "../format";
import { DataGrid } from "../grid";
import { RingSelect, useRings } from "./Updates";
import { Badge, ErrorBox, PageHeader, Spinner } from "../ui";

export const deviceState = (d: Device) => (d.revokedAt ? (d.blocked ? "gesperrt" : "ersetzt") : d.mode === "ssh" ? "agentlos" : d.online ? "online" : "offline");
const stateTone = { online: "ok", offline: "", gesperrt: "bad", ersetzt: "", agentlos: "" } as const;
export const DeviceState = ({ d }: { d: Device }) => <Badge tone={stateTone[deviceState(d)]}>{deviceState(d)}</Badge>;
const ringLabel = (r: string) => (r === "test" ? "Testring" : "Standard");

const col = createColumnHelper<Device>();
const columns = [
  col.accessor(deviceState, {
    id: "state", header: "Status", cell: (c) => <DeviceState d={c.row.original} />, filterFn: "equalsString",
    meta: { label: "Status", filter: "select", options: ["online", "offline", "agentlos", "gesperrt", "ersetzt"].map((v) => ({ value: v, label: v })), width: 110 },
  }),
  col.accessor("hostname", {
    header: "Gerät", enableGrouping: false, cell: (c) => <Link to={`/geraete/${c.row.original.id}`}>{c.getValue()}</Link>,
    meta: { label: "Gerät", filter: "text" },
  }),
  col.accessor("osFamily", {
    header: "Plattform", cell: (c) => osLabel[c.getValue()] ?? c.getValue(), filterFn: "equalsString",
    meta: { label: "Plattform", filter: "select", options: Object.entries(osLabel).map(([value, label]) => ({ value, label })), groupLabel: (v) => osLabel[String(v)] ?? String(v), csv: (d) => osLabel[d.osFamily] ?? d.osFamily },
  }),
  col.accessor("osName", { header: "Betriebssystem", meta: { label: "Betriebssystem", filter: "text" } }),
  col.accessor("osVersion", { header: "Version", meta: { label: "Version", filter: "text" } }),
  col.accessor("arch", { header: "Architektur", meta: { label: "Architektur", filter: "text" } }),
  col.accessor((d) => (d.mode === "ssh" ? "agentlos (SSH)" : d.agentVersion), { id: "agentVersion", header: "Agent", meta: { label: "Agent-Version", filter: "text" } }),
  col.accessor("updateRing", {
    header: "Agent-Ring", cell: (c) => (c.getValue() === "test" ? <Badge tone="warn">Testring</Badge> : "Standard"), filterFn: "equalsString",
    meta: { label: "Agent-Ring", filter: "select", options: [{ value: "standard", label: "Standard" }, { value: "test", label: "Testring" }], groupLabel: (v) => ringLabel(String(v)), csv: (d) => ringLabel(d.updateRing) },
  }),
  col.accessor((d) => d.patchRing ?? "", { id: "patchRing", header: "Patch-Ring", meta: { label: "Patch-Ring (Updates)", filter: "text" } }),
  col.accessor("lastIp", { header: "Letzte IP", enableGrouping: false, meta: { label: "Letzte IP", filter: "text" } }),
  col.accessor((d) => d.lastSeenAt ?? "", {
    id: "lastSeen", header: "Zuletzt gesehen", enableGrouping: false, cell: (c) => <span title={fmtTime(c.row.original.lastSeenAt)}>{c.row.original.online ? "jetzt" : ago(c.row.original.lastSeenAt)}</span>,
    meta: { label: "Zuletzt gesehen", csv: (d) => fmtTime(d.lastSeenAt) },
  }),
  col.accessor("enrolledAt", { header: "Registriert", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Registriert", csv: (d) => fmtTime(d.enrolledAt) } }),
];

export function Devices() {
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState<unknown>(null);
  const rings = useRings();
  const [patchRing, setPatchRing] = useState("");
  const q = useQuery({ queryKey: ["devices", all], queryFn: () => get<{ items: Device[] }>(`/api/v1/devices${all ? "?all=1" : ""}`).then((r) => r.items), refetchInterval: 30_000 });
  const data = useMemo(() => q.data ?? [], [q.data]);

  async function bulk(label: string, list: Device[], fn: (d: Device) => Promise<unknown>, clear: () => void) {
    setBusy(label); setNotice(""); setError(null);
    const results = await Promise.allSettled(list.map(fn));
    const failed = results.map((r, i) => (r.status === "rejected" ? `${list[i]?.hostname}: ${(r.reason as Error).message}` : "")).filter(Boolean);
    setBusy("");
    setNotice(`${label}: ${list.length - failed.length} von ${list.length} erfolgreich.`);
    if (failed.length) setError(new Error(failed.join("\n")));
    clear();
    await qc.invalidateQueries({ queryKey: ["devices"] });
  }

  async function bulkAssign(list: Device[], clear: () => void) {
    setBusy("Patch-Ring"); setNotice(""); setError(null);
    try {
      const r = await api<{ changed: number }>("POST", "/api/v1/updates/assign", { deviceIds: list.map((d) => d.id), ringId: patchRing });
      setNotice(`Patch-Ring für ${r.changed} Gerät(e) gesetzt.`);
      clear();
      await qc.invalidateQueries({ queryKey: ["devices"] });
      await qc.invalidateQueries({ queryKey: ["patch-overview"] });
    } catch (e) { setError(e); } finally { setBusy(""); }
  }

  return (
    <>
      <PageHeader title="Geräte" subtitle="Alle Geräte – mit Agent und agentlos (SSH)"
        actions={<>
          <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> gesperrte und ersetzte anzeigen</label>
          <button type="button" onClick={() => q.refetch()} disabled={q.isFetching}><RefreshCw size={15} /> Aktualisieren</button>
          <Link className="button" to="/agentlos">Agentloses Linux-Gerät</Link>
          <Link className="button primary" to="/registrierung">Gerät hinzufügen</Link>
        </>} />
      <ErrorBox error={q.error ?? error} />
      {notice && <div className="notice">{notice}</div>}
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="devices" data={data} columns={columns} getRowId={(d) => d.id} selectable csvName="geraete"
          initialSort={[{ id: "hostname", desc: false }]} initialHidden={["arch", "enrolledAt"]}
          empty={<>Noch keine Geräte. <Link to="/registrierung">Agent herunterladen</Link></>}
          toolbar={(sel, clear) => {
            const active = sel.filter((d) => !d.revokedAt);
            return <>
              <button type="button" disabled={!!busy} onClick={() => bulk("Inventar angefordert", active.filter((d) => d.online || d.mode === "ssh"), (d) => api("POST", `/api/v1/devices/${d.id}/inventory`), clear)}>Inventar anfordern</button>
              <button type="button" disabled={!!busy} onClick={() => bulk("In den Testring", active, (d) => api("POST", `/api/v1/devices/${d.id}/update-ring`, { ring: "test" }), clear)}>In den Testring</button>
              <button type="button" disabled={!!busy} onClick={() => bulk("In den Standardring", active, (d) => api("POST", `/api/v1/devices/${d.id}/update-ring`, { ring: "standard" }), clear)}>In den Standardring</button>
              {rings.data && <>
                <RingSelect rings={rings.data.rings} value={patchRing} onChange={setPatchRing} label="Patch-Ring für die Auswahl" />
                <button type="button" disabled={!!busy} onClick={async () => { await bulkAssign(active, clear); }}>Patch-Ring zuweisen</button>
              </>}
              {busy && <span className="muted">{busy} …</span>}
            </>;
          }} />
      )}
    </>
  );
}
