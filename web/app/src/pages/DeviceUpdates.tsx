// Reiter "Updates" in den Gerätedetails: Ring, letzte Suche, Updates mit Zustand und Freigabe.
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { Search } from "lucide-react";
import { api, get, type DeviceUpdateItem, type DeviceUpdateStatus } from "../api";
import { ago, fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, ErrorBox, Spinner } from "../ui";
import { ClassBadge, classLabel, RingSelect, useRings, windowText } from "./Updates";

const stateLabel: Record<string, string> = { missing: "fehlt", installed: "installiert", failed: "fehlgeschlagen" };
const stateTone = { missing: "warn", installed: "ok", failed: "bad" } as const;

export function DeviceUpdates({ deviceId, online }: { deviceId: string; online: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["device-updates", deviceId], queryFn: () => get<DeviceUpdateStatus>(`/api/v1/devices/${deviceId}/updates`), refetchInterval: 20_000 });
  const rings = useRings();
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  const columns = useMemo(() => {
    const c = createColumnHelper<DeviceUpdateItem>();
    return [
      c.accessor("title", { header: "Update", enableGrouping: false, cell: (x) => <><strong>{x.getValue()}</strong>{x.row.original.kb && <span className="muted"> · {x.row.original.kb}</span>}</>, meta: { label: "Update", filter: "text" } }),
      c.accessor((u) => classLabel[u.classification] ?? u.classification, { id: "class", header: "Klassifizierung", filterFn: "equalsString", cell: (x) => <ClassBadge c={x.row.original.classification} />, meta: { label: "Klassifizierung", filter: "select", options: Object.values(classLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor((u) => stateLabel[u.state] ?? u.state, {
        id: "state", header: "Zustand", filterFn: "equalsString",
        cell: (x) => <Badge tone={stateTone[x.row.original.state]}>{x.getValue()}</Badge>,
        meta: { label: "Zustand", filter: "select", options: Object.values(stateLabel).map((v) => ({ value: v, label: v })) },
      }),
      c.accessor((u) => (u.declined ? "abgelehnt" : u.approved ? "freigegeben" : "nicht freigegeben"), {
        id: "approval", header: "Freigabe (Ring)", filterFn: "equalsString",
        cell: (x) => <Badge tone={x.getValue() === "freigegeben" ? "ok" : ""}>{x.getValue()}</Badge>,
        meta: { label: "Freigabe", filter: "select", options: ["freigegeben", "nicht freigegeben", "abgelehnt"].map((v) => ({ value: v, label: v })) },
      }),
      c.accessor("message", { header: "Meldung", enableGrouping: false, meta: { label: "Meldung" } }),
      c.accessor("changedAt", { header: "Geändert", enableGrouping: false, cell: (x) => fmtTime(x.getValue()), meta: { label: "Geändert", csv: (u) => fmtTime(u.changedAt) } }),
    ];
  }, []);

  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const st = q.data;
  const ring = rings.data?.rings.find((r) => r.id === st.ringId);
  const open = st.updates.filter((u) => u.state !== "installed" && u.approved && !u.declined).length;

  async function assign(ringId: string) {
    setError(null); setNotice("");
    try {
      await api("POST", "/api/v1/updates/assign", { deviceIds: [deviceId], ringId });
      setNotice("Update-Ring geändert – der Agent übernimmt ihn in wenigen Sekunden.");
      await qc.invalidateQueries({ queryKey: ["device-updates", deviceId] });
      await qc.invalidateQueries({ queryKey: ["patch-overview"] });
    } catch (e) { setError(e); }
  }
  async function scan() {
    setError(null); setNotice("");
    try {
      await api("POST", `/api/v1/devices/${deviceId}/updates/scan`);
      setNotice("Suche angefordert – das Ergebnis erscheint nach einigen Minuten.");
      for (const ms of [20_000, 60_000, 180_000]) setTimeout(() => qc.invalidateQueries({ queryKey: ["device-updates", deviceId] }), ms);
    } catch (e) { setError(e); }
  }

  return (
    <>
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}
      <div className="grid-2">
        <Card title="Update-Ring">
          <div className="row-inline">
            {rings.data && <RingSelect rings={rings.data.rings} value={ring && !ring.isDefault ? ring.id : ""} onChange={assign} label="Update-Ring des Geräts" />}
            <Link to="/updates?tab=ringe">Ringe verwalten</Link>
          </div>
          {ring && <p className="muted small">Wartungsfenster: {windowText(ring)} · Neustart: {ring.reboot === "auto" ? `automatisch (Ankündigung ${ring.rebootDelayMin} min)` : "nicht automatisch"}</p>}
        </Card>
        <Card title="Stand" actions={<button type="button" disabled={!online} title={online ? "" : "Gerät ist nicht verbunden"} onClick={scan}><Search size={15} /> Jetzt suchen</button>}>
          <dl className="facts">
            <div><dt>Letzte Suche</dt><dd>{st.scannedAt ? `${fmtTime(st.scannedAt)} (${ago(st.scannedAt)})` : "noch nie"}</dd></div>
            <div><dt>Quelle</dt><dd>{st.source || "–"}</dd></div>
            <div><dt>Freigegeben, offen</dt><dd>{open ? <Badge tone="warn">{open}</Badge> : <Badge tone="ok">keine</Badge>}</dd></div>
            <div><dt>Neustart</dt><dd>{st.rebootPending ? <Badge tone="warn">ausstehend</Badge> : "nicht erforderlich"}</dd></div>
            {st.error && <div><dt>Fehler der Suche</dt><dd className="small">{st.error}</dd></div>}
          </dl>
        </Card>
      </div>
      <DataGrid id="device-patches" data={st.updates} columns={columns} getRowId={(u) => u.id} csvName="geraet-updates"
        initialSort={[{ id: "state", desc: false }]} height="calc(100vh - 460px)"
        empty="Keine Updates gemeldet. Der Agent sucht kurz nach dem Start und danach alle 6 Stunden." />
    </>
  );
}
