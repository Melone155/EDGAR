// Gerätedetails, Reiter „Schwachstellen“: offene Befunde des Geräts.
import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { get, type DeviceUpdateStatus, type DeviceVuln } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Card, ErrorBox, Spinner } from "../ui";
import { ConfBadge, FixCell, SevBadge, kindLabel, sevLabel } from "./Vulns";

export function DeviceVulns({ deviceId, osFamily }: { deviceId: string; osFamily: string }) {
  // Windows: ohne erfolgreiche Update-Suche ist die Liste unvollständig
  const upd = useQuery({ queryKey: ["device-updates", deviceId], enabled: osFamily === "windows", queryFn: () => get<DeviceUpdateStatus>(`/api/v1/devices/${deviceId}/updates`) });
  const q = useQuery({ queryKey: ["device-vulns", deviceId], queryFn: () => get<{ items: DeviceVuln[] }>(`/api/v1/devices/${deviceId}/vulns`).then((r) => r.items) });
  const columns = useMemo(() => {
    const c = createColumnHelper<DeviceVuln>();
    return [
      c.accessor("vulnId", { header: "Schwachstelle", enableGrouping: false, cell: (x) => <Link to={`/schwachstellen/${encodeURIComponent(x.getValue())}`}>{x.getValue()}</Link>, meta: { label: "Schwachstelle", filter: "text" } }),
      c.accessor((v) => sevLabel[v.severity], { id: "severity", header: "Schweregrad", filterFn: "equalsString", cell: (x) => <SevBadge s={x.row.original.severity} cvss={x.row.original.cvss} />,
        meta: { label: "Schweregrad", filter: "select", options: Object.values(sevLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor("item", { header: "Betroffen", meta: { label: "Betroffen", filter: "text" } }),
      c.accessor((v) => kindLabel[v.kind] ?? v.kind, { id: "kind", header: "Art", filterFn: "equalsString", meta: { label: "Art", filter: "select", options: Object.values(kindLabel).map((v) => ({ value: v, label: v })) } }),
      c.accessor("installed", { header: "Installiert", enableGrouping: false, meta: { label: "Installierte Version" } }),
      c.accessor("confidence", { header: "Erkennung", cell: (x) => <ConfBadge c={x.getValue()} />, filterFn: "equalsString", meta: { label: "Erkennung", filter: "select", options: [{ value: "sicher", label: "sicher" }, { value: "wahrscheinlich", label: "wahrscheinlich" }] } }),
      c.accessor("fixedBy", { header: "Behoben durch", enableGrouping: false, cell: (x) => <FixCell a={x.row.original} />, meta: { label: "Behoben durch" } }),
      c.accessor("summary", { header: "Beschreibung", enableGrouping: false, cell: (x) => <span className="small" title={x.getValue()}>{x.getValue().slice(0, 100)}</span>, meta: { label: "Beschreibung", filter: "text" } }),
      c.accessor("firstSeen", { header: "Erstmals erkannt", enableGrouping: false, cell: (x) => fmtTime(x.getValue()), meta: { label: "Erstmals erkannt", csv: (v) => fmtTime(v.firstSeen) } }),
    ];
  }, []);
  if (q.isLoading) return <Spinner />;
  return (
    <Card>
      <ErrorBox error={q.error} />
      {upd.data && (upd.data.error || !upd.data.scannedAt) && <div className="notice">Die Liste ist möglicherweise unvollständig: {upd.data.error ? "Die letzte Update-Suche auf dem Gerät ist fehlgeschlagen" : "Das Gerät hat noch nicht nach Updates gesucht"}. Näheres im Reiter „Updates“.</div>}
      <DataGrid id="device-vulns" data={q.data ?? []} columns={columns} getRowId={(v) => v.vulnId + "|" + v.item} csvName="schwachstellen-geraet" height="calc(100vh - 380px)"
        empty="Keine offenen Schwachstellen bekannt (Abgleich alle 10 Minuten nach Inventar bzw. Update-Suche)." />
    </Card>
  );
}
