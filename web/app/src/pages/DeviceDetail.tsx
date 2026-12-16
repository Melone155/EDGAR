import { useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { api, get, type App, type DeviceDetail as Detail, type Execution, type Inventory } from "../api";
import { ago, fmtTime, osLabel } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, Empty, ErrorBox, PageHeader, Spinner, StatusBadge } from "../ui";
import { DeviceState } from "./Devices";
import { DeviceUpdates } from "./DeviceUpdates";
import { DeviceVulns } from "./DeviceVulns";
import { DeviceSecurity } from "./DeviceSecurity";
import { ReinstallButton } from "./Deployment";

type Tab = "uebersicht" | "hardware" | "software" | "updates" | "schwachstellen" | "sicherheit" | "hotfixes" | "dienste" | "netzwerk" | "ausfuehrungen";

export function DeviceDetail() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "uebersicht";
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const q = useQuery({ queryKey: ["device", id], queryFn: () => get<Detail>(`/api/v1/devices/${id}`), refetchInterval: 30_000 });
  const ex = useQuery({ queryKey: ["device-executions", id], queryFn: () => get<{ items: Execution[] }>(`/api/v1/devices/${id}/executions`).then((r) => r.items), refetchInterval: 15_000 });

  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error ?? "Gerät nicht gefunden"} />;
  const { device: d, inventory: inv, inventoryAt } = q.data;

  async function act(fn: () => Promise<unknown>, msg: string, refetchLater = false) {
    setError(null); setNotice("");
    try {
      await fn();
      setNotice(msg);
      await qc.invalidateQueries({ queryKey: ["device", id] });
      await qc.invalidateQueries({ queryKey: ["devices"] });
      if (refetchLater) for (const ms of [3000, 8000, 15000]) setTimeout(() => qc.invalidateQueries({ queryKey: ["device", id] }), ms);
    } catch (e) { setError(e); }
  }

  const tabs: [Tab, string, number?][] = [
    ["uebersicht", "Übersicht"], ["hardware", "Hardware"], ["software", "Software", inv?.software?.length ?? 0],
    ["updates", "Updates"], ["schwachstellen", "Schwachstellen"], ["sicherheit", "Sicherheit"], ["hotfixes", "Hotfixes", inv?.hotfixes?.length ?? 0], ["dienste", "Dienste", inv?.services?.length ?? 0],
    ["netzwerk", "Netzwerk"], ["ausfuehrungen", "Ausführungen", ex.data?.length ?? 0],
  ];
  if (d.osFamily !== "windows") tabs.splice(6, 1); // Hotfixes nur Windows
  if (d.osFamily === "darwin") tabs.splice(3, 1); // Update-Management für macOS zurückgestellt

  return (
    <>
      <Link to="/geraete" className="back"><ArrowLeft size={15} /> Geräte</Link>
      <PageHeader title={d.hostname}
        subtitle={<><DeviceState d={d} /> {d.osName} {d.osVersion} · {d.mode === "ssh" ? <Link to="/agentlos">agentlos (SSH)</Link> : <>Agent {d.agentVersion}</>} · {d.online ? "verbunden" : `zuletzt gesehen ${ago(d.lastSeenAt)}`}</>}
        actions={!d.revokedAt && <>
          <button type="button" disabled={!d.online && d.mode !== "ssh"} title={d.online || d.mode === "ssh" ? "" : "Gerät ist nicht verbunden"} onClick={() => act(() => api("POST", `/api/v1/devices/${id}/inventory`), d.mode === "ssh" ? "Inventar angefordert – der Server holt es innerhalb einer Minute per SSH." : "Inventar angefordert – es erscheint in wenigen Sekunden.", true)}><RefreshCw size={15} /> Inventar anfordern</button>
          <button type="button" onClick={() => act(() => api("POST", `/api/v1/devices/${id}/update-ring`, { ring: d.updateRing === "test" ? "standard" : "test" }), "Update-Ring geändert.")}>
            {d.updateRing === "test" ? "In den Standardring" : "In den Testring"}
          </button>
          <ReinstallButton deviceId={id} />
          <button type="button" className="danger" onClick={() => {
            if (window.confirm(`Gerät „${d.hostname}“ sperren?\n\nDas Zertifikat wird ungültig, der Agent kann sich nicht mehr verbinden. Für eine erneute Aufnahme ist eine neue Registrierung nötig.`))
              act(() => api("POST", `/api/v1/devices/${id}/revoke`), "Gerät gesperrt.");
          }}>Sperren</button>
        </>} />
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}

      <nav className="tabs" role="tablist">
        {tabs.map(([key, label, n]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "uebersicht" ? {} : { tab: key }, { replace: true })}>
            {label}{n !== undefined && <span className="tab-count">{n}</span>}
          </button>
        ))}
      </nav>

      {tab === "updates" && <DeviceUpdates deviceId={id} online={d.online || d.mode === "ssh"} />}
      {tab === "schwachstellen" && <DeviceVulns deviceId={id} />}
      {tab === "sicherheit" && <DeviceSecurity deviceId={id} osFamily={d.osFamily} online={d.online} />}
      {tab === "updates" || tab === "schwachstellen" || tab === "sicherheit" ? null : tab !== "ausfuehrungen" && !inv ? <Card><Empty>Noch kein Inventar übermittelt.</Empty></Card> : (
        <>
          {tab === "uebersicht" && <Overview d={q.data} />}
          {tab === "hardware" && <Hardware inv={inv!} />}
          {tab === "software" && <Software list={inv!.software ?? []} />}
          {tab === "hotfixes" && <Hotfixes inv={inv!} />}
          {tab === "dienste" && <Services inv={inv!} />}
          {tab === "netzwerk" && <Network inv={inv!} />}
          {tab === "ausfuehrungen" && (ex.isLoading ? <Spinner /> : <Executions list={ex.data ?? []} />)}
        </>
      )}
      {inv && tab !== "ausfuehrungen" && tab !== "updates" && tab !== "schwachstellen" && tab !== "sicherheit" && <p className="muted small">Inventar vom {fmtTime(inv.collected || inventoryAt)}{inv.errors?.length ? ` · ${inv.errors.length} Bereiche nicht vollständig erfasst` : ""}</p>}
    </>
  );
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="facts">{rows.filter(([, v]) => v !== "" && v != null && v !== false).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
}

const gb = (mb?: number) => (mb ? `${(mb / 1024).toFixed(mb >= 10240 ? 0 : 1)} GB` : "");

function Overview({ d: { device: d, inventory: inv } }: { d: Detail }) {
  const c = inv?.computer, os = inv?.os;
  return (
    <div className="grid-2">
      <Card title="Gerät">
        <Facts rows={[
          ["Hersteller", c?.manufacturer], ["Modell", c?.model], ["Seriennummer", c?.serialNumber],
          ["Virtualisierung", c?.virtualization], ["Domäne", c ? (c.partOfDomain ? c.domain : `${c.domain || "–"} (Arbeitsgruppe)`) : ""],
          ["Angemeldeter Benutzer", c?.loggedOnUser || "niemand"], ["Arbeitsspeicher", gb(c?.totalMemoryMb)],
          ["Prozessor", inv?.cpus?.[0] ? `${inv.cpus[0].name} (${inv.cpus[0].cores} Kerne / ${inv.cpus[0].logicalCores} Threads)` : ""],
          ["TPM", inv?.tpm ? (inv.tpm.present ? `${inv.tpm.specVersion || "vorhanden"}${inv.tpm.enabled ? "" : ", deaktiviert"}` : "nicht vorhanden") : ""],
        ]} />
      </Card>
      <Card title="Betriebssystem und Agent">
        <Facts rows={[
          ["Betriebssystem", os?.name || d.osName], ["Version", [os?.displayVersion, os?.version || d.osVersion].filter(Boolean).join(" · ")],
          ["Build", os?.build], ["Architektur", os?.architecture || d.arch], ["Installiert am", os?.installDate ? fmtTime(os.installDate) : ""],
          ["Letzter Start", os?.lastBoot ? `${fmtTime(os.lastBoot)} (${ago(os.lastBoot)})` : ""], ["Zeitzone", c?.timeZone],
          ["Plattform", osLabel[d.osFamily]], ["Agent-Version", d.mode === "ssh" ? "agentlos (SSH)" : d.agentVersion],
          ["Update-Ring", d.updateRing === "test" ? <Badge tone="warn">Testring</Badge> : "Standard"],
          ["Registriert", fmtTime(d.enrolledAt)], ["Letzte IP", d.lastIp], ["Gesperrt", d.revokedAt ? fmtTime(d.revokedAt) : ""],
        ]} />
      </Card>
      {(inv?.volumes?.length ?? 0) > 0 && (
        <Card title="Laufwerke">
          {inv!.volumes!.map((v) => {
            const used = v.sizeGb ? Math.round(((v.sizeGb - v.freeGb) / v.sizeGb) * 100) : 0;
            return (
              <div key={v.mount} className="volume">
                <div><strong>{v.mount}</strong> <span className="muted">{v.label} {v.fileSystem}</span><span className="grow" />{v.freeGb} GB frei von {v.sizeGb} GB</div>
                <div className="meter"><span className={used > 90 ? "bad" : used > 80 ? "warn" : ""} style={{ width: `${used}%` }} /></div>
              </div>
            );
          })}
        </Card>
      )}
      {(inv?.errors?.length ?? 0) > 0 && (
        <Card title="Hinweise der Inventarisierung">
          <ul className="small muted">{inv!.errors!.map((e) => <li key={e}>{e}</li>)}</ul>
        </Card>
      )}
    </div>
  );
}

function SimpleTable({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  if (!rows.length) return <Empty>Keine Angaben.</Empty>;
  return (
    <table className="table">
      <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
    </table>
  );
}

function Hardware({ inv }: { inv: Inventory }) {
  const c = inv.computer;
  return (
    <>
      <Card title="System">
        <Facts rows={[["Hersteller", c?.manufacturer], ["Modell", c?.model], ["Mainboard", c?.mainboard], ["UUID", c?.uuid],
          ["BIOS", [c?.biosVendor, c?.biosVersion, c?.biosDate].filter(Boolean).join(" · ")]]} />
      </Card>
      <Card title="Prozessoren"><SimpleTable head={["Name", "Kerne", "Threads", "Takt"]} rows={(inv.cpus ?? []).map((x) => [x.name, x.cores, x.logicalCores, x.maxMhz ? `${x.maxMhz} MHz` : ""])} /></Card>
      <Card title="Arbeitsspeicher"><SimpleTable head={["Steckplatz", "Größe", "Takt", "Hersteller", "Teilenummer"]} rows={(inv.memory ?? []).map((x) => [x.slot, gb(x.capacityMb), x.speedMhz ? `${x.speedMhz} MHz` : "", x.manufacturer, x.partNumber])} /></Card>
      <Card title="Datenträger"><SimpleTable head={["Modell", "Größe", "Typ", "Anschluss", "Seriennummer"]} rows={(inv.disks ?? []).map((x) => [x.model, `${x.sizeGb} GB`, x.mediaType, x.interface, x.serial])} /></Card>
      <Card title="Grafik"><SimpleTable head={["Name", "Treiber", "Speicher"]} rows={(inv.gpus ?? []).map((x) => [x.name, x.driverVersion, gb(x.memoryMb)])} /></Card>
      <Card title="Monitore"><SimpleTable head={["Hersteller", "Modell", "Seriennummer"]} rows={(inv.monitors ?? []).map((x) => [x.manufacturer, x.model, x.serial])} /></Card>
    </>
  );
}

const sourceLabel = (s: string) => (s === "msi" ? "MSI" : s === "registry" ? "Registry" : s.startsWith("user:") ? "Benutzer" : s);
const appCol = createColumnHelper<App>();
const appColumns = [
  appCol.accessor("name", { header: "Name", enableGrouping: false, meta: { label: "Name", filter: "text" } }),
  appCol.accessor("version", { header: "Version", enableGrouping: false, meta: { label: "Version", filter: "text" } }),
  appCol.accessor("publisher", { header: "Hersteller", meta: { label: "Hersteller", filter: "text" } }),
  appCol.accessor((a) => a.installDate ?? "", { id: "installDate", header: "Installiert", enableGrouping: false, meta: { label: "Installiert" } }),
  appCol.accessor((a) => sourceLabel(a.source), { id: "source", header: "Quelle", filterFn: "equalsString", meta: { label: "Quelle", filter: "select", options: ["MSI", "Registry", "Benutzer"].map((v) => ({ value: v, label: v })) } }),
];
function Software({ list }: { list: App[] }) {
  return <Card><DataGrid id="device-software" data={list} columns={appColumns} getRowId={(a) => `${a.name}|${a.version}|${a.source}`} csvName="software" initialSort={[{ id: "name", desc: false }]} height="calc(100vh - 380px)" /></Card>;
}

type Hotfix = NonNullable<Inventory["hotfixes"]>[number];
const hfCol = createColumnHelper<Hotfix>();
const hfColumns = [
  hfCol.accessor("id", { header: "Update", enableGrouping: false, meta: { label: "Update", filter: "text" } }),
  hfCol.accessor("description", { header: "Art", meta: { label: "Art", filter: "text" } }),
  hfCol.accessor("installedOn", { header: "Installiert am", enableGrouping: false, meta: { label: "Installiert am" } }),
];
function Hotfixes({ inv }: { inv: Inventory }) {
  return <Card><DataGrid id="device-hotfixes" data={inv.hotfixes ?? []} columns={hfColumns} getRowId={(h) => h.id} csvName="updates" initialSort={[{ id: "id", desc: true }]} height="calc(100vh - 380px)" /></Card>;
}

type Service = NonNullable<Inventory["services"]>[number];
const svCol = createColumnHelper<Service>();
const svColumns = [
  svCol.accessor("displayName", { header: "Anzeigename", enableGrouping: false, meta: { label: "Anzeigename", filter: "text" } }),
  svCol.accessor("name", { header: "Dienstname", enableGrouping: false, meta: { label: "Dienstname", filter: "text" } }),
  svCol.accessor("state", { header: "Zustand", cell: (c) => <Badge tone={c.getValue() === "Running" ? "ok" : ""}>{c.getValue()}</Badge>, filterFn: "equalsString", meta: { label: "Zustand", filter: "select", options: ["Running", "Stopped"].map((v) => ({ value: v, label: v })) } }),
  svCol.accessor("startMode", { header: "Starttyp", filterFn: "equalsString", meta: { label: "Starttyp", filter: "select", options: ["Auto", "Manual", "Disabled"].map((v) => ({ value: v, label: v })) } }),
  svCol.accessor("account", { header: "Konto", meta: { label: "Konto", filter: "text" } }),
];
function Services({ inv }: { inv: Inventory }) {
  return <Card><DataGrid id="device-services" data={inv.services ?? []} columns={svColumns} getRowId={(s) => s.name} csvName="dienste" initialSort={[{ id: "displayName", desc: false }]} height="calc(100vh - 380px)" /></Card>;
}

function Network({ inv }: { inv: Inventory }) {
  return (
    <Card title="Netzwerkadapter">
      <SimpleTable head={["Adapter", "MAC", "IP-Adressen", "Gateway", "DNS", "DHCP"]}
        rows={(inv.network ?? []).map((n) => [n.description, <code key="m">{n.mac}</code>, (n.ips ?? []).join(", "), (n.gateways ?? []).join(", "), (n.dns ?? []).join(", "), n.dhcp ? "ja" : "nein"])} />
    </Card>
  );
}

function Executions({ list }: { list: Execution[] }) {
  return (
    <Card>
      {list.length === 0 ? <Empty>Auf diesem Gerät wurde noch nichts ausgeführt.</Empty> : (
        <table className="table">
          <thead><tr><th>Angelegt</th><th>Aufgabe</th><th>Status</th><th>Meldung</th><th>Beendet</th></tr></thead>
          <tbody>{list.map((e) => (
            <tr key={e.id}>
              <td>{fmtTime(e.createdAt)}</td>
              <td><Link to={`/auftraege/${e.jobId}`}>{e.taskName}</Link> <span className="muted">{e.label}</span></td>
              <td><Link to={`/ausfuehrungen/${e.id}`} title="Protokoll öffnen"><StatusBadge status={e.status} /></Link></td>
              <td className="small">{e.message}</td>
              <td>{fmtTime(e.finishedAt)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}
