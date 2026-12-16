import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { get, type Device, type JobSummary, type SecOverview, type VulnOverview } from "../api";
import { ago, fmtTime, statusLabel } from "../format";
import { Card, Empty, ErrorBox, PageHeader, Spinner, StatusBadge } from "../ui";

export function Dashboard() {
  const devices = useQuery({ queryKey: ["devices"], queryFn: () => get<{ items: Device[] }>("/api/v1/devices").then((r) => r.items), refetchInterval: 30_000 });
  const jobs = useQuery({ queryKey: ["jobs"], queryFn: () => get<{ items: JobSummary[] }>("/api/v1/jobs?limit=200").then((r) => r.items), refetchInterval: 15_000 });
  const vulns = useQuery({ queryKey: ["vuln-overview"], queryFn: () => get<VulnOverview>("/api/v1/vulns/overview"), refetchInterval: 120_000 });
  const sec = useQuery({ queryKey: ["sec-overview"], queryFn: () => get<SecOverview>("/api/v1/security/overview"), refetchInterval: 120_000 });
  if (devices.isLoading || jobs.isLoading) return <Spinner />;
  const ds = devices.data ?? [], js = jobs.data ?? [];

  const online = ds.filter((d) => d.online).length;
  const stale = ds.filter((d) => !d.lastSeenAt || Date.now() - new Date(d.lastSeenAt).getTime() > 7 * 86400_000).length;
  const weekAgo = Date.now() - 7 * 86400_000;
  const recent = js.filter((j) => new Date(j.createdAt).getTime() > weekAgo);
  const totals: Record<string, number> = {};
  for (const j of recent) for (const [s, n] of Object.entries(j.counts ?? {})) totals[s] = (totals[s] ?? 0) + n;
  const finished = (totals.succeeded ?? 0) + (totals.failed ?? 0);
  const failRate = finished ? Math.round(((totals.failed ?? 0) / finished) * 100) : 0;
  const byOs = ds.reduce<Record<string, number>>((m, d) => ({ ...m, [d.osFamily]: (m[d.osFamily] ?? 0) + 1 }), {});

  return (
    <>
      <PageHeader title="Übersicht" subtitle="Lage der verwalteten Geräte und der Softwareverteilung" />
      <ErrorBox error={devices.error ?? jobs.error} />
      <div className="kpis">
        <Kpi label="Geräte" value={ds.length} sub={Object.entries(byOs).map(([o, n]) => `${n} ${o === "darwin" ? "macOS" : o}`).join(" · ") || "–"} to="/geraete" />
        <Kpi label="Online" value={online} sub={ds.length ? `${Math.round((online / ds.length) * 100)} % der Geräte` : "–"} tone="ok" />
        <Kpi label="Länger als 7 Tage offline" value={stale} tone={stale ? "warn" : ""} to="/geraete" />
        <Kpi label="Ausführungen (7 Tage)" value={Object.values(totals).reduce((a, b) => a + b, 0)} sub={`${totals.running ?? 0} laufen · ${(totals.pending ?? 0) + (totals.delivered ?? 0)} warten`} to="/auftraege" />
        <Kpi label="Fehlerquote (7 Tage)" value={`${failRate} %`} sub={`${totals.failed ?? 0} fehlgeschlagen von ${finished}`} tone={failRate > 10 ? "bad" : failRate > 0 ? "warn" : "ok"} />
        {vulns.data && <Kpi label="Kritische/hohe Schwachstellen" value={vulns.data.overview.bySeverity.critical + vulns.data.overview.bySeverity.high}
          sub={`${vulns.data.overview.affectedDevices} Geräte betroffen · ${vulns.data.overview.openVulns} offen gesamt`} tone={vulns.data.overview.bySeverity.critical ? "bad" : vulns.data.overview.bySeverity.high ? "warn" : "ok"} to="/schwachstellen" />}
        {sec.data && <Kpi label="Sicherheit" value={sec.data.activeThreats + sec.data.defenderProblem + sec.data.escrowMissing ? `${sec.data.activeThreats + sec.data.defenderProblem + sec.data.escrowMissing} Hinweise` : "ok"}
          sub={`${sec.data.activeThreats} mit Bedrohungen · ${sec.data.defenderProblem} Schutz aus · ${sec.data.unencrypted} unverschlüsselt · ${sec.data.escrowMissing} ohne Schlüssel`} tone={sec.data.activeThreats || sec.data.escrowMissing ? "bad" : sec.data.defenderProblem || sec.data.unencrypted ? "warn" : "ok"} to="/sicherheit" />}
      </div>

      <div className="grid-2">
        <Card title="Letzte Aufträge" actions={<Link to="/auftraege">alle anzeigen</Link>}>
          {js.length === 0 ? <Empty>Noch keine Aufträge.</Empty> : (
            <table className="table">
              <thead><tr><th>Angelegt</th><th>Aufgabe</th><th>Geräte</th><th>Stand</th></tr></thead>
              <tbody>
                {js.slice(0, 8).map((j) => (
                  <tr key={j.id}>
                    <td>{fmtTime(j.createdAt)}</td>
                    <td><Link to={`/auftraege/${j.id}`}>{j.name}</Link> <span className="muted">{j.label}</span></td>
                    <td>{j.total}</td>
                    <td className="badges">{Object.entries(j.counts ?? {}).map(([s, n]) => <span key={s}><StatusBadge status={s} /> {n}</span>)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Ausführungen der letzten 7 Tage">
          {Object.keys(totals).length === 0 ? <Empty>Keine Ausführungen.</Empty> : (
            <div className="bars">
              {Object.entries(totals).sort((a, b) => b[1] - a[1]).map(([s, n]) => {
                const max = Math.max(...Object.values(totals));
                return (
                  <div key={s} className="bar-row">
                    <span className="bar-label">{statusLabel[s] ?? s}</span>
                    <span className={`bar ${s}`} style={{ width: `${Math.max(2, (n / max) * 100)}%` }} />
                    <span className="bar-value">{n}</span>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>

      <Card title="Zuletzt nicht gesehene Geräte" actions={<Link to="/geraete">Geräteliste</Link>}>
        {stale === 0 ? <Empty>Alle Geräte haben sich in den letzten 7 Tagen gemeldet.</Empty> : (
          <table className="table">
            <thead><tr><th>Gerät</th><th>Betriebssystem</th><th>Zuletzt gesehen</th></tr></thead>
            <tbody>{ds.filter((d) => !d.lastSeenAt || Date.now() - new Date(d.lastSeenAt).getTime() > 7 * 86400_000).slice(0, 10).map((d) => (
              <tr key={d.id}><td><Link to={`/geraete/${d.id}`}>{d.hostname}</Link></td><td>{d.osName}</td><td>{ago(d.lastSeenAt)}</td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function Kpi({ label, value, sub, tone = "", to }: { label: string; value: number | string; sub?: string; tone?: string; to?: string }) {
  const body = (<><div className="kpi-label">{label}</div><div className={`kpi-value ${tone}`}>{value}</div>{sub && <div className="kpi-sub">{sub}</div>}</>);
  return to ? <Link to={to} className="kpi">{body}</Link> : <div className="kpi">{body}</div>;
}
