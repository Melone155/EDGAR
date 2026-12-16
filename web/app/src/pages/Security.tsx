// Sicherheit: Defender und Verschlüsselung aller Geräte, Schnellaktionen,
// BitLocker-Wiederherstellungsschlüssel (Abruf nur mit Grund, protokolliert).
import { useMemo, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { KeyRound, Search } from "lucide-react";
import { api, get, type BitLockerKey, type SecDeviceRow, type SecOverview } from "../api";
import { ago, fmtTime, osLabel } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, Empty, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";

export const defenderLabel: Record<string, string> = { ok: "aktiv", aus: "aus", "echtzeit-aus": "Echtzeitschutz aus", passiv: "passiv (anderer Virenschutz)", "–": "–" };
export const DefenderBadge = ({ v }: { v: string }) =>
  v === "ok" ? <Badge tone="ok">aktiv</Badge> : v === "aus" || v === "echtzeit-aus" ? <Badge tone="bad">{defenderLabel[v]}</Badge> : v === "passiv" ? <Badge tone="warn">passiv</Badge> : <span className="muted">–</span>;
export const EncBadge = ({ v, pct }: { v: string; pct?: number }) =>
  v === "verschlüsselt" ? <Badge tone="ok">verschlüsselt</Badge> : v === "teilweise" ? <Badge tone="warn">läuft {pct ?? 0} %</Badge> : v === "angehalten" ? <Badge tone="warn">angehalten</Badge> : v === "unverschlüsselt" ? <Badge tone="bad">unverschlüsselt</Badge> : <span className="muted">–</span>;
export const EscrowBadge = ({ v }: { v: string }) => (v === "ok" ? <Badge tone="ok">hinterlegt</Badge> : v === "fehlt" ? <Badge tone="bad">fehlt</Badge> : <span className="muted">–</span>);
const kindLabel: Record<string, string> = { bitlocker: "BitLocker", luks: "LUKS", filevault: "FileVault", none: "–" };

// Schnellaktionen (Server erlaubt genau diese)
export const quickActions: { action: string; label: string; params?: Record<string, unknown>; confirm?: string }[] = [
  { action: "defender.update", label: "Signaturen aktualisieren" },
  { action: "defender.scan", label: "Schnellüberprüfung", params: { scanType: "quick" } },
  { action: "defender.scan", label: "Vollständige Überprüfung", params: { scanType: "full" }, confirm: "Vollständige Überprüfung starten? Sie kann mehrere Stunden dauern und das Gerät verlangsamen." },
  { action: "bitlocker.enable", label: "BitLocker aktivieren (TPM)", params: { protector: "tpm" }, confirm: "BitLocker auf dem Systemlaufwerk aktivieren? Der Wiederherstellungsschlüssel wird vorher hinterlegt; die Verschlüsselung läuft im Hintergrund." },
  { action: "bitlocker.enable", label: "BitLocker aktivieren (TPM + PIN)", params: { protector: "tpmpin" }, confirm: "BitLocker mit Start-PIN aktivieren? Der angemeldete Benutzer legt die PIN in der Kiosk-App fest; ohne PIN-Eingabe wird nicht verschlüsselt." },
  { action: "bitlocker.rotate", label: "Wiederherstellungsschlüssel erneuern", confirm: "Neuen Wiederherstellungsschlüssel erzeugen? Der alte wird erst entfernt, wenn der neue hinterlegt ist." },
  { action: "bitlocker.suspend", label: "BitLocker für 1 Neustart anhalten", params: { rebootCount: 1 }, confirm: "BitLocker für den nächsten Neustart anhalten (z. B. für ein BIOS-Update)?" },
  { action: "bitlocker.resume", label: "BitLocker fortsetzen" },
  { action: "security.report", label: "Status aktualisieren" },
];

export async function runAction(deviceIds: string[], a: (typeof quickActions)[number]): Promise<string | null> {
  if (a.confirm && !window.confirm(a.confirm)) return null;
  const r = await api<{ executions: string[]; rejected: { hostname: string; reason: string }[] }>("POST", "/api/v1/security/actions", { deviceIds, action: a.action, params: a.params ?? {} });
  return `„${a.label}“ für ${r.executions.length} Gerät(e) beauftragt${r.rejected.length ? ` · ${r.rejected.length} abgelehnt (${r.rejected.map((x) => `${x.hostname}: ${x.reason}`).join(", ")})` : ""}.`;
}

type Tab = "uebersicht" | "schluessel";

export function Security() {
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "uebersicht";
  return (
    <>
      <PageHeader title="Sicherheit" subtitle="Virenschutz (Microsoft Defender) und Laufwerksverschlüsselung (BitLocker, LUKS, FileVault)" />
      <nav className="tabs" role="tablist">
        {([["uebersicht", "Geräte"], ["schluessel", "BitLocker-Schlüssel"]] as [Tab, string][]).map(([key, label]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "uebersicht" ? {} : { tab: key }, { replace: true })}>{label}</button>
        ))}
      </nav>
      {tab === "uebersicht" ? <Devices /> : <Keys />}
    </>
  );
}

function Devices() {
  const ov = useQuery({ queryKey: ["sec-overview"], queryFn: () => get<SecOverview>("/api/v1/security/overview"), refetchInterval: 60_000 });
  const q = useQuery({ queryKey: ["sec-devices"], queryFn: () => get<{ items: SecDeviceRow[] }>("/api/v1/security/devices").then((r) => r.items), refetchInterval: 30_000 });
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const columns = useMemo(() => {
    const c = createColumnHelper<SecDeviceRow>();
    const sel = (label: string, opts: string[]) => ({ label, filter: "select" as const, options: opts.map((v) => ({ value: v, label: v })) });
    return [
      c.accessor("hostname", { header: "Gerät", enableGrouping: false, cell: (x) => <Link to={`/geraete/${x.row.original.deviceId}?tab=sicherheit`}>{x.getValue()}</Link>, meta: { label: "Gerät", filter: "text" } }),
      c.accessor((d) => osLabel[d.osFamily] ?? d.osFamily, { id: "os", header: "Plattform", filterFn: "equalsString", meta: sel("Plattform", ["Windows", "Linux", "macOS"]) }),
      c.accessor((d) => defenderLabel[d.defender] ?? d.defender, { id: "defender", header: "Defender", filterFn: "equalsString", cell: (x) => <DefenderBadge v={x.row.original.defender} />, meta: sel("Defender", Object.values(defenderLabel)) }),
      c.accessor((d) => d.signatureAgeDays ?? -1, { id: "sig", header: "Signaturen", enableGrouping: false,
        cell: (x) => { const a = x.row.original.signatureAgeDays; return a == null ? "" : a > 3 ? <Badge tone="bad">{Math.floor(a)} Tage alt</Badge> : <span className="small">{a < 1 ? "aktuell" : `${Math.floor(a)} Tag(e)`}</span>; },
        meta: { label: "Signaturalter (Tage)" } }),
      c.accessor((d) => d.lastScan ?? "", { id: "scan", header: "Letzte Überprüfung", enableGrouping: false, cell: (x) => (x.row.original.lastScan ? ago(x.row.original.lastScan) : ""), meta: { label: "Letzte Überprüfung", csv: (d) => fmtTime(d.lastScan) } }),
      c.accessor("activeThreats", { header: "Bedrohungen", enableGrouping: false, cell: (x) => (x.getValue() ? <Badge tone="bad">{x.getValue()} aktiv</Badge> : x.row.original.threats ? <span className="small">{x.row.original.threats} behoben</span> : ""), meta: { label: "Aktive Bedrohungen" } }),
      c.accessor("encryption", { header: "Systemlaufwerk", filterFn: "equalsString", cell: (x) => <EncBadge v={x.getValue()} pct={x.row.original.encPercent} />, meta: sel("Verschlüsselung", ["verschlüsselt", "teilweise", "angehalten", "unverschlüsselt", "–"]) }),
      c.accessor((d) => kindLabel[d.encKind] ?? "", { id: "kind", header: "Verfahren", meta: { label: "Verfahren" } }),
      c.accessor("escrow", { header: "Schlüssel", filterFn: "equalsString", cell: (x) => <EscrowBadge v={x.getValue()} />, meta: sel("Schlüssel hinterlegt", ["ok", "fehlt", "–"]) }),
      c.accessor("tpm", { header: "TPM", filterFn: "equalsString", meta: sel("TPM", ["ja", "nein", "–"]) }),
      c.accessor((d) => d.collectedAt ?? "", { id: "collected", header: "Stand", enableGrouping: false, cell: (x) => (x.row.original.collectedAt ? ago(x.row.original.collectedAt) : <span className="muted">kein Status</span>), meta: { label: "Stand", csv: (d) => fmtTime(d.collectedAt) } }),
    ];
  }, []);
  const o = ov.data;
  return (
    <>
      {o && (
        <div className="kpis">
          <div className="kpi"><div className="kpi-label">Defender aktiv</div><div className={`kpi-value ${o.defenderProblem ? "bad" : "ok"}`}>{o.defenderOk} / {o.windows}</div>
            <div className="kpi-sub">{o.defenderProblem} mit abgeschaltetem Schutz · {o.signaturesOld} mit alten Signaturen</div></div>
          <div className="kpi"><div className="kpi-label">Aktive Bedrohungen</div><div className={`kpi-value ${o.activeThreats ? "bad" : "ok"}`}>{o.activeThreats}</div><div className="kpi-sub">Geräte mit nicht behobenen Funden</div></div>
          <div className="kpi"><div className="kpi-label">Verschlüsselt</div><div className={`kpi-value ${o.unencrypted ? "warn" : "ok"}`}>{o.encrypted} / {o.withState}</div>
            <div className="kpi-sub">{o.unencrypted} nicht (vollständig) verschlüsselt · {o.noTpm} Windows ohne TPM</div></div>
          <div className="kpi"><div className="kpi-label">Schlüssel nicht hinterlegt</div><div className={`kpi-value ${o.escrowMissing ? "bad" : "ok"}`}>{o.escrowMissing}</div><div className="kpi-sub">BitLocker-Geräte ohne Wiederherstellungsschlüssel auf dem Server</div></div>
        </div>
      )}
      <ErrorBox error={error ?? q.error} />
      {notice && <div className="notice">{notice}</div>}
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="sec-devices" data={q.data ?? []} columns={columns} getRowId={(d) => d.deviceId} selectable csvName="sicherheit"
          initialHidden={["kind"]} empty="Noch keine Geräte."
          toolbar={(sel, clear) => (
            <select aria-label="Sicherheitsaktion" value="" style={{ width: "auto" }} onChange={async (e) => {
              const a = quickActions[Number(e.target.value)];
              if (!a) return;
              setError(null); setNotice("");
              try { const m = await runAction(sel.map((d) => d.deviceId), a); if (m) { setNotice(m); clear(); } } catch (err) { setError(err); }
            }}>
              <option value="">Aktion für Auswahl …</option>
              {quickActions.map((a, i) => <option key={i} value={i}>{a.label}</option>)}
            </select>
          )} />
      )}
    </>
  );
}

function Keys() {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const res = useQuery({ queryKey: ["bl-keys", query], queryFn: () => get<{ items: BitLockerKey[] }>(`/api/v1/security/keys?q=${encodeURIComponent(query)}`).then((r) => r.items), enabled: query.length >= 4 });
  const [reveal, setReveal] = useState<BitLockerKey | null>(null);
  function search(e: FormEvent) { e.preventDefault(); setQuery(q.trim()); }
  return (
    <>
      <Card title="Wiederherstellungsschlüssel suchen">
        <form onSubmit={search} className="row-inline">
          <input name="keySearch" aria-label="Schlüssel-ID oder Gerätename" placeholder="Schlüssel-ID (z. B. 1A2B3C4D) oder Gerätename" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 420 }} />
          <button type="submit" className="primary" disabled={q.trim().length < 4}><Search size={14} /> Suchen</button>
        </form>
        <p className="muted small">Der Wiederherstellungsbildschirm von BitLocker zeigt die ersten 8 Zeichen der Schlüssel-ID. Jeder Abruf eines Schlüssels wird mit Grund im Audit-Log protokolliert.</p>
      </Card>
      {query.length >= 4 && (
        <Card title="Treffer">
          {res.isLoading ? <Spinner /> : <ErrorBox error={res.error} />}
          {res.data && (res.data.length === 0 ? <Empty>Kein Schlüssel gefunden.</Empty> : <KeyTable keys={res.data} onReveal={setReveal} showHost />)}
        </Card>
      )}
      {reveal && <RevealDialog k={reveal} onClose={() => { setReveal(null); res.refetch(); }} />}
    </>
  );
}

export function KeyTable({ keys, onReveal, showHost }: { keys: BitLockerKey[]; onReveal: (k: BitLockerKey) => void; showHost?: boolean }) {
  return (
    <table className="table">
      <thead><tr>{showHost && <th>Gerät</th>}<th>Laufwerk</th><th>Schlüssel-ID</th><th>Hinterlegt</th><th>Stand</th><th>Abgerufen</th><th /></tr></thead>
      <tbody>{keys.map((k) => (
        <tr key={k.id}>
          {showHost && <td><Link to={`/geraete/${k.deviceId}?tab=sicherheit`}>{k.hostname}</Link></td>}
          <td>{k.mount}</td>
          <td><code>{k.protectorId}</code></td>
          <td>{fmtTime(k.createdAt)}</td>
          <td>{k.retiredAt ? <Badge>ersetzt {fmtTime(k.retiredAt)}</Badge> : <Badge tone="ok">aktuell</Badge>}</td>
          <td className="small">{k.revealedCount ? `${k.revealedCount}× · zuletzt ${ago(k.lastRevealedAt)}` : "nie"}</td>
          <td><button type="button" onClick={() => onReveal(k)} aria-label={`Schlüssel ${k.protectorId.slice(0, 8)} anzeigen`}><KeyRound size={14} /> Anzeigen</button></td>
        </tr>
      ))}</tbody>
    </table>
  );
}

export function RevealDialog({ k, onClose }: { k: BitLockerKey; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const [pw, setPw] = useState("");
  const [error, setError] = useState<unknown>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { setPw((await api<{ recoveryPassword: string }>("POST", `/api/v1/security/keys/${k.id}/reveal`, { reason })).recoveryPassword); } catch (err) { setError(err); }
  }
  return (
    <Modal title={`Wiederherstellungsschlüssel ${k.hostname} ${k.mount}`} onClose={onClose}>
      <p className="small">Schlüssel-ID <code>{k.protectorId}</code>{k.retiredAt && " · ersetzt – nur für ältere Sicherungen/Abbilder"}</p>
      {pw ? (
        <>
          <p>Wiederherstellungsschlüssel (am Wiederherstellungsbildschirm eingeben):</p>
          <p className="recovery-key" aria-label="Wiederherstellungsschlüssel">{pw}</p>
          <p className="muted small">Der Abruf wurde im Audit-Log protokolliert. Nach der Wiederherstellung empfiehlt sich „Wiederherstellungsschlüssel erneuern“, weil der Schlüssel jetzt bekannt ist.</p>
          <button type="button" className="primary" onClick={onClose}>Schließen</button>
        </>
      ) : (
        <form onSubmit={submit}>
          <Field label="Grund (wird protokolliert)" hint="z. B. Ticketnummer und Anlass"><input name="reason" value={reason} onChange={(e) => setReason(e.target.value)} required minLength={5} autoFocus /></Field>
          <ErrorBox error={error} />
          <button type="submit" className="primary" disabled={reason.trim().length < 5}>Schlüssel anzeigen</button>
        </form>
      )}
    </Modal>
  );
}
