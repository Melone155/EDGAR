// Gerätedetails, Reiter „Sicherheit“: Defender, Laufwerke, Schlüssel, Aktionen.
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, get, type BitLockerKey, type SecDeviceDetail } from "../api";
import { ago, fmtTime } from "../format";
import { Badge, Card, Empty, ErrorBox, Spinner } from "../ui";
import { DefenderBadge, EncBadge, EscrowBadge, KeyTable, RevealDialog, quickActions, runAction } from "./Security";

const scheduleDays = ["täglich", "sonntags", "montags", "dienstags", "mittwochs", "donnerstags", "freitags", "samstags", "nie"];

export function DeviceSecurity({ deviceId, osFamily, online }: { deviceId: string; osFamily: string; online: boolean }) {
  const q = useQuery({ queryKey: ["device-security", deviceId], queryFn: () => get<SecDeviceDetail>(`/api/v1/devices/${deviceId}/security`), refetchInterval: 15_000 });
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const [reveal, setReveal] = useState<BitLockerKey | null>(null);
  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const d = q.data, st = d.state, def = st?.defender;
  const actions = quickActions.filter((a) => osFamily === "windows" || a.action === "security.report");

  async function act(i: number) {
    setError(null); setNotice("");
    const a = actions[i];
    if (!a) return;
    try { const m = await runAction([deviceId], a); if (m) setNotice(m + " Der Status aktualisiert sich nach Abschluss."); } catch (err) { setError(err); }
  }
  async function refresh() {
    setError(null); setNotice("");
    try { await api("POST", `/api/v1/devices/${deviceId}/security/refresh`); setNotice("Status angefordert."); setTimeout(() => q.refetch(), 3000); } catch (err) { setError(err); }
  }

  return (
    <>
      <ErrorBox error={error} />
      {notice && <div className="notice">{notice}</div>}
      <div className="row-inline">
        <select aria-label="Sicherheitsaktion für dieses Gerät" value="" style={{ width: "auto" }} onChange={(e) => { if (e.target.value !== "") act(Number(e.target.value)); }}>
          <option value="">Aktion …</option>
          {actions.map((a, i) => <option key={i} value={i}>{a.label}</option>)}
        </select>
        <button type="button" onClick={refresh} disabled={!online}>Status jetzt abfragen</button>
        <span className="muted small">{d.collectedAt ? `Stand ${fmtTime(d.collectedAt)} (${ago(d.collectedAt)})` : "Noch kein Sicherheitsstatus gemeldet."}</span>
      </div>
      {st?.errors?.length ? <div className="error" role="alert">Teilweise nicht erfasst: {st.errors.join(" · ")}</div> : null}
      <div className="grid-2">
        {osFamily === "windows" && (
          <Card title="Microsoft Defender">
            {!def ? <Empty>Keine Defender-Daten.</Empty> : (
              <dl className="facts">
                <div><dt>Zustand</dt><dd><DefenderBadge v={d.defender} />{def.mode && def.mode !== "Normal" ? <span className="muted small"> · {def.mode}</span> : null}</dd></div>
                <div><dt>Echtzeitschutz</dt><dd>{def.realTime ? "an" : <Badge tone="bad">aus</Badge>}</dd></div>
                <div><dt>Manipulationsschutz</dt><dd>{def.tamperProtection ? "an" : "aus"}</dd></div>
                <div><dt>Signaturen</dt><dd>{def.signatureVersion} {def.signatureUpdated && <span className="muted small">({ago(def.signatureUpdated)})</span>}</dd></div>
                <div><dt>Schnellüberprüfung</dt><dd>{def.quickScanAt ? fmtTime(def.quickScanAt) : "–"}</dd></div>
                <div><dt>Vollständige Überprüfung</dt><dd>{def.fullScanAt ? fmtTime(def.fullScanAt) : "–"}</dd></div>
                <div><dt>Geplante Überprüfung</dt><dd>{scheduleDays[def.schedule.day] ?? "–"}{def.schedule.day !== 8 && def.schedule.time ? ` ${def.schedule.time} Uhr` : ""} · {def.schedule.type === "full" ? "vollständig" : "schnell"}</dd></div>
                <div><dt>Ausschlüsse</dt><dd className="small">{[...def.exclusions.paths, ...def.exclusions.extensions.map((x) => "*." + x.replace(/^\./, "")), ...def.exclusions.processes].join(", ") || "keine"}</dd></div>
                <div><dt>Engine</dt><dd className="small">{def.engineVersion}</dd></div>
              </dl>
            )}
          </Card>
        )}
        <Card title="Verschlüsselung">
          <dl className="facts">
            <div><dt>Systemlaufwerk</dt><dd><EncBadge v={d.encryption} pct={d.encPercent} /></dd></div>
            {osFamily === "windows" && <div><dt>Wiederherstellungsschlüssel</dt><dd><EscrowBadge v={d.escrow} /></dd></div>}
            <div><dt>TPM</dt><dd>{st?.tpm ? (st.tpm.present ? `vorhanden${st.tpm.version ? ` (${st.tpm.version})` : ""}${st.tpm.ready ? "" : ", nicht bereit"}` : <Badge tone="warn">nicht vorhanden</Badge>) : "–"}</dd></div>
          </dl>
          {st && st.volumes.length > 0 && (
            <table className="table">
              <thead><tr><th>Laufwerk</th><th>Verfahren</th><th>Zustand</th><th>Schutz</th><th>Schutzvorrichtungen</th></tr></thead>
              <tbody>{st.volumes.map((v) => (
                <tr key={v.mount}>
                  <td>{v.mount}{v.osVolume && <span className="muted small"> · System</span>}{v.device && <div className="muted small">{v.device}</div>}</td>
                  <td className="small">{v.kind === "none" ? "–" : `${v.kind === "bitlocker" ? "BitLocker" : v.kind === "luks" ? "LUKS" : "FileVault"}${v.method ? ` · ${v.method}` : ""}`}</td>
                  <td>{v.encrypted ? <Badge tone="ok">verschlüsselt</Badge> : v.percent > 0 ? <Badge tone="warn">{v.status === "DecryptionInProgress" ? "entschlüsselt" : "verschlüsselt"} … {v.percent} %</Badge> : <Badge tone={v.osVolume ? "bad" : ""}>unverschlüsselt</Badge>}</td>
                  <td>{v.kind === "bitlocker" && v.encrypted ? (v.protection ? "aktiv" : <Badge tone="warn">angehalten</Badge>) : ""}</td>
                  <td className="small">{v.protectors.join(", ")}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </Card>
      </div>
      {def && def.threats.length > 0 && (
        <Card title="Erkannte Bedrohungen (30 Tage)">
          <table className="table">
            <thead><tr><th>Erkannt</th><th>Bedrohung</th><th>Schweregrad</th><th>Datei/Ressource</th><th>Status</th></tr></thead>
            <tbody>{def.threats.map((x, i) => (
              <tr key={i}><td>{fmtTime(x.detectedAt)}</td><td>{x.name}</td><td>{x.severity}</td><td className="small">{x.resource}</td><td>{x.active ? <Badge tone="bad">aktiv</Badge> : x.status}</td></tr>
            ))}</tbody>
          </table>
        </Card>
      )}
      {osFamily === "windows" && (
        <Card title="BitLocker-Wiederherstellungsschlüssel">
          {d.keys.length === 0 ? <Empty>Noch kein Schlüssel hinterlegt. Bei bereits verschlüsselten Geräten hinterlegt der Agent vorhandene Schlüssel automatisch.</Empty> : <KeyTable keys={d.keys} onReveal={setReveal} />}
        </Card>
      )}
      {reveal && <RevealDialog k={{ ...reveal, hostname: d.hostname }} onClose={() => { setReveal(null); q.refetch(); }} />}
    </>
  );
}
