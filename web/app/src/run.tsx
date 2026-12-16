// Dialog "Ausführen": passende Geräte wählen, optional Parameter, Auftrag anlegen.
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { get, type Device, type JobResult, type Platform } from "./api";
import { ErrorBox, Modal, platformLabel } from "./ui";

export function parseParams(text: string): Record<string, string> {
  const p: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf("=");
    const k = (i < 0 ? line : line.slice(0, i)).trim();
    if (k) p[k] = i < 0 ? "" : line.slice(i + 1).trim();
  }
  return p;
}
export const formatParams = (p?: Record<string, string>) => Object.entries(p ?? {}).map(([k, v]) => `${k}=${v}`).join("\n");

export function RunDialog({ title, platforms, testOnly, withParams, run, onClose }: {
  title: string; platforms: Platform[]; testOnly: boolean; withParams: boolean;
  run: (deviceIds: string[], params: Record<string, string>) => Promise<JobResult>; onClose: () => void;
}) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["devices", false], queryFn: () => get<{ items: Device[] }>("/api/v1/devices").then((r) => r.items) });
  const [filter, setFilter] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [params, setParams] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const eligible = useMemo(() => (q.data ?? []).filter((d) => !d.revokedAt && platforms.includes(d.osFamily) && (!testOnly || d.updateRing === "test")), [q.data, platforms, testOnly]);
  const visible = eligible.filter((d) => !filter || `${d.hostname} ${d.osName}`.toLowerCase().includes(filter.toLowerCase()));
  const excluded = (q.data?.length ?? 0) - eligible.length;

  async function start() {
    setBusy(true); setError(null);
    try {
      const res = await run([...picked], withParams ? parseParams(params) : {});
      if (res.rejected?.length) window.alert("Nicht angelegt für:\n" + res.rejected.map((r) => `${r.hostname || r.deviceId}: ${r.reason}`).join("\n"));
      await qc.invalidateQueries({ queryKey: ["jobs"] });
      navigate(`/auftraege/${res.jobId}`);
    } catch (e) {
      const rej = (e as { body?: { rejected?: JobResult["rejected"] } }).body?.rejected;
      setError(rej?.length ? new Error(`${(e as Error).message}\n` + rej.map((r) => `${r.hostname || r.deviceId}: ${r.reason}`).join("\n")) : e);
      setBusy(false);
    }
  }

  const toggle = (id: string) => setPicked((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  return (
    <Modal title={title} onClose={onClose} wide footer={<>
      <span className="muted">{picked.size} Geräte ausgewählt</span><span className="grow" />
      <button type="button" onClick={onClose}>Abbrechen</button>
      <button type="button" className="primary" disabled={!picked.size || busy} onClick={start}>{busy ? "Wird angelegt …" : "Auftrag starten"}</button>
    </>}>
      {testOnly && <div className="notice">Testversion: Es werden nur Geräte im Testring angeboten.</div>}
      <p className="muted small">Passende Plattformen: {platforms.map((p) => platformLabel[p]).join(", ") || "keine"}{excluded > 0 ? ` · ${excluded} Geräte passen nicht` : ""}</p>
      <div className="row-inline">
        <input type="search" placeholder="Geräte filtern …" aria-label="Geräte filtern" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <button type="button" onClick={() => setPicked(new Set([...picked, ...visible.map((d) => d.id)]))}>Alle sichtbaren wählen</button>
        <button type="button" className="ghost" onClick={() => setPicked(new Set())}>Keine</button>
      </div>
      <div className="devpick-list">
        {q.isLoading ? <p className="muted">Wird geladen …</p> : visible.length === 0 ? <p className="muted">Keine passenden Geräte.</p> : visible.map((d) => (
          <label key={d.id} className="devpick">
            <input type="checkbox" checked={picked.has(d.id)} onChange={() => toggle(d.id)} />
            <strong>{d.hostname}</strong>
            <span className="muted small">{d.osName} · {d.online ? "online" : "offline"}</span>
          </label>
        ))}
      </div>
      {withParams && (
        <label className="field"><span className="field-label">Parameter (optional)</span>
          <textarea rows={3} value={params} onChange={(e) => setParams(e.target.value)} placeholder="je Zeile NAME=WERT – in der Aufgabe als ${NAME} bzw. EDGAR_VAR_NAME verfügbar" />
        </label>
      )}
      <p className="muted small">Offline-Geräte erhalten den Auftrag, sobald sie sich verbinden (Gültigkeit 7 Tage).</p>
      <ErrorBox error={error} />
    </Modal>
  );
}
