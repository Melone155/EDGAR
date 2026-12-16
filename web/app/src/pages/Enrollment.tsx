// Agent herunterladen: fertige Installationspakete, in die der Server seine
// Adresse und den Registrierungsschlüssel einbaut.
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Download, ShieldOff } from "lucide-react";
import { api, get, type AgentPackage } from "../api";
import { Card, ErrorBox, PageHeader, Spinner } from "../ui";

export function CopyButton({ text, label = "Kopieren" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="ghost" onClick={async () => {
      try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); } catch { window.prompt("Zum Kopieren markieren:", text); }
    }}>{done ? <><Check size={14} /> kopiert</> : <><Copy size={14} /> {label}</>}</button>
  );
}

function Snippet({ title, text, note }: { title: string; text: string; note?: string }) {
  return (
    <div className="snippet">
      <div className="snippet-head"><strong>{title}</strong><CopyButton text={text} /></div>
      <pre className="code-block">{text}</pre>
      {note && <p className="muted small">{note}</p>}
    </div>
  );
}

function PackageLink({ p, label, primary }: { p: AgentPackage; label: string; primary?: boolean }) {
  return (
    <p>
      <a className={primary ? "button primary" : "button"} href={`/api/v1/agent-packages/${encodeURIComponent(p.name)}`} download={p.name}><Download size={15} /> {label}</a>{" "}
      <span className="muted small">{p.name}, {(p.size / 1e6).toFixed(1).replace(".", ",")} MB</span>
    </p>
  );
}

export function Enrollment() {
  const q = useQuery({ queryKey: ["agent-packages"], queryFn: () => get<{ items: AgentPackage[]; serverUrl: string }>("/api/v1/agent-packages") });
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const items = q.data?.items ?? [];
  const msi = items.find((p) => p.os === "windows");
  const debs = items.filter((p) => p.os === "linux" && p.kind === "agent");
  const kiosks = items.filter((p) => p.os === "linux" && p.kind === "kiosk");

  async function rotate() {
    if (!window.confirm("Alle bisher heruntergeladenen Pakete sperren?\n\nSie können danach keine neuen Geräte mehr aufnehmen und müssen neu heruntergeladen werden (auch in GPO, Softwareverteilung und PXE-Images). Bereits registrierte Geräte bleiben verbunden.")) return;
    setError(null); setNotice("");
    try { await api("POST", "/api/v1/agent-packages/rotate"); setNotice("Alte Pakete gesperrt. Neue Downloads enthalten einen neuen Schlüssel."); } catch (err) { setError(err); }
  }

  return (
    <>
      <PageHeader title="Agent herunterladen" subtitle="Paket herunterladen und installieren: Das Gerät meldet sich danach selbst an" />
      <ErrorBox error={q.error ?? error} />
      {notice && <div className="notice">{notice}</div>}
      {q.isLoading && <Spinner />}
      {q.data && items.length === 0 && (
        <Card title="Keine Pakete vorhanden">
          <p className="muted">Dieses Server-Image enthält keine Agent-Pakete. In den veröffentlichten Images sind sie enthalten.</p>
        </Card>
      )}
      <div className="grid-2">
        {msi && (
          <Card title="Windows">
            <PackageLink p={msi} label="MSI herunterladen" primary />
            <p>Doppelklick genügt. Enthält Agent und Software-Kiosk.</p>
            <Snippet title="Ohne Rückfragen (GPO, Softwareverteilung, PXE)" text={`msiexec /i ${msi.name} /qn /norestart`} />
          </Card>
        )}
        {debs.length > 0 && (
          <Card title="Linux (Debian, Ubuntu)">
            {debs.map((p) => <PackageLink key={p.name} p={p} primary={p.arch === "amd64"} label={p.arch === "amd64" ? ".deb herunterladen (amd64, normale PCs)" : ".deb herunterladen (arm64)"} />)}
            <Snippet title="Installieren (als root)" text={`apt install -y ./${debs[0]!.name}`} />
            {kiosks.map((p) => <PackageLink key={p.name} p={p} label={`Software-Kiosk für den Desktop (${p.arch})`} />)}
          </Card>
        )}
      </div>
      {items.length > 0 && (
        <Card title="Gut zu wissen">
          <p>Die Agent-Pakete gelten nur für diesen Server ({q.data?.serverUrl}) und enthalten einen Registrierungsschlüssel ohne Ablaufdatum. Wer ein Paket hat, kann damit Geräte anmelden: nicht öffentlich ablegen.</p>
          <p>Die OS-Installation per PXE in EDGAR installiert den Agenten automatisch, dafür ist kein Download nötig.</p>
          <button type="button" onClick={rotate}><ShieldOff size={15} /> Bisherige Pakete sperren</button>
        </Card>
      )}
    </>
  );
}
