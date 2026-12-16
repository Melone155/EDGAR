// Registrierung neuer Geräte: Bootstrap-Datei, Registrierungstokens, Installationsbefehle.
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { Check, Copy, Download, KeyRound } from "lucide-react";
import { api, get, type AgentPackage, type EnrollmentToken } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { linuxPaste, linuxScript, packageUrl, windowsScript } from "../installScripts";
import { Badge, Card, ErrorBox, Field, PageHeader, Spinner } from "../ui";

export const tokenState = (t: EnrollmentToken) =>
  t.revokedAt ? "widerrufen" : new Date(t.expiresAt) < new Date() ? "abgelaufen" : t.uses >= t.maxUses ? "aufgebraucht" : "aktiv";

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

function saveFile(name: string, text: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

const packageLabel = (p: AgentPackage) =>
  p.os === "windows" ? "Windows: Agent und Kiosk (MSI)" : `Debian/Ubuntu ${p.arch}: ${p.kind === "agent" ? "Agent" : "Kiosk"} (.deb)`;

interface Created { token: string; info: EnrollmentToken; bootstrapB64: string }

export function Enrollment() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["enrollment-tokens"], queryFn: () => get<{ items: EnrollmentToken[] }>("/api/v1/enrollment-tokens").then((r) => r.items) });
  const pkgs = useQuery({ queryKey: ["agent-packages"], queryFn: () => get<{ items: AgentPackage[]; baseUrl: string }>("/api/v1/agent-packages") });
  const items = pkgs.data?.items ?? [];
  const baseUrl = pkgs.data?.baseUrl ?? "";
  const msi = items.find((p) => p.os === "windows");
  const debs = items.filter((p) => p.os === "linux" && p.kind === "agent");
  const [created, setCreated] = useState<Created | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const d = Object.fromEntries(new FormData(form)) as Record<string, string>;
    setBusy(true); setError(null);
    try {
      const r = await api<{ token: string; info: EnrollmentToken }>("POST", "/api/v1/enrollment-tokens", { description: d.description, validHours: Number(d.validHours), maxUses: Number(d.maxUses) });
      // Bootstrap kompakt als Base64 für die MSI-Eigenschaft BOOTSTRAP (enthält kein Geheimnis)
      const boot = await (await fetch("/api/v1/agent/bootstrap", { credentials: "same-origin" })).text();
      setCreated({ ...r, bootstrapB64: btoa(JSON.stringify(JSON.parse(boot))) });
      form.reset();
      await qc.invalidateQueries({ queryKey: ["enrollment-tokens"] });
    } catch (err) { setError(err); } finally { setBusy(false); }
  }

  async function revoke(t: EnrollmentToken) {
    if (!window.confirm(`Token „${t.description || t.id.slice(0, 8)}“ widerrufen? Bereits registrierte Geräte bleiben erhalten.`)) return;
    try { await api("POST", `/api/v1/enrollment-tokens/${t.id}/revoke`); await qc.invalidateQueries({ queryKey: ["enrollment-tokens"] }); } catch (err) { setError(err); }
  }

  const col = createColumnHelper<EnrollmentToken>();
  const tone = { aktiv: "ok", widerrufen: "bad", abgelaufen: "", aufgebraucht: "" } as const;
  const columns = [
    col.accessor("description", { header: "Beschreibung", enableGrouping: false, cell: (c) => c.getValue() || <span className="muted">–</span>, meta: { label: "Beschreibung", filter: "text" } }),
    col.accessor(tokenState, {
      id: "state", header: "Status", filterFn: "equalsString", cell: (c) => <Badge tone={tone[c.getValue() as keyof typeof tone]}>{c.getValue()}</Badge>,
      meta: { label: "Status", filter: "select", options: Object.keys(tone).map((v) => ({ value: v, label: v })) },
    }),
    col.accessor((t) => `${t.uses} / ${t.maxUses}`, { id: "uses", header: "Genutzt", enableGrouping: false, enableSorting: false, meta: { label: "Genutzt" } }),
    col.accessor("expiresAt", { header: "Gültig bis", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Gültig bis", csv: (t) => fmtTime(t.expiresAt) } }),
    col.accessor("createdBy", { header: "Erstellt von", meta: { label: "Erstellt von", filter: "text" } }),
    col.accessor("createdAt", { header: "Erstellt", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Erstellt", csv: (t) => fmtTime(t.createdAt) } }),
    col.display({ id: "actions", header: "", enableHiding: false, cell: (c) => tokenState(c.row.original) === "aktiv" && <button type="button" className="ghost" onClick={() => revoke(c.row.original)}>Widerrufen</button> }),
  ];

  return (
    <>
      <PageHeader title="Registrierung" subtitle="Neue Geräte aufnehmen: Agent installieren und mit einem kurzlebigen Token registrieren" />
      <ErrorBox error={q.error ?? pkgs.error ?? error} />
      <div className="grid-2">
        <Card title="Bootstrap-Datei (nur für manuelle Installation)">
          <p>Enthält die Adresse des Agent-Ports und das Zertifikat der Geräte-CA – <strong>kein Geheimnis</strong>. Sie wird zusammen mit dem Agenten verteilt; beim MSI ist sie im Befehl enthalten.</p>
          <a className="button" href="/api/v1/agent/bootstrap"><Download size={15} /> bootstrap.json herunterladen</a>
        </Card>
        <Card title="Registrierungstoken und Installationsskript erzeugen">
          {items.length > 0 && <p className="muted">Danach erscheint ein fertiges Skript, das den Agenten lädt, installiert und registriert.</p>}
          <form onSubmit={create}>
            <Field label="Beschreibung"><input name="description" maxLength={200} placeholder="z. B. Rollout Buchhaltung" /></Field>
            <div className="form-grid">
              <Field label="Gültig (Stunden)" hint="1–720"><input name="validHours" type="number" min={1} max={720} defaultValue={24} required /></Field>
              <Field label="Anzahl Geräte" hint="1–10000"><input name="maxUses" type="number" min={1} max={10000} defaultValue={10} required /></Field>
            </div>
            <button type="submit" className="primary" disabled={busy}><KeyRound size={15} /> Token erzeugen</button>
          </form>
        </Card>
      </div>

      {pkgs.data && (
        <Card title="Agent herunterladen">
          {items.length === 0
            ? <p className="muted">Dieses Server-Image enthält keine Agent-Pakete. In den veröffentlichten Images sind sie enthalten.</p>
            : items.map((p) => (
              <p key={p.name}>
                <a className="button" href={packageUrl("", p)} download={p.name}><Download size={15} /> {packageLabel(p)}</a>{" "}
                <span className="muted small">{p.name}, {(p.size / 1e6).toFixed(1).replace(".", ",")} MB</span>
              </p>
            ))}
        </Card>
      )}

      {created && (
        <Card title="Neues Token – wird nur jetzt angezeigt" className="token-card">
          <div className="snippet-head"><code className="secret" data-token>{created.token}</code><CopyButton text={created.token} /></div>
          <p className="muted">Gültig bis {fmtTime(created.info.expiresAt)}, für {created.info.maxUses} Gerät(e). Nach dem Schließen der Seite ist der Klartext nicht mehr abrufbar.</p>
          {msi && (() => {
            const ps = windowsScript({ ...created, baseUrl }, msi);
            return <>
              <h3 className="section-title">Windows: fertiges Skript</h3>
              <button type="button" className="primary" onClick={() => saveFile("edgar-install.ps1", "\ufeff" + ps.replaceAll("\n", "\r\n"))}><Download size={15} /> edgar-install.ps1 herunterladen</button>
              <Snippet title="Oder in PowerShell (als Administrator) einfügen" text={ps}
                note="Datei: auf dem Gerät Rechtsklick → „Mit PowerShell ausführen“. Das Skript enthält das Token, deshalb nach Gebrauch löschen." />
            </>;
          })()}
          {debs.length > 0 && (() => {
            const sh = linuxScript({ ...created, baseUrl }, debs);
            return <>
              <h3 className="section-title">Linux (Debian, Ubuntu): fertiges Skript</h3>
              <button type="button" className="primary" onClick={() => saveFile("edgar-install.sh", sh)}><Download size={15} /> edgar-install.sh herunterladen</button>
              <Snippet title="Oder ins Terminal einfügen" text={linuxPaste(sh)} note="Datei: als root mit „bash edgar-install.sh“ ausführen. Das Skript enthält das Token, deshalb nach Gebrauch löschen." />
            </>;
          })()}
          <h3 className="section-title">Windows: einzelne Befehle</h3>
          <Snippet title="Installation per MSI (auch für GPO/Softwareverteilung)"
            text={`msiexec /i ${msi?.name ?? "edgar-agent-x64.msi"} /qn BOOTSTRAP=${created.bootstrapB64} ENROLLTOKEN=${created.token}`}
            note="Der Agent registriert sich beim ersten Start selbst und löscht das Token danach. Ein ausführliches MSI-Protokoll (/l*v) enthält das Token: danach löschen." />
          <Snippet title="Alternativ manuell (PowerShell als Administrator)"
            text={`# edgar-agent.exe und bootstrap.json nach C:\\Program Files\\EDGAR\\Agent kopieren, dann:\ncd "C:\\Program Files\\EDGAR\\Agent"\n.\\edgar-agent.exe enroll --bootstrap .\\bootstrap.json --token ${created.token}\n.\\edgar-agent.exe service install\n.\\edgar-agent.exe status`} />
          <h3 className="section-title">Linux: einzelne Befehle</h3>
          <Snippet title="Einzelnes Gerät (Terminal)"
            text={`sudo apt install ./edgar-agent_${debs[0]?.version ?? "<version>"}_amd64.deb\nsudo edgar-agent enroll --bootstrap-b64 ${created.bootstrapB64} --token ${created.token}\nsudo edgar-agent status`}
            note="Das Paket richtet den systemd-Dienst ein; nach der Registrierung startet er neu. Für arm64-Geräte das Paket „…_arm64.deb“ verwenden. Optional für den Software-Kiosk am Desktop: sudo apt install ./edgar-kiosk_<version>_amd64.deb" />
          <Snippet title="Verteilung (Skript, z. B. per SSH/Ansible) – Registrierung beim ersten Start"
            text={`printf '%s' '{"bootstrap":"${created.bootstrapB64}","token":"${created.token}"}' | sudo install -D -m 600 -o root -g root /dev/stdin /etc/edgar-agent/enroll.json\nsudo apt install -y ./edgar-agent_${debs[0]?.version ?? "<version>"}_amd64.deb`}
            note="Der Agent liest /etc/edgar-agent/enroll.json (nur root, Rechte 600), registriert sich und löscht die Datei danach." />
          <button type="button" onClick={() => setCreated(null)}>Ausblenden</button>
        </Card>
      )}

      <h2 className="section-title">Tokens</h2>
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="enrollment-tokens" data={q.data ?? []} columns={columns} getRowId={(t) => t.id} csvName="registrierungstokens"
          initialSort={[{ id: "createdAt", desc: true }]} initialHidden={["createdBy"]} empty="Noch keine Tokens." height="420px" />
      )}
    </>
  );
}
