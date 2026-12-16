// Audit-Log: unveränderliche, verkettete Protokollierung aller Aktionen.
import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { Download, ShieldCheck } from "lucide-react";
import { api, get, type AuditEntry } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, ErrorBox, PageHeader, Spinner } from "../ui";

const PAGE = 500;

// Deutsche Bezeichnungen der Aktionen (unbekannte erscheinen mit ihrem Schlüssel)
const actionLabel: Record<string, string> = {
  "setup.completed": "Ersteinrichtung abgeschlossen", "auth.login.success": "Anmeldung", "auth.login.failed": "Anmeldung fehlgeschlagen",
  "auth.mfa.failed": "Zweiter Faktor falsch", "auth.logout": "Abmeldung", "auth.totp.enabled": "Zweiter Faktor eingerichtet",
  "admin.user.created": "Administrator angelegt", "admin.user.updated": "Administrator geändert", "admin.user.deactivated": "Administrator deaktiviert",
  "admin.user.password_changed": "Passwort geändert", "setting.changed": "Einstellung geändert", "audit.exported": "Audit-Log exportiert", "audit.verified": "Audit-Log geprüft",
  "enrollment_token.created": "Registrierungstoken erzeugt", "enrollment_token.revoked": "Registrierungstoken widerrufen",
  "device.enrolled": "Gerät registriert", "device.replaced": "Gerät neu registriert", "device.revoked": "Gerät gesperrt", "device.unblocked": "Gerät wieder zugelassen", "device.cert_renewed": "Gerätezertifikat erneuert",
  "device.update_ring": "Update-Ring geändert", "job.created": "Auftrag angelegt", "job.canceled": "Ausführung abgebrochen",
  "agent_release.uploaded": "Agent-Version hochgeladen", "agent_release.rollout": "Agent-Verteilung geändert", "agent_release.deleted": "Agent-Version gelöscht",
  "agent_update.result": "Agent-Update durchgeführt", "repo.file_uploaded": "Datei hochgeladen", "repo.file_deleted": "Datei gelöscht",
  "bundle.created": "Paket angelegt", "bundle.updated": "Paket geändert", "bundle.archived": "Paket archiviert",
  "task.created": "Aufgabe angelegt", "task.draft_saved": "Entwurf gespeichert", "task.version_test": "Version in den Test", "task.version_released": "Version freigegeben",
  "task.version_rejected": "Version abgelehnt", "task.archived": "Aufgabe archiviert",
  "kiosk.category_saved": "Kiosk-Kategorie gespeichert", "kiosk.category_deleted": "Kiosk-Kategorie gelöscht", "kiosk.item_saved": "Kiosk-Eintrag gespeichert",
  "kiosk.item_deleted": "Kiosk-Eintrag gelöscht", "kiosk.branding_saved": "Kiosk-Erscheinungsbild gespeichert",
  "updates.ring_saved": "Update-Ring gespeichert", "updates.ring_deleted": "Update-Ring gelöscht", "updates.ring_assigned": "Update-Ring zugewiesen",
  "osd.template_saved": "OS-Deployment-Vorlage gespeichert", "osd.template_deleted": "OS-Deployment-Vorlage gelöscht", "osd.assignment_created": "Neuinstallation zugewiesen", "osd.assignment_changed": "Neuinstallation geändert", "osd.password_revealed": "Admin-Kennwort (OS-Deployment) angezeigt",
  "security.key_escrowed": "BitLocker-Schlüssel hinterlegt", "security.key_revealed": "BitLocker-Schlüssel angezeigt", "security.action": "Sicherheitsaktion beauftragt",
  "vuln.cpe_mapping": "Software-Zuordnung (Schwachstellen) geändert", "vuln.refresh_requested": "Schwachstellen-Feeds neu laden", "vuln.settings_saved": "Schwachstellen-Einstellungen gespeichert",
  "agentless.created": "Agentloses Gerät angelegt", "agentless.updated": "Agentloses Gerät geändert", "agentless.hostkey_confirmed": "Host-Key bestätigt (agentlos)", "agentless.hostkey_reset": "Host-Key verworfen (agentlos)",
  "agentless.key_rotated": "SSH-Schlüssel erneuert (agentlos)", "agentless.key_promoted": "Neuer SSH-Schlüssel aktiv (agentlos)", "agentless.requested": "Inventar/Update-Suche angefordert (agentlos)",
  "updates.approved": "Updates freigegeben", "updates.unapproved": "Update-Freigabe zurückgenommen", "updates.declined": "Updates abgelehnt", "updates.settings_saved": "Update-Einstellungen gespeichert",
};
const area = (a: string) => a.split(".")[0] ?? a;
const areaLabel: Record<string, string> = {
  setup: "Einrichtung", auth: "Anmeldung", admin: "Administratoren", setting: "Einstellungen", audit: "Audit", enrollment_token: "Registrierung",
  device: "Geräte", job: "Aufträge", kiosk: "Software-Kiosk", updates: "Updates", vuln: "Schwachstellen", security: "Sicherheit", osd: "OS-Deployment", agentless: "Agentlose Geräte", agent_release: "Agent-Updates", agent_update: "Agent-Updates", repo: "Repository", bundle: "Pakete", task: "Aufgaben",
};
const failing = (a: string) => a.endsWith(".failed");
const detailsText = (d: unknown) => (d && typeof d === "object" && Object.keys(d).length ? Object.entries(d as Record<string, unknown>).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join(" · ") : "");

const col = createColumnHelper<AuditEntry>();
const columns = [
  col.accessor("seq", { header: "#", enableGrouping: false, cell: (c) => <code>{c.getValue()}</code>, meta: { label: "Nr.", width: 70 } }),
  col.accessor("ts", { header: "Zeit", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Zeit", csv: (e) => new Date(e.ts).toISOString() } }),
  col.accessor((e) => e.actorName || e.actorType, { id: "actor", header: "Wer", meta: { label: "Wer", filter: "text" } }),
  col.accessor((e) => areaLabel[area(e.action)] ?? area(e.action), { id: "area", header: "Bereich", filterFn: "equalsString", meta: { label: "Bereich", filter: "select", options: [...new Set(Object.values(areaLabel))].map((v) => ({ value: v, label: v })) } }),
  col.accessor((e) => actionLabel[e.action] ?? e.action, {
    id: "action", header: "Aktion", cell: (c) => <span title={c.row.original.action}>{failing(c.row.original.action) ? <Badge tone="bad">{c.getValue()}</Badge> : c.getValue()}</span>,
    meta: { label: "Aktion", filter: "text" },
  }),
  col.accessor((e) => (e.targetType ? `${e.targetType} ${e.targetId}` : ""), { id: "target", header: "Ziel", enableGrouping: false, cell: (c) => <code className="small">{c.getValue()}</code>, meta: { label: "Ziel", filter: "text" } }),
  col.accessor((e) => detailsText(e.details), { id: "details", header: "Details", enableGrouping: false, cell: (c) => <span className="small" title={c.getValue()}>{c.getValue()}</span>, meta: { label: "Details", filter: "text", csv: (e) => JSON.stringify(e.details ?? {}) } }),
  col.accessor("clientIp", { header: "IP", meta: { label: "IP", filter: "text" } }),
];

interface Verify { entries: number; ok: boolean; brokenAt?: number; reason?: string }

export function Audit() {
  const q = useInfiniteQuery({
    queryKey: ["audit"], initialPageParam: 0,
    queryFn: ({ pageParam }) => get<{ items: AuditEntry[] }>(`/api/v1/audit?limit=${PAGE}&before=${pageParam}`).then((r) => r.items),
    getNextPageParam: (last) => (last.length < PAGE ? undefined : last[last.length - 1]!.seq),
  });
  const [verify, setVerify] = useState<Verify | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const items = q.data?.pages.flat() ?? [];

  async function check() {
    setVerifying(true); setError(null);
    try { setVerify(await api<Verify>("POST", "/api/v1/audit/verify")); q.refetch(); } catch (e) { setError(e); } finally { setVerifying(false); }
  }

  return (
    <>
      <PageHeader title="Audit-Log" subtitle="Jede Aktion wird fälschungssicher protokolliert (verkettete Prüfsummen, Änderungen in der Datenbank gesperrt)"
        actions={<>
          <button type="button" onClick={check} disabled={verifying}><ShieldCheck size={15} /> {verifying ? "Wird geprüft …" : "Integrität prüfen"}</button>
          <a className="button" href="/api/v1/audit/export" title="Gesamtes Log als JSON Lines (Archivierung)"><Download size={15} /> Export (JSONL)</a>
        </>} />
      <ErrorBox error={q.error ?? error} />
      {verify && (verify.ok
        ? <div className="notice ok-notice">✓ Integrität bestätigt: {verify.entries} Einträge, Kette lückenlos und unverändert.</div>
        : <div className="error">✗ Integritätsfehler bei Eintrag {verify.brokenAt}: {verify.reason}</div>)}
      {q.isLoading ? <Spinner /> : (
        <>
          <DataGrid id="audit" data={items} columns={columns} getRowId={(e) => String(e.seq)} csvName="audit"
            initialSort={[{ id: "seq", desc: true }]} initialHidden={["clientIp"]} />
          <div className="load-more">
            <span className="muted small">{items.length} Einträge geladen{q.hasNextPage ? "" : " (alle)"} · Suche und Filter wirken auf die geladenen Einträge</span>
            {q.hasNextPage && <button type="button" onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage}>{q.isFetchingNextPage ? "Lädt …" : `Ältere laden (${PAGE})`}</button>}
          </div>
        </>
      )}
    </>
  );
}
