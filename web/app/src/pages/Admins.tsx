// Administratoren: alle haben volle Rechte. Anlegen, (de)aktivieren, zweiten Faktor zurücksetzen.
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { UserPlus } from "lucide-react";
import { api, get, type User } from "../api";
import { useAuth } from "../auth";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { Badge, Card, ErrorBox, Field, Modal, PageHeader, Spinner } from "../ui";

export function Admins() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["admins"], queryFn: () => get<{ items: User[] }>("/api/v1/admins").then((r) => r.items) });
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  async function act(u: User, path: string, confirmText: string, msg: string) {
    if (!window.confirm(confirmText)) return;
    setError(null); setNotice("");
    try { await api("POST", `/api/v1/admins/${u.id}/${path}`); setNotice(msg); await qc.invalidateQueries({ queryKey: ["admins"] }); } catch (e) { setError(e); }
  }

  const col = createColumnHelper<User>();
  const columns = [
    col.accessor("username", { header: "Benutzer", enableGrouping: false, cell: (c) => <><strong>{c.getValue()}</strong>{c.row.original.id === me.user?.id && <span className="muted"> (Sie)</span>}</>, meta: { label: "Benutzer", filter: "text" } }),
    col.accessor("displayName", { header: "Name", enableGrouping: false, meta: { label: "Name", filter: "text" } }),
    col.accessor("email", { header: "E-Mail", enableGrouping: false, meta: { label: "E-Mail", filter: "text" } }),
    col.accessor((u) => (u.sso ? "SSO" : "lokal"), { id: "kind", header: "Anmeldung", filterFn: "equalsString", meta: { label: "Anmeldung", filter: "select", options: ["lokal", "SSO"].map((v) => ({ value: v, label: v })) } }),
    col.accessor((u) => (u.sso ? "beim Anbieter" : u.totpEnabled ? "eingerichtet" : "ausstehend"), {
      id: "mfa", header: "2. Faktor", cell: (c) => <Badge tone={c.getValue() === "ausstehend" ? "warn" : "ok"}>{c.getValue()}</Badge>, meta: { label: "2. Faktor" },
    }),
    col.accessor((u) => (u.isActive ? "aktiv" : "deaktiviert"), {
      id: "active", header: "Status", filterFn: "equalsString", cell: (c) => <Badge tone={c.getValue() === "aktiv" ? "ok" : "bad"}>{c.getValue()}</Badge>,
      meta: { label: "Status", filter: "select", options: ["aktiv", "deaktiviert"].map((v) => ({ value: v, label: v })) },
    }),
    col.accessor((u) => u.lastLoginAt ?? "", { id: "lastLogin", header: "Letzte Anmeldung", enableGrouping: false, cell: (c) => fmtTime(c.row.original.lastLoginAt), meta: { label: "Letzte Anmeldung", csv: (u) => fmtTime(u.lastLoginAt) } }),
    col.accessor("createdAt", { header: "Angelegt", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Angelegt", csv: (u) => fmtTime(u.createdAt) } }),
    col.display({
      id: "actions", header: "", enableHiding: false,
      cell: (c) => {
        const u = c.row.original;
        if (u.id === me.user?.id) return null;
        return (
          <span className="actions">
            {u.isActive
              ? <button type="button" className="ghost" onClick={() => act(u, "deactivate", `${u.username} deaktivieren? Laufende Sitzungen werden beendet.`, `${u.username} deaktiviert.`)}>Deaktivieren</button>
              : <button type="button" className="ghost" onClick={() => act(u, "activate", `${u.username} wieder aktivieren?`, `${u.username} aktiviert.`)}>Aktivieren</button>}
            {!u.sso && u.totpEnabled && <button type="button" className="ghost" onClick={() => act(u, "reset-mfa", `Zweiten Faktor von ${u.username} zurücksetzen? Er muss ihn bei der nächsten Anmeldung neu einrichten.`, `Zweiter Faktor von ${u.username} zurückgesetzt.`)}>2. Faktor zurücksetzen</button>}
          </span>
        );
      },
    }),
  ];

  return (
    <>
      <PageHeader title="Administratoren" subtitle="Alle Administratoren haben volle Rechte. Jede Aktion steht im Audit-Log."
        actions={<button type="button" className="primary" onClick={() => setCreating(true)}><UserPlus size={15} /> Administrator anlegen</button>} />
      <ErrorBox error={q.error ?? error} />
      {notice && <div className="notice">{notice}</div>}
      {q.isLoading ? <Spinner /> : (
        <DataGrid id="admins" data={q.data ?? []} columns={columns} getRowId={(u) => u.id} csvName="administratoren"
          initialSort={[{ id: "username", desc: false }]} initialHidden={["email", "createdAt"]} height="520px" />
      )}
      <Card title="Hinweise" className="muted-card">
        <ul className="small muted">
          <li>Neue lokale Administratoren müssen bei der ersten Anmeldung ihr Passwort ändern und den zweiten Faktor (TOTP) einrichten.</li>
          <li>SSO-Administratoren (OIDC, z. B. Pocket ID oder Entra ID) werden bei der ersten Anmeldung angelegt, wenn der Anbieter sie zulässt; der zweite Faktor liegt beim Anbieter.</li>
          <li>Das eigene Konto kann hier nicht deaktiviert werden. Das eigene Passwort ändern Sie oben rechts über Ihren Namen.</li>
        </ul>
      </Card>
      {creating && <CreateAdmin onClose={() => setCreating(false)} onDone={(u) => { setCreating(false); setNotice(`${u.username} angelegt. Startpasswort bitte auf sicherem Weg übermitteln.`); qc.invalidateQueries({ queryKey: ["admins"] }); }} />}
    </>
  );
}

function CreateAdmin({ onClose, onDone }: { onClose: () => void; onDone: (u: User) => void }) {
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    if (d.initialPassword !== d.initialPassword2) { setError(new Error("Die Passwörter stimmen nicht überein.")); return; }
    setBusy(true); setError(null);
    try { onDone(await api<User>("POST", "/api/v1/admins", { username: d.username, displayName: d.displayName, email: d.email, initialPassword: d.initialPassword })); }
    catch (err) { setError(err); setBusy(false); }
  }
  return (
    <Modal title="Administrator anlegen" onClose={onClose}>
      <form onSubmit={submit} autoComplete="off">
        <Field label="Benutzername *"><input name="username" required maxLength={64} autoFocus /></Field>
        <Field label="Anzeigename"><input name="displayName" maxLength={200} /></Field>
        <Field label="E-Mail"><input name="email" type="email" maxLength={254} /></Field>
        <Field label="Startpasswort *" hint="mindestens 12 Zeichen; muss bei der ersten Anmeldung geändert werden"><input name="initialPassword" type="password" required minLength={12} autoComplete="new-password" /></Field>
        <Field label="Startpasswort wiederholen *"><input name="initialPassword2" type="password" required autoComplete="new-password" /></Field>
        <ErrorBox error={error} />
        <div className="modal-actions"><button type="button" onClick={onClose}>Abbrechen</button><button type="submit" className="primary" disabled={busy}>Anlegen</button></div>
      </form>
    </Modal>
  );
}
