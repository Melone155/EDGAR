// Anmeldung: Erst-Einrichtung, Login (lokal/SSO), zweiter Faktor,
// TOTP-Einrichtung, Pflicht-Passwortwechsel. AuthGate zeigt die App erst
// bei vollständiger Anmeldung.
import { createContext, useCallback, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, get, setCsrf, type Me } from "./api";
import { ErrorBox, Field, Spinner } from "./ui";

interface AuthCtx { me: Me; logout: () => Promise<void>; refresh: () => Promise<void> }
const Ctx = createContext<AuthCtx | null>(null);
export const useAuth = () => {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth außerhalb von AuthGate");
  return c;
};

type View = { kind: "loading" } | { kind: "setup" } | { kind: "login"; notice?: string } | { kind: "auth"; me: Me } | { kind: "error"; error: unknown };

const ssoMessages: Record<string, string> = {
  sso_not_allowed: "Ihr Konto ist für die Plattform nicht freigegeben. Bitte wenden Sie sich an einen Administrator.",
  sso_inactive: "Ihr Konto ist deaktiviert.",
  sso_name_taken: "Ihr Benutzername ist bereits durch ein lokales Konto belegt.",
  sso_state: "Die Anmeldung ist abgelaufen oder wurde abgebrochen. Bitte erneut versuchen.",
  sso_unknown: "Unbekannter Anmeldeanbieter.",
  sso_failed: "Die Anmeldung beim Anbieter ist fehlgeschlagen. Details stehen im Server-Log.",
};

export function AuthGate({ children }: { children: ReactNode }) {
  const [view, setView] = useState<View>({ kind: "loading" });

  const load = useCallback(async (notice?: string) => {
    try {
      const st = await get<{ setupRequired: boolean }>("/api/v1/setup/status");
      if (st.setupRequired) return setView({ kind: "setup" });
      const me = await get<Me>("/api/v1/me");
      setCsrf(me.csrfToken);
      setView({ kind: "auth", me });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setView({ kind: "login", notice });
      else setView({ kind: "error", error: e });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  // Abgelaufene Sitzung irgendwo in der App -> zurück zur Anmeldung
  useEffect(() => {
    // Nur aus der angemeldeten Ansicht: Nach dem Abmelden können noch Antworten (401) eintreffen.
    const h = () => setView((v) => v.kind === "auth" ? { kind: "login", notice: "Sitzung abgelaufen, bitte erneut anmelden." } : v);
    window.addEventListener("edgar:unauthenticated", h);
    return () => window.removeEventListener("edgar:unauthenticated", h);
  }, []);

  const afterAuth = (me: Me) => { setCsrf(me.csrfToken); setView({ kind: "auth", me }); };

  switch (view.kind) {
    case "loading": return <AuthLayout><Spinner /></AuthLayout>;
    case "error": return <AuthLayout><ErrorBox error={view.error} /></AuthLayout>;
    case "setup": return <SetupForm onDone={() => setView({ kind: "login", notice: "Einrichtung abgeschlossen. Bitte melden Sie sich an." })} />;
    case "login": return <LoginForm notice={view.notice} onDone={afterAuth} />;
    case "auth": {
      const me = view.me;
      if (me.state === "mfa_required") return <CodeForm title="Bestätigungscode" text="Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein." path="/api/v1/auth/mfa" onDone={afterAuth} />;
      if (me.state === "totp_enrollment_required") return <EnrollForm onDone={afterAuth} />;
      if (me.state === "password_change_required") return <PasswordForm forced onDone={() => load()} />;
      const logout = async () => {
        try { await api("POST", "/api/v1/auth/logout"); } catch { /* egal */ }
        setCsrf("");
        setView({ kind: "login", notice: "Sie wurden abgemeldet." });
      };
      return <Ctx.Provider value={{ me, logout, refresh: () => load() }}>{children}</Ctx.Provider>;
    }
  }
}

function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-brand"><img className="logo-mark" src="/logo.svg" alt="" /> EDGAR</div>
        {children}
      </div>
    </div>
  );
}

// useForm: gemeinsame Absende-Logik mit Fehleranzeige.
function useSubmit<T>(fn: (data: Record<string, string>) => Promise<T>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const onSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try { await fn(Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>); }
    catch (ex) { setError(ex); }
    finally { setBusy(false); }
  };
  return { busy, error, onSubmit };
}

function SetupForm({ onDone }: { onDone: () => void }) {
  const f = useSubmit(async (d) => {
    if (d.password !== d.password2) throw new Error("Die Passwörter stimmen nicht überein.");
    await api("POST", "/api/v1/setup", { code: d.code, username: d.username, displayName: d.displayName, password: d.password });
    onDone();
  });
  return (
    <AuthLayout>
      <h1>Erst-Einrichtung</h1>
      <p className="muted">Legen Sie den ersten Administrator an. Den Einrichtungscode finden Sie im Server-Log (<code>docker compose logs api</code>).</p>
      <form onSubmit={f.onSubmit}>
        <Field label="Einrichtungscode"><input name="code" required autoComplete="off" autoFocus /></Field>
        <Field label="Benutzername"><input name="username" required autoComplete="username" /></Field>
        <Field label="Anzeigename"><input name="displayName" autoComplete="name" /></Field>
        <Field label="Passwort" hint="mindestens 12 Zeichen"><input name="password" type="password" required autoComplete="new-password" /></Field>
        <Field label="Passwort wiederholen"><input name="password2" type="password" required autoComplete="new-password" /></Field>
        <button type="submit" className="primary block" disabled={f.busy}>Administrator anlegen</button>
        <ErrorBox error={f.error} />
      </form>
    </AuthLayout>
  );
}

function LoginForm({ notice, onDone }: { notice?: string; onDone: (me: Me) => void }) {
  const [providers, setProviders] = useState<{ id: string; name: string }[]>([]);
  const [ssoError] = useState(() => {
    const code = new URLSearchParams(location.search).get("ssoError");
    if (code) history.replaceState(null, "", location.pathname);
    return code ? ssoMessages[code] ?? ssoMessages.sso_failed : null;
  });
  useEffect(() => { get<{ items: { id: string; name: string }[] }>("/api/v1/auth/oidc/providers").then((r) => setProviders(r.items)).catch(() => {}); }, []);
  const f = useSubmit(async (d) => onDone(await api<Me>("POST", "/api/v1/auth/login", { username: d.username, password: d.password })));
  return (
    <AuthLayout>
      <h1>Anmelden</h1>
      {notice && <p className="notice">{notice}</p>}
      <form onSubmit={f.onSubmit}>
        <Field label="Benutzername"><input name="username" required autoComplete="username" autoFocus /></Field>
        <Field label="Passwort"><input name="password" type="password" required autoComplete="current-password" /></Field>
        <button type="submit" className="primary block" disabled={f.busy}>Weiter</button>
        <ErrorBox error={f.error ?? (ssoError ? new Error(ssoError) : null)} />
      </form>
      {providers.length > 0 && (
        <div className="sso">
          <div className="divider"><span>oder</span></div>
          {providers.map((p) => <a key={p.id} className="button secondary block" href={`/api/v1/auth/oidc/${encodeURIComponent(p.id)}/start`}>Anmelden mit {p.name}</a>)}
        </div>
      )}
    </AuthLayout>
  );
}

function CodeForm({ title, text, path, onDone, extra }: { title: string; text: string; path: string; onDone: (me: Me) => void; extra?: ReactNode }) {
  const f = useSubmit(async (d) => onDone(await api<Me>("POST", path, { code: d.code })));
  return (
    <AuthLayout>
      <h1>{title}</h1>
      <p className="muted">{text}</p>
      {extra}
      <form onSubmit={f.onSubmit}>
        <Field label="Code"><input name="code" required inputMode="numeric" autoComplete="one-time-code" autoFocus pattern="[0-9 ]{6,7}" /></Field>
        <button type="submit" className="primary block" disabled={f.busy}>Bestätigen</button>
        <ErrorBox error={f.error} />
      </form>
    </AuthLayout>
  );
}

function EnrollForm({ onDone }: { onDone: (me: Me) => void }) {
  const [enr, setEnr] = useState<{ secret: string; qrPng?: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { api<{ secret: string; qrPng?: string }>("POST", "/api/v1/auth/totp/begin").then(setEnr).catch(setError); }, []);
  if (error) return <AuthLayout><ErrorBox error={error} /></AuthLayout>;
  if (!enr) return <AuthLayout><Spinner /></AuthLayout>;
  return (
    <CodeForm title="Zweiten Faktor einrichten" path="/api/v1/auth/totp/confirm" onDone={onDone}
      text="Scannen Sie den QR-Code mit einer Authenticator-App (z. B. Microsoft Authenticator) und geben Sie den angezeigten Code ein."
      extra={<div className="totp">{enr.qrPng && <img className="qr" src={enr.qrPng} alt="QR-Code für die Authenticator-App" />}<p className="muted small">Oder Schlüssel manuell eingeben:</p><code className="secret">{enr.secret}</code></div>} />
  );
}

export function PasswordForm({ forced, onDone }: { forced?: boolean; onDone: () => void }) {
  const f = useSubmit(async (d) => {
    if (d.newPassword !== d.newPassword2) throw new Error("Die Passwörter stimmen nicht überein.");
    await api("POST", "/api/v1/me/password", { currentPassword: d.currentPassword, newPassword: d.newPassword });
    onDone();
  });
  const form = (
    <form onSubmit={f.onSubmit}>
      <Field label="Aktuelles Passwort"><input name="currentPassword" type="password" required autoComplete="current-password" /></Field>
      <Field label="Neues Passwort" hint="mindestens 12 Zeichen"><input name="newPassword" type="password" required autoComplete="new-password" /></Field>
      <Field label="Neues Passwort wiederholen"><input name="newPassword2" type="password" required autoComplete="new-password" /></Field>
      <button type="submit" className="primary block" disabled={f.busy}>Passwort speichern</button>
      <ErrorBox error={f.error} />
    </form>
  );
  if (!forced) return form;
  return <AuthLayout><h1>Passwort ändern</h1><p className="muted">Bitte vergeben Sie vor der ersten Nutzung ein eigenes Passwort.</p>{form}</AuthLayout>;
}
