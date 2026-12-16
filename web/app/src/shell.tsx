// Rahmen der App: Seitenleiste, Kopfzeile, Inhaltsbereich.
import { NavLink, Outlet } from "react-router-dom";
import { Activity, Boxes, Bug, Download, HardDriveDownload, Lock, Store, ShieldAlert, ClipboardList, FolderArchive, LayoutDashboard, LogOut, Monitor, PackageCheck, ScrollText, ShieldCheck, Terminal, Users } from "lucide-react";
import { useState, type ComponentType } from "react";
import { PasswordForm, useAuth } from "./auth";
import { Modal } from "./ui";

interface NavItem { to: string; label: string; icon: ComponentType<{ size?: number }> }
const sections: { title?: string; items: NavItem[] }[] = [
  { items: [{ to: "/", label: "Übersicht", icon: LayoutDashboard }, { to: "/geraete", label: "Geräte", icon: Monitor }, { to: "/agentlos", label: "Agentlose Geräte", icon: Terminal }] },
  { title: "Softwareverteilung", items: [
    { to: "/aufgaben", label: "Aufgaben", icon: ClipboardList },
    { to: "/pakete", label: "Aufgabenpakete", icon: Boxes },
    { to: "/auftraege", label: "Aufträge", icon: Activity },
    { to: "/repository", label: "Repository", icon: FolderArchive },
    { to: "/kiosk", label: "Software-Kiosk", icon: Store },
    { to: "/os-deployment", label: "OS-Deployment", icon: HardDriveDownload },
  ] },
  { title: "Sicherheit", items: [
    { to: "/updates", label: "Updates", icon: ShieldAlert },
    { to: "/schwachstellen", label: "Schwachstellen", icon: Bug },
    { to: "/sicherheit", label: "Defender & Verschlüsselung", icon: Lock },
  ] },
  { title: "Verwaltung", items: [
    { to: "/registrierung", label: "Agent herunterladen", icon: Download },
    { to: "/agent-updates", label: "Agent-Updates", icon: PackageCheck },
    { to: "/administratoren", label: "Administratoren", icon: Users },
    { to: "/audit", label: "Audit-Log", icon: ScrollText },
  ] },
];

export function Shell() {
  const { me, logout } = useAuth();
  const [account, setAccount] = useState(false);
  const [changed, setChanged] = useState(false);
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><img className="logo-mark" src="/logo.svg" alt="" /><span>EDGAR</span></div>
        <nav>
          {sections.map((s, i) => (
            <div key={i} className="nav-section">
              {s.title && <div className="nav-title">{s.title}</div>}
              {s.items.map((it) => (
                <NavLink key={it.to} to={it.to} end={it.to === "/"} className={({ isActive }) => "nav-item" + (isActive ? " active" : "")}>
                  <it.icon size={18} /> <span>{it.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot muted small"><ShieldCheck size={14} /> Alle Aktionen werden protokolliert</div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="grow" />
          <button type="button" className="ghost user" title="Mein Konto" onClick={() => { setChanged(false); setAccount(true); }}>{me.user?.displayName || me.user?.username}</button>
          <button className="ghost" onClick={logout} title="Abmelden"><LogOut size={16} /> Abmelden</button>
        </header>
        <main className="content"><Outlet /></main>
        {account && (
          <Modal title="Mein Konto" onClose={() => setAccount(false)}>
            <p className="muted">Angemeldet als <strong>{me.user?.username}</strong>{me.authMethod === "oidc" || me.user?.sso ? " über SSO" : ""}.</p>
            {me.user?.sso || !me.user?.hasPassword ? <p className="muted">Das Passwort wird beim SSO-Anbieter verwaltet.</p>
              : changed ? <div className="notice">Passwort geändert.</div> : <PasswordForm onDone={() => setChanged(true)} />}
          </Modal>
        )}
      </div>
    </div>
  );
}
