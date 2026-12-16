// Eingebaute Kiosk-Symbole – dieselben Linienpfade wie in der Kiosk-App
// (desktop/kiosk/frontend/app.js). Nur feste Konstanten, keine Fremdinhalte.
const PATHS: Record<string, string> = {
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 2.5 15.3 0 18M12 3c-2.5 2.7-2.5 15.3 0 18"/>',
  printer: '<path d="M7 9V4h10v5"/><rect x="4" y="9" width="16" height="7" rx="2"/><path d="M7 14h10v6H7z"/>',
  archive: '<rect x="4" y="4" width="16" height="5" rx="1"/><path d="M5 9v10h14V9M10 13h4"/>',
  file: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13 7l4 4"/>',
  alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.5"/>',
  shield: '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/>',
  box: '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M4 7.5l8 4.5 8-4.5M12 12v9"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.5-3.5 3.2-5.5 6.5-5.5s6 2 6.5 5.5"/><circle cx="17" cy="9" r="2.5"/><path d="M16 14.5c2.8 0 5 1.6 5.5 4.5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5"/><path d="M4 19h16"/>',
  tool: '<path d="M14.5 5.5a4 4 0 0 0 4.9 4.9L21 12l-9 9-3-3 9-9-1.6-1.6a4 4 0 0 1-1-4.9z" transform="translate(-2 -1)"/>',
};

export const isImage = (s: string) => /^data:image\/(png|svg\+xml|jpeg|webp);base64,/.test(s);

export function KioskIcon({ icon, size = 24 }: { icon: string; size?: number }) {
  if (isImage(icon)) return <img src={icon} alt="" width={size} height={size} style={{ objectFit: "contain" }} />;
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} aria-hidden fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round"
      dangerouslySetInnerHTML={{ __html: PATHS[icon] ?? PATHS.box! }} />
  );
}

export const iconLabels: Record<string, string> = {
  box: "Paket", monitor: "Bildschirm", grid: "Anwendungen", globe: "Browser/Internet", printer: "Drucker", archive: "Archiv",
  file: "Dokument", edit: "Bearbeiten", alert: "Warnung", shield: "Sicherheit", refresh: "Aktualisieren", mail: "E-Mail",
  users: "Team", key: "Zugang", download: "Download", tool: "Werkzeug",
};

// readImage liest eine Bilddatei als data:-URL (Größenprüfung wie im Server).
export function readImage(f: File): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!/^image\/(png|svg\+xml|jpeg|webp)$/.test(f.type)) return reject(new Error("Bitte PNG, SVG, JPEG oder WebP wählen."));
    if (f.size > 70_000) return reject(new Error("Das Bild ist zu groß (höchstens ca. 70 KB)."));
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error("Datei nicht lesbar."));
    r.readAsDataURL(f);
  });
}
