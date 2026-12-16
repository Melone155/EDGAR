// Formatierung für die Oberfläche (deutsch).

export const fmtTime = (s?: string | null) => (s ? new Date(s).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" }) : "–");

export function ago(s?: string | null): string {
  if (!s) return "nie";
  const sec = Math.round((Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 90) return "gerade eben";
  if (sec < 3600) return `vor ${Math.round(sec / 60)} min`;
  if (sec < 86400) return `vor ${Math.round(sec / 3600)} h`;
  if (sec < 30 * 86400) return `vor ${Math.round(sec / 86400)} Tagen`;
  return fmtTime(s);
}

export const fmtSize = (n: number) => (n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

export const statusLabel: Record<string, string> = {
  pending: "wartend", delivered: "zugestellt", running: "läuft", succeeded: "erfolgreich", failed: "fehlgeschlagen",
  skipped: "übersprungen", canceled: "abgebrochen", expired: "abgelaufen", ignored: "Fehler ignoriert", ok: "ok",
  draft: "Entwurf", test: "Test", released: "freigegeben", archived: "archiviert",
};

export const statusTone = (s: string): "ok" | "bad" | "warn" | "" =>
  ["succeeded", "released", "ok"].includes(s) ? "ok" : ["failed", "expired", "canceled"].includes(s) ? "bad" : ["running", "pending", "delivered", "test"].includes(s) ? "warn" : "";

export const osLabel: Record<string, string> = { windows: "Windows", linux: "Linux", darwin: "macOS" };
