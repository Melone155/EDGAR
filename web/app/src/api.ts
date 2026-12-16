// Zugriff auf die REST-API des Servers (/api/v1). Ändernde Anfragen
// tragen das CSRF-Token der Sitzung; Fehler kommen einheitlich als ApiError.

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body?: unknown) {
    super(message);
  }
}

let csrfToken = "";
export const setCsrf = (t: string) => { csrfToken = t; };
export const getCsrf = () => csrfToken;

async function parse<T>(res: Response): Promise<T> {
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = (data as { error?: { code?: string; message?: string } }).error;
    throw new ApiError(res.status, e?.code ?? "error", e?.message ?? `Fehler ${res.status}`, data);
  }
  return data as T;
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, credentials: "same-origin", headers, body: body === undefined ? undefined : JSON.stringify(body) });
  // Sitzung abgelaufen (außerhalb der Anmeldeschritte) -> zurück zur Anmeldung
  if (res.status === 401 && !path.startsWith("/api/v1/auth/") && path !== "/api/v1/me") {
    window.dispatchEvent(new Event("edgar:unauthenticated"));
  }
  return parse<T>(res);
}

export const get = <T>(path: string) => api<T>("GET", path);

// upload sendet multipart/form-data (Reihenfolge der Felder bleibt erhalten).
export async function upload<T>(path: string, fields: [string, string | Blob, string?][]): Promise<T> {
  const fd = new FormData();
  for (const [k, v, name] of fields) {
    if (typeof v === "string") fd.append(k, v);
    else fd.append(k, v, name);
  }
  const res = await fetch(path, { method: "POST", body: fd, credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken } });
  return parse<T>(res);
}

// ---- Typen der API (Auszug, wächst mit den Seiten) -----------------------------------

export interface User {
  id: string; username: string; displayName: string; email: string; isActive: boolean;
  totpEnabled: boolean; hasPassword: boolean; sso: boolean; mustChangePassword: boolean;
  createdAt: string; lastLoginAt: string | null;
}

export interface AgentPackage {
  name: string; kind: "agent" | "kiosk"; os: "windows" | "linux"; arch: "amd64" | "arm64";
  version: string; size: number; sha256: string;
}

export type AuthState = "ok" | "mfa_required" | "totp_enrollment_required" | "password_change_required";

export interface Me { state: AuthState; csrfToken: string; authMethod?: string; user?: User }

export interface Device {
  id: string; hostname: string; osFamily: "windows" | "linux" | "darwin"; osName: string; osVersion: string; arch: string;
  agentVersion: string; enrolledAt: string; lastSeenAt: string | null; lastIp: string; revokedAt: string | null;
  updateRing: "standard" | "test"; online: boolean; patchRing?: string;
  mode?: "agent" | "ssh"; // ssh = agentlos (Verwaltung über SSH)
}

export interface JobSummary {
  id: string; kind: "task" | "bundle"; name: string; label: string; stage: string; createdBy: string; createdAt: string;
  counts: Record<string, number>; total: number; source?: "admin" | "kiosk";
}

export interface Execution {
  id: string; jobId: string; deviceId: string; hostname: string; taskName: string; label: string; status: string; message: string;
  createdAt: string; deliveredAt: string | null; startedAt: string | null; finishedAt: string | null; expiresAt: string;
}

// Inventar (Schema 1, siehe internal/agent/inventory/model.go). Nicht erfasste Bereiche fehlen oder sind leer.
export interface Inventory {
  schema: number; collected: string;
  computer?: {
    hostname: string; domain: string; partOfDomain: boolean; manufacturer: string; model: string; serialNumber: string; uuid: string;
    biosVendor: string; biosVersion: string; biosDate: string; mainboard: string; totalMemoryMb: number; loggedOnUser: string;
    virtualization: string; timeZone: string;
  };
  os?: { name: string; version: string; build: string; displayVersion: string; architecture: string; installDate?: string; lastBoot?: string };
  cpus?: { name: string; cores: number; logicalCores: number; maxMhz: number }[] | null;
  memory?: { slot: string; capacityMb: number; speedMhz: number; manufacturer: string; partNumber: string }[] | null;
  disks?: { model: string; sizeGb: number; interface: string; serial: string; mediaType: string }[] | null;
  volumes?: { mount: string; label: string; fileSystem: string; sizeGb: number; freeGb: number }[] | null;
  network?: { description: string; mac: string; ips: string[] | null; gateways: string[] | null; dns: string[] | null; dhcp: boolean }[] | null;
  gpus?: { name: string; driverVersion: string; memoryMb: number }[] | null;
  monitors?: { manufacturer: string; model: string; serial: string }[] | null;
  tpm?: { present: boolean; enabled: boolean; activated: boolean; specVersion: string };
  software?: App[] | null;
  hotfixes?: { id: string; description: string; installedOn: string }[] | null;
  services?: { name: string; displayName: string; state: string; startMode: string; account: string }[] | null;
  errors?: string[];
}

export interface App { name: string; version: string; publisher: string; installDate?: string; source: string; productCode?: string }

export interface DeviceDetail { device: Device; inventory: Inventory | null; inventoryAt: string | null }
// uploadProgress lädt eine Datei mit Fortschrittsanzeige hoch (fetch kennt keinen Upload-Fortschritt).
// Weitere Felder (auch Dateien) stehen in der Reihenfolge von "fields" vor der Datei.
export function uploadProgress<T>(path: string, fields: Record<string, string | File>, file: File, onProgress: (pct: number) => void, signal?: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    for (const [k, v] of Object.entries(fields)) { if (typeof v === "string") fd.append(k, v); else fd.append(k, v, v.name); }
    fd.append("file", file, file.name);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", path);
    xhr.setRequestHeader("X-CSRF-Token", csrfToken);
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100)); };
    xhr.onerror = () => reject(new ApiError(0, "network", "Verbindung unterbrochen"));
    xhr.onabort = () => reject(new ApiError(0, "aborted", "Hochladen abgebrochen"));
    xhr.onload = () => {
      let data: unknown = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch { /* keine JSON-Antwort */ }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(data as T);
      const e = (data as { error?: { code?: string; message?: string } }).error;
      reject(new ApiError(xhr.status, e?.code ?? "error", e?.message ?? `Fehler ${xhr.status}`, data));
    };
    signal?.addEventListener("abort", () => xhr.abort());
    xhr.send(fd);
  });
}

export type Platform = "windows" | "linux" | "darwin";

export interface Task {
  id: string; name: string; folder: string; description: string; platforms: Platform[]; createdBy: string; createdAt: string;
  draft: number; test: number; released: number;
}

export interface Step {
  id: string; type: string; description: string; enabled: boolean; ignoreError: boolean; params: Record<string, unknown>;
  then?: Step[]; else?: Step[];
}

export interface TaskVersion {
  id: string; taskId: string; version: number; status: "draft" | "test" | "released" | "archived"; steps?: Step[]; files: string[];
  comment: string; createdBy: string; createdAt: string; updatedAt: string;
  testBy: string | null; testAt: string | null; releasedBy: string | null; releasedAt: string | null;
}

export interface StepField {
  name: string; label: string; kind: "text" | "textarea" | "code" | "bool" | "number" | "select" | "file" | "list";
  required?: boolean; options?: string[]; default?: unknown; help?: string; vars?: boolean; max?: number;
}

export interface StepType { name: string; label: string; group: string; platforms: Platform[]; fields: StepField[]; container?: boolean; agentless?: boolean }

export interface BundleItem { taskId: string; params: Record<string, string>; continueOnError: boolean; taskName?: string; releasedVersion?: number }

export interface Bundle { id: string; name: string; folder: string; description: string; createdBy: string; createdAt: string; updatedAt: string; items: BundleItem[]; unreleased?: number }

export interface RepoFile { sha256: string; name: string; folder: string; size: number; description: string; uploadedBy: string; uploadedAt: string }

export interface JobResult { jobId: string; executions: string[]; rejected: { deviceId: string; hostname: string; reason: string }[] }
export interface LogEntry { seq: number; ts: string; stepId: string; kind: string; status: string; message: string; data?: unknown }

export interface ExecutionDetail { execution: Execution; logs: LogEntry[]; steps: Step[] }

export const OPEN_STATES = ["pending", "delivered", "running"];
export interface EnrollmentToken { id: string; description: string; createdBy: string; createdAt: string; expiresAt: string; maxUses: number; uses: number; revokedAt: string | null }

export interface AgentRelease {
  id: string; version: string; os: string; arch: string; format: string; fileName: string; sha256: string; size: number; keyId: string;
  uploadedBy: string; uploadedAt: string; rollout: "none" | "test" | "all"; rolloutChangedAt: string | null;
}

export interface AuditEntry {
  seq: number; ts: string; actorType: string; actorId: string; actorName: string; action: string; targetType: string; targetId: string;
  details: unknown; clientIp: string;
}
export interface I18n { de: string; en: string }
export interface KioskBranding { title: I18n; accentColor: string; logoText: string; logo: string; support: I18n }
export interface KioskCategory { id: string; nameDe: string; nameEn: string; sort: number; items: number; updatedAt: string }
export interface KioskItem {
  id: string; categoryId: string; taskId: string; nameDe: string; nameEn: string; descriptionDe: string; descriptionEn: string;
  icon: string; params: Record<string, string>; sort: number; enabled: boolean; updatedAt: string;
  taskName: string; taskPlatforms: Platform[]; releasedVersion: number; runs30d: number;
}
export interface KioskOverview { categories: KioskCategory[]; items: KioskItem[]; branding: KioskBranding; icons: string[] }
export interface KioskCatalog {
  version: string; branding: KioskBranding;
  categories: { id: string; name: I18n; order: number; entries: { id: string; name: I18n; description: I18n; icon: string }[] }[];
}
export interface MaintenanceWindow { days: number[]; start: string; hours: number }
export interface PatchRule { classifications: string[]; delayDays: number }
export interface PatchRing {
  id: string; name: string; sort: number; isDefault: boolean; autoRules: PatchRule[]; window: MaintenanceWindow;
  reboot: "none" | "auto"; rebootDelayMin: number; devices: number; updatedAt: string;
}
export interface PatchSettings { controlWindowsUpdate: boolean; wsusServer: string; aptProxy: string }
export interface ComplianceRing {
  ringId: string; ring: string; devices: number; compliant: number; missingDevices: number; missingApproved: number;
  failedDevices: number; rebootPending: number; noScan: number;
}
export interface ComplianceDevice {
  deviceId: string; hostname: string; osFamily: Platform; ring: string; scannedAt: string | null; rebootPending: boolean; scanError: string;
  missingApproved: number; missingAll: number; failed: number;
}
export interface PatchOverview { rings: PatchRing[]; compliance: ComplianceRing[]; settings: PatchSettings; classifications: string[] }
export interface CatalogItem {
  id: string; platform: Platform; title: string; kb: string; classification: string; severity: string; sizeBytes: number;
  releasedAt: string | null; firstSeen: string; declined: boolean; missing: number; installed: number; failed: number; approvedRings: string[] | null;
}
export interface DeviceUpdateItem { id: string; title: string; kb: string; classification: string; state: "missing" | "installed" | "failed"; message: string; changedAt: string; approved: boolean; declined: boolean }
export interface DeviceUpdateStatus { ring: string; ringId: string; scannedAt: string | null; source: string; rebootPending: boolean; error: string; updates: DeviceUpdateItem[] }
// ---- Schwachstellen ----------------------------------------------------------------
export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export type VulnFeed = { feed: string; lastRun: string | null; lastSuccess: string | null; lastError: string; items: number; needed: boolean };
export type VulnSettings = { osvDebian: boolean; osvUbuntu: boolean; msrc: boolean; nvd: boolean; msrcMonths: number };
export type VulnOverview = {
  overview: { openVulns: number; affectedDevices: number; devices: number; bySeverity: Record<Severity, number>; certain: number; probable: number; fixable: number; feeds: VulnFeed[] };
  settings: VulnSettings;
};
export type VulnRow = {
  id: string; summary: string; severity: Severity; cvss: number | null; published: string | null; url: string; devices: number; certain: boolean;
  items: string[]; fixedBy: string[]; unfixed: boolean; kinds: string[]; firstSeen: string; aliases: string[];
};
export type VulnAffected = {
  deviceId: string; hostname: string; osName: string; kind: "package" | "kb" | "cpe"; confidence: "sicher" | "wahrscheinlich";
  item: string; installed: string; fixedBy: string; firstSeen: string; updateId?: string; approved: boolean;
};
export type VulnDetail = VulnRow & { modified: string | null; kbs: string[]; affected: VulnAffected[] };
export type DeviceVuln = VulnAffected & { vulnId: string; summary: string; severity: Severity; cvss: number | null; url: string };
export type CpeMapping = { id: string; pattern: string; vendor: string; product: string; builtin: boolean; enabled: boolean; matches: number; created: string };
// ---- Sicherheit (Defender, Verschlüsselung) -------------------------------------------
export type SecThreat = { name: string; severity: string; resource: string; detectedAt: string; status: string; active: boolean };
export type SecDefender = {
  enabled: boolean; antivirus: boolean; realTime: boolean; tamperProtection: boolean; mode: string; signatureVersion: string; signatureUpdated: string;
  engineVersion: string; quickScanAt: string; fullScanAt: string; threats: SecThreat[];
  exclusions: { paths: string[]; extensions: string[]; processes: string[] }; schedule: { day: number; time: string; type: string };
};
export type SecVolume = { kind: string; mount: string; device: string; osVolume: boolean; encrypted: boolean; status: string; percent: number; protection: boolean; method: string; protectors: string[]; recoveryIds: string[] };
export type SecState = { collectedAt: string; defender?: SecDefender; volumes: SecVolume[]; tpm?: { present: boolean; ready: boolean; version: string }; errors?: string[] };
export type SecDeviceRow = {
  deviceId: string; hostname: string; osFamily: string; osName: string; collectedAt: string | null;
  defender: string; signatureAgeDays: number | null; signatureVersion: string; lastScan: string | null; activeThreats: number; threats: number;
  encryption: string; encKind: string; encPercent: number; escrow: string; tpm: string; unencryptedDataVolumes: number;
};
export type SecOverview = { devices: number; withState: number; windows: number; defenderOk: number; defenderProblem: number; signaturesOld: number; activeThreats: number; encrypted: number; unencrypted: number; escrowMissing: number; noTpm: number };
export type BitLockerKey = { id: string; deviceId: string; hostname: string; mount: string; protectorId: string; createdAt: string; retiredAt: string | null; revealedCount: number; lastRevealedAt: string | null };
export type SecDeviceDetail = SecDeviceRow & { state: SecState | null; keys: BitLockerKey[] };
// ---- OS-Deployment -------------------------------------------------------------------
export type OsdTemplate = {
  id: string; name: string; os: "windows" | "ubuntu" | "debian"; bootMedia: string; imageMedia: string; imageIndex: number;
  locale: string; keyboard: string; timezone: string; adminUser: string; installDrivers: boolean; productKey: string; updatedAt: string; assignments: number;
};
export type OsdAssignment = {
  id: string; mac: string; uuid: string; hostname: string; templateId: string; template: string; os: string; state: string; progress: number; message: string;
  clientIp: string; deviceId: string | null; domainJoin: boolean; createdBy: string; createdAt: string; startedAt: string | null; finishedAt: string | null; expiresAt: string; lastEventAt: string | null;
};
export type OsdMedium = { path: string; kind: string; distro?: string; files: string[]; size: number; ok: boolean; problems: string[]; kernel?: string; initrd?: string; iso?: string; image?: string };
export type OsdSeen = { mac: string; uuid: string; arch: number; vendor: string; firstSeen: string; lastSeen: string; count: number; device: string };
export type OsdStatus = { running: boolean; ip: string; base: string; proxyDhcp: boolean; version: string; startedAt: string | null; at: string | null; mediaDir: string };
export type OsdOverview = { status: OsdStatus; templates: OsdTemplate[]; assignments: OsdAssignment[]; media: OsdMedium[]; seen: OsdSeen[]; mediaDir: string };
export type OsdEvent = { at: string; stage: string; message: string };

// Agentlose Linux-Geräte (SSH), siehe internal/server/agentless.
export type AgentlessLevel = "inventory" | "manage";
export interface AgentlessTarget {
  deviceId: string; hostname: string; osName: string; address: string; port: number; username: string; level: AgentlessLevel; paused: boolean;
  authorizedKey: string; nextAuthorizedKey?: string; hostKeyType: string; hostKeyFingerprint: string; hostKeySeenFingerprint: string; expectedFingerprint: string;
  inventoryAt: string | null; scanAt: string | null; lastContactAt: string | null; lastError: string; failCount: number; nextTryAt: string | null;
  createdBy: string; createdAt: string; revokedAt: string | null; keyWiped: boolean;
}
export interface AgentlessProbe {
  reachable: boolean; hostKeyType: string; hostKeyFingerprint: string; hostKeyStatus: "confirmed" | "new" | "auto_confirmed" | "changed" | "";
  authOk: boolean; root: "ok" | "missing" | "not_needed"; osName: string; message: string; target: AgentlessTarget | null;
}
