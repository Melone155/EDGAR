# Architektur

Dieses Dokument beschreibt den aktuellen Stand der Software. Wichtige Entwurfsentscheidungen stehen in Abschnitt 8.

## 1. Überblick

```
 Admin-Browser / Admin-Client ──HTTPS──► Reverse Proxy (Firma) ──HTTP──► api :8080   (/api/v1, Weboberfläche)
 Agent (Windows, Debian, Ubuntu) ─TLS 1.3 + Gerätezertifikat──────────► api :8443   (/agent/v1, WebSocket)
 Kiosk-App (Benutzer) ──Named Pipe / Unix-Socket──► Agent (lokal)
 Windows-Update-Downloads ──HTTP──► update-cache :80        apt ──► apt-cache :3142 (optional)
 PXE-Client (VLAN) ──DHCP-Proxy 67/4011, TFTP 69, HTTP 8090──► osd (Host-Netz, Profil "osd")

 ┌──────────── Docker Compose (ein Linux-Host) ─────────────────────────────────┐
 │ postgres   PostgreSQL 17, nur internes Netz + 127.0.0.1 des Hosts            │
 │ api        edgar-server serve --role=api      (Web-API, Agent-Port)          │
 │ worker     edgar-server serve --role=worker   (Feeds, Abgleich, Aufräumen)   │
 │ backup     täglicher pg_dump + Dateispiegel nach ./backup                    │
 │ update-cache, apt-cache (optional), osd (optional)                           │
 │ Volumes: pgdata (Datenbank), edgardata (Repository, Agent-Pakete)            │
 └──────────────────────────────────────────────────────────────────────────────┘
```

Alle Server-Rollen sind **dasselbe Programm** (`cmd/edgar-server`) mit unterschiedlichem Startparameter. Dazu kommen Konsolenbefehle für Migration, Wiederherstellungsprüfung und Notfallzugang.

## 2. Komponenten und Quelltext

| Komponente | Verzeichnis | Aufgabe |
|---|---|---|
| Web-API | `internal/server/httpapi` | REST `/api/v1` (`docs/openapi.yaml`), Anmeldung, CSRF, Sicherheits-Header, Auslieferung der Oberfläche |
| Agent-Schnittstelle | `internal/server/agentapi` | Registrierung, Zertifikatserneuerung, WebSocket-Kanal (Hub), Inventar, Dateien, Kiosk, Updates, Sicherheit |
| Fachdienste | `internal/server/{auth,devices,taskstore,jobs,repo,releases,kiosk,patches,vuln,security,osd,agentless}` | Logik und Datenbankzugriff je Modul |
| Querschnitt | `internal/server/{audit,crypt,pki,config,db}` | Audit-Hash-Kette, Verschlüsselung, Geräte-CA, Konfiguration, Migrationen |
| Wiederherstellungsprüfung | `internal/server/restorecheck` | `edgar-server restore-check` |
| OSD-Protokolle | `internal/osd/{dhcp,tftp}` | DHCP-Proxy, TFTP |
| Protokoll Agent ↔ Server | `internal/agentproto` | Nachrichten und Pfade (versioniert) |
| Agent | `cmd/edgar-agent`, `internal/agent/*` | Dienst/Daemon: Verbindung, Inventar, Ausführung, Updates, Sicherheit, Kiosk-IPC, Selbstupdate |
| Kiosk-IPC | `internal/kioskipc` | lokales Protokoll Agent ↔ Kiosk (inkl. PIN-Abfrage) |
| Aufgaben-Schritte | `internal/tasks` | Schritt-Typen, Validierung (gemeinsam für Server und Agent) |
| Weboberfläche | `web/app` | React/TypeScript, mit esbuild gebaut und in das Server-Programm eingebettet |
| Admin-Client, Kiosk | `desktop/admin`, `desktop/kiosk` | Wails (Go + System-WebView) |
| Pakete | `deploy/msi`, `deploy/deb` | MSI (WiX v5, in der CI), .deb |

## 3. Datenhaltung

- **PostgreSQL**: alle Stamm-, Inventar-, Auftrags-, Update-, Schwachstellen-, Sicherheits- und Audit-Daten. Die Migrationen (`internal/server/db/migrations`) laufen nur vorwärts, jede mit Prüfsumme, und werden beim Start der API angewendet.
- **Datenvolume** `/var/lib/edgar`:
  - `repo/<sha256>`: Repository-Dateien
  - `releases/<sha256>.<format>`: Agent-Pakete
  - `osd/media`: Installationsmedien (nur lesend eingebunden)
- **Verschlüsselt in der Datenbank** (AES-256-GCM, Schlüssel je Zweck per HKDF aus dem Master-Key abgeleitet):

  | Daten | Tabelle | Zusatzbindung (AAD) |
  |---|---|---|
  | CA-Schlüssel | `pki_ca` | – |
  | Auftrags-Signaturschlüssel (Ed25519) | `job_signing_key` | – |
  | TOTP-Schlüssel | `admin_user` | Benutzer-ID |
  | BitLocker-Wiederherstellungskennwörter, Envelope | `bitlocker_key` | Gerät + Schutzvorrichtung bzw. Datensatz |
  | OSD-Geheimnisse | `osd_assignment` | Zuweisung |

- **Nur als Hash**: Sitzungs-, Registrierungs- und Installations-Tokens (SHA-256), Passwörter (Argon2id).
- **Audit-Log**: HMAC-SHA256-Kette (Schlüssel aus dem Master-Key). Ein Datenbank-Trigger verbietet Änderungen und Löschungen.

## 4. Abläufe

**Registrierung eines Agenten:**
1. Der Agent erhält Bootstrap-Daten (Server-URL, CA) und Registrierungstoken, normalerweise eingebaut ins heruntergeladene MSI/.deb (`internal/server/agentpkg`).
2. Er erzeugt ein Schlüsselpaar und sendet einen CSR mit dem Token.
3. Der Server prüft das Token (Ablauf, Nutzungszahl) und stellt das Gerätezertifikat aus.
4. Danach läuft jede Anfrage mit dem Gerätezertifikat. Bei jeder Anfrage gleicht der Server mit der Datenbank ab (Sperre wirkt sofort).

**Auftrag:**
1. Ein Admin gibt eine Aufgabenversion frei. Nur freigegebene Versionen sind ausführbar.
2. Beim Auftrag erzeugt der Server je Gerät ein Manifest: Schritte, Dateien mit SHA-256, Ablauf, Nonce. Das Manifest wird mit Ed25519 signiert.
3. Der Server stößt den Agenten über den WebSocket an.
4. Der Agent prüft Signatur, Gerät, Ablauf und Nonce, lädt die Dateien und prüft deren Hash.
5. Er führt die Schritte aus und meldet das Protokoll.

Schnellaktionen (Sicherheit) und Kiosk-Starts laufen als derselbe signierte Auftragstyp.

**Updates:**
- Der Agent meldet verfügbare Updates (Windows Update Agent bzw. apt).
- Der Admin gibt sie je Ring frei.
- Der Agent installiert nur Freigegebenes, im Wartungsfenster des Rings. Downloads laufen über den Cache.

**Schwachstellen:** Der Worker lädt täglich OSV (Debian/Ubuntu), MSRC (Windows-KB) und NVD (CPE, Drittsoftware) und gleicht alle 10 Minuten mit Inventar und Update-Stand ab. Die Feeds lösen keine Ausführung aus.

**BitLocker:** Der Agent hinterlegt das Wiederherstellungskennwort, und der Server bestätigt es nach Probe-Entschlüsselung. Erst dann verschlüsselt der Agent. Jeder Abruf eines Kennworts braucht einen Grund und erzeugt einen Audit-Eintrag.

**OS-Deployment:**
1. Ein Admin legt eine Zuweisung an (MAC/UUID → Vorlage).
2. Der OSD-Dienst antwortet nur dieser Kombination auf PXE: signierte Bootloader, Secure Boot bleibt an.
3. Antwortdateien, Images und Agent gibt es nur mit dem Token der Installation.
4. Die Zuweisung ist fertig, wenn sich der Agent mit dem Einmal-Registrierungstoken meldet.

## 5. Schlüssel und Zertifikate

| Schlüssel | Ort | Wechsel |
|---|---|---|
| Master-Key (32 Byte) | `secrets/master_key` (Docker-Secret), Kopie im Passwort-Tresor | kein Werkzeug (siehe Sicherheitsprüfung R2) |
| Datenbank-Passwort | `secrets/db_password` | Datei + Postgres-Passwort ändern |
| Geräte-CA (ECDSA) | Datenbank, verschlüsselt | lange Laufzeit. Ein Wechsel heißt: alle Agenten neu registrieren |
| Server-Zertifikat Agent-Port | wird beim Start aus der CA erzeugt (`EDGAR_AGENT_HOSTS`) | automatisch |
| Gerätezertifikate | Agent (nur SYSTEM/root lesbar) | automatische Erneuerung durch den Agenten |
| Auftrags-Signaturschlüssel (Ed25519) | Datenbank, verschlüsselt | – |
| SSH-Schlüssel agentloser Geräte (Ed25519, je Gerät) | Datenbank (`ssh_target`), verschlüsselt, AAD = Geräte-ID | in der Oberfläche, mit Übergang (alter Schlüssel gilt bis zur ersten Anmeldung des neuen) |
| Update-Signaturschlüssel (Ed25519) | **Build-Rechner**, nicht auf dem Server | neuen öffentlichen Schlüssel zusätzlich in `EDGAR_UPDATE_PUBLIC_KEYS` |
| Codesignatur MSI | Build-Rechner (PFX, eigenes Zertifikat) | – |
| TLS Weboberfläche | Reverse Proxy | bei Ihnen |

## 6. Ports

| Port | Dienst | Richtung | Hinweis |
|---|---|---|---|
| 8080/tcp | api (Web/API) | Reverse Proxy → Host | nicht direkt für Clients freigeben |
| 8443/tcp | api (Agent) | Agenten → Host | TLS-Passthrough, **nicht** am Proxy terminieren |
| 80/tcp | update-cache | Clients → Host | nur bei DNS-Umleitung der Update-Domains |
| 3142/tcp | apt-cache | Linux-Clients → Host | optional |
| 5432/tcp | postgres | nur 127.0.0.1 | für den OSD-Dienst im Host-Netz |
| 67, 4011/udp · 69/udp · 8090/tcp | osd | PXE-VLAN → Host | nur Profil `osd`, nur im PXE-VLAN |
| 22/tcp | worker (SSH) | Host → agentlose Linux-Geräte | ausgehend; nur bei agentlosen Geräten |

## 7. Betriebliche Eigenschaften

- **Zustand:** nur in PostgreSQL und im Datenvolume. API und Worker sind zustandslos, bis auf den Hub der Agent-Verbindungen im Speicher der API. Darum gibt es genau eine API-Instanz.
- **Agentlose Geräte** (Worker, jede Minute): verbindet sich nur bei fälliger Arbeit (Auftrag, Inventar/Suche älter als 6 h oder angefordert, Installation im Wartungsfenster), höchstens 8 Geräte gleichzeitig, eine Verbindung je Gerät. Abbruch eines Auftrags über `execution.cancel_requested_at`.
- **Aufräumen** (Worker, alle 10 min): abgelaufene Sitzungen, abgelaufene Aufträge, Ausführungsprotokolle älter als 30 Tage, Update-Daten.
- **Health:** `/healthz` (Prozess lebt), `/readyz` (Datenbank erreichbar), Docker-Healthcheck. OSD-Lebenszeichen in der Oberfläche.
- **Logs:** JSON auf stdout. Das Zugriffslog enthält Methode, Pfad ohne Query, Status, Dauer, IP und Request-ID, keine Header oder Bodies.

## 8. Entwurfsentscheidungen

| Ursprünglicher Entwurf | Umsetzung | Grund |
|---|---|---|
| gRPC zwischen Agent und Server | HTTPS + WebSocket (JSON), mTLS | einfacher, gleichwertig sicher |
| NATS JetStream als Warteschlange | entfällt. Aufträge stehen in PostgreSQL, die Benachrichtigung läuft über den Hub | für eine Instanz unnötig |
| Volume `keys` für CA und Auftragsschlüssel | verschlüsselt in der Datenbank | ein Sicherungsweg weniger. Der Master-Key bleibt getrennt (Secret) |
| `/metrics` (Prometheus) | noch nicht vorhanden | Überwachung über Healthchecks, Logs und `backup/LAST_SUCCESS`. Bei Bedarf nachrüsten |
| SQLite im Agenten | Dateien im geschützten Datenordner | reicht für Warteschlange und Zustand |
| macOS-Agent/MDM | zurückgestellt | kein Apple Developer ID |
