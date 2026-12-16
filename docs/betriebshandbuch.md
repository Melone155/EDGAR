# Betriebshandbuch

Für den Betrieb des Server-Stacks. Installation: `docs/installation.md` · Architektur: `docs/architektur.md` · Störungen: `docs/notfallhandbuch.md`.

## 1. Betriebsvoraussetzungen
- Linux-VM mit Docker Engine und Compose-Plugin, **NTP** aktiv (Zeitstempel im Audit-Log, TOTP, Zertifikate).
- Ressourcen (Richtwert 500 Geräte):
  - 4 vCPU, 8 GB RAM
  - 100 GB für System, Datenbank und Repository
  - zusätzlich Update-Cache (`EDGAR_CACHE_MAX_SIZE`, Standard 200 GB) und OSD-Medien (ca. 20 GB je Windows-Image)
- Reverse Proxy mit Firmenzertifikat für die Weboberfläche. Agent-Port 8443 per TLS-Passthrough oder direkt, **nicht** am Proxy terminieren.
- Agentlose Linux-Geräte: ausgehend vom Host zu den Zielsystemen TCP 22 (bzw. eingetragener Port), siehe `agentlos-ssh.md`.
- VM- bzw. Host-Sicherung **verschlüsselt**, Zeitfenster nach `EDGAR_BACKUP_TIME`.
- Zugriff auf den Host nur für die EDGAR-Administratoren: SSH mit Schlüssel und sudo-Protokoll. Wer Root hat, hat alle Schlüssel (siehe Sicherheitsprüfung T18).

## 2. Dienste

| Dienst | Start/Stopp | Hinweis |
|---|---|---|
| Gesamter Stack | `docker compose up -d` / `docker compose down` | `down` behält Volumes. **Nie** `down -v` (löscht Datenbank und Repository) |
| Einzelner Dienst | `docker compose restart api` | api: Agenten verbinden sich nach kurzer Zeit neu |
| Update-Cache | läuft im Standard-Stack | nur wirksam mit DNS-Umleitung (README Abschnitt 6) |
| apt-Cache | `docker compose --profile apt-cache up -d` | optional |
| OSD | `docker compose --profile osd up -d osd` | nur im PXE-VLAN, im Normalbetrieb gestoppt lassen, wenn nicht installiert wird |

## 3. Überwachung

| Was | Wie | Schwelle |
|---|---|---|
| API lebt | Docker-Healthcheck (`docker compose ps` → healthy) bzw. `GET /healthz` | sofort |
| Datenbank erreichbar | `GET /readyz` → 200 | sofort |
| Sicherung | Alter von `backup/LAST_SUCCESS` | > 26 h = Alarm |
| Plattenplatz | Host-Monitoring: `/var/lib/docker`, `backup` | > 80 % |
| Agenten online | Oberfläche → Dashboard (Geräte online/offline) | deutlicher Einbruch = Agent-Port/Netz prüfen |
| Feeds | Schwachstellen → Feeds (letzter Lauf, Fehler) | > 2 Tage ohne Erfolg |
| OSD-Dienst | Oberfläche → OS-Deployment (Lebenszeichen) | nur wenn er laufen soll |
| Logs | `docker compose logs`, JSON auf stdout. Am besten an das zentrale Log-System/SIEM weiterleiten (Docker-Logging-Treiber) | Einträge `"level":"ERROR"` |

Das Zugriffslog enthält **keine** Geheimnisse (keine Query-Strings, Header oder Bodies). Jede Fehlermeldung in der Oberfläche nennt eine Request-ID, die sich im Log wiederfindet (`request_id`).

## 4. Regelmäßige Aufgaben

| Intervall | Aufgabe | Wo |
|---|---|---|
| täglich (automatisch) | Dump und Dateispiegel, Aufräumen (Sitzungen, Ausführungen > 30 Tage), Feeds, Abgleich | backup, worker |
| wöchentlich | Dashboard: offline-Geräte, fehlgeschlagene Aufträge, kritische Schwachstellen, Geräte ohne Verschlüsselung/Defender-Problem | Oberfläche |
| wöchentlich | Audit-Log durchsehen (Abruf von BitLocker-Schlüsseln/OSD-Kennwörtern, neue Admins, Notfallzugänge) | Audit-Log |
| monatlich (Patchday) | Ringe durchlaufen: Test → Pilot → Alle | `docs/patch-handbuch.md` |
| monatlich | *Audit-Log → Integrität prüfen*, Export ablegen (Aufbewahrung nach Ihrer Vorgabe) | Audit-Log |
| monatlich | Host-Updates (Betriebssystem, Docker), danach `docker compose ps` | Host |
| vierteljährlich | Admin-Konten prüfen: wer braucht noch Zugang? Deaktivieren statt löschen | Administratoren |
| vierteljährlich | Registrierungsschlüssel erneuern: bisherige Pakete sperren, neu verteilen | Geräte → Agent herunterladen |
| halbjährlich | **Restore-Test** mit Protokoll | `docs/notfallhandbuch.md` Abschnitt 2 |
| jährlich | Master-Key-Kopie im Tresor prüfen (lesbar, aktuell); Notfallhandbuch durchgehen | Tresor |

## 5. EDGAR aktualisieren
1. Änderungsnotiz der neuen Version lesen (Migrationen, neue Einstellungen in `.env.example`).
2. **Vorher sichern:** `docker compose run --rm backup now` und `cat backup/LAST_SUCCESS`. Bei größeren Versionssprüngen zusätzlich einen VM-Snapshot anlegen.
3. Neue Version setzen bzw. bauen:
   - `EDGAR_VERSION=<neu>` in `.env`, dann `docker compose pull`, oder
   - bei selbst gebauten Images: `git pull` und mit `docker-compose.build.yml` neu bauen
4. Starten:
   ```bash
   docker compose up -d
   ```
   Die API wendet Migrationen beim Start an, der Worker wartet darauf.
5. Prüfen:
   - `docker compose ps` (healthy)
   - `docker compose logs api | grep -i migration`
   - Anmeldung, Dashboard
6. Zurück auf die alte Version geht **nur mit der Sicherung von vorher**. Migrationen laufen nur vorwärts, und eine alte Version verweigert den Start auf einer neueren Datenbank.

Agenten werden getrennt aktualisiert (Agent-Updates mit Ringen, `docs/agent-updates.md`). Ältere Agenten funktionieren mit neueren Servern, solange die Protokollversion gleich bleibt.

## 6. Kapazität und Aufbewahrung
- Ausführungsprotokolle werden nach 30 Tagen gelöscht. Das Audit-Log wird **nicht** automatisch gelöscht, denn Lücken würden die Hash-Kette brechen.
- Repository: Dateien unter *Aufgaben → Repository* löschen, sobald keine Aufgabe sie mehr nutzt. Im Backup-Spiegel bleiben sie noch `EDGAR_BACKUP_KEEP_DAYS` Tage erhalten.
- Agent-Pakete: alte Versionen unter *Agent-Updates* löschen, sobald kein Gerät sie mehr hat.
- Docker-Images: nach Updates `docker image prune`.

## 7. Zertifikate und Schlüssel
- **Gerätezertifikate** erneuern die Agenten automatisch. Ein Gerät, das sehr lange offline war, kann ein abgelaufenes Zertifikat haben. Es wird dann neu registriert (neues Token).
- **Server-Zertifikat des Agent-Ports** entsteht bei jedem Start aus der Geräte-CA. Neue Namen oder IPs gehören in `EDGAR_AGENT_HOSTS`, danach `docker compose up -d api`.
- **Firmenzertifikat am Reverse Proxy:** Ablauf überwachen (Ihr Prozess).
- **Codesignatur-Zertifikat** (MSI): Ablaufdatum im Kalender. Mit einem Zeitstempel signierte Pakete bleiben gültig.
- **Master-Key:** nie ändern, ohne das Notfallhandbuch (Abschnitt 4e) gelesen zu haben. Ein Wechsel bedeutet einen Neuaufbau.

## 8. Konsolenbefehle

| Befehl | Zweck |
|---|---|
| `docker compose run --rm --no-deps api restore-check [--quick]` | Wiederherstellung bzw. Konsistenz prüfen (nur lesend). Eignet sich auch als monatliche Stichprobe |
| `docker compose run --rm --no-deps api admin-recover <name>` | Notfallzugang (Notfallhandbuch Abschnitt 3) |
| `docker compose run --rm --no-deps api migrate` | nur Migrationen anwenden |
| `docker compose run --rm backup now` | sofort sichern |
| `docker compose logs api \| grep -i einrichtungscode` | Code der Erst-Einrichtung (nur solange kein Admin existiert) |
