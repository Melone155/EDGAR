# Installation auf dem Linux-Docker-Server

Voraussetzungen: Docker Engine mit Compose-Plugin und Internetzugang zum Laden der Images. Der Quellcode wird auf dem Server nicht gebraucht.

## 1. Erstinstallation

```bash
sudo mkdir -p /opt/edgar && sudo chown "$USER" /opt/edgar && cd /opt/edgar
curl -fLO https://raw.githubusercontent.com/Melone155/EDGAR/main/docker-compose.yml
curl -fL -o .env https://raw.githubusercontent.com/Melone155/EDGAR/main/.env.example

# .env bearbeiten: Version, Adresse, Proxy, Backup-Uhrzeit
mkdir -p secrets backup oidc

# Datenbank-Passwort und Master-Key erzeugen (bleiben auf dem Server!)
openssl rand -base64 32 | tr -d '\n' > secrets/db_password
openssl rand -base64 32 | tr -d '\n' > secrets/master_key

# Rechte: Verzeichnis nur für Root/Admin, Dateien für die Container lesbar
sudo chown -R root:root secrets && sudo chmod 700 secrets && sudo chmod 644 secrets/*
chmod 700 backup

docker compose up -d
docker compose ps                    # api: healthy
```

Alle weiteren Befehle laufen in diesem Ordner. Wer die Images selbst bauen möchte, klont das Repository und startet dort mit `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.

## 2. Erst-Einrichtung im Browser

```bash
docker compose logs api | grep -i einrichtungscode
```
Dann `EDGAR_PUBLIC_URL` im Browser öffnen, Code eingeben, ersten Administrator anlegen, anmelden und die Authenticator-App einrichten. Der Code ist nur gültig, solange es keinen Administrator gibt.

## 3. Wichtig

- **Master-Key zusätzlich sichern** (Passwort-Tresor). Ohne ihn sind TOTP-Schlüssel (später auch BitLocker-Schlüssel) unlesbar, und die Integrität des Audit-Logs lässt sich nicht mehr prüfen.
- Eine VM- bzw. Host-Sicherung enthält auch `secrets/`. **Diese Sicherung verschlüsseln.**
- `secrets/`, `oidc/*.secret`, `backup/` und `.env` gehören **nicht** ins Git (`.gitignore`).
- Reverse Proxy: `https://edgar.example.com` → `http://<docker-host>:8080`, mit `X-Forwarded-For`. Die IP des Proxys steht in `EDGAR_TRUSTED_PROXIES`.

## 4. Datensicherung

Der Dienst `backup` erledigt täglich um `EDGAR_BACKUP_TIME` zwei Dinge:
- Er legt einen Datenbank-Dump in `./backup/` ab und löscht Dumps, die älter als `EDGAR_BACKUP_KEEP_DAYS` sind.
- Er spiegelt Repository-Dateien und Agent-Pakete nach `./backup/files/`. Kopiert werden nur neue Dateien, denn die Dateinamen sind Prüfsummen.

**Die Uhrzeit vor das Zeitfenster der VM-Sicherung legen.** So enthält jede VM-Sicherung einen sauberen Datenbankstand mit den passenden Dateien.

```bash
docker compose run --rm backup now          # sofort sichern (Test)
ls -l backup/ && cat backup/LAST_SUCCESS    # Erfolgsmarker für die Überwachung
```

Was zu einer vollständigen Sicherung gehört:
1. `backup/` (Dump und Dateispiegel)
2. `secrets/` (Master-Key, DB-Passwort)
3. `.env` und `oidc/`
4. die Medien unter `osd-media/` (große Dateien, lassen sich aus den Originalquellen neu erzeugen)

Der Master-Key gehört **zusätzlich** in den Passwort-Tresor.

### Wiederherstellung aus Dump und Dateispiegel
```bash
docker compose stop api worker osd
docker compose exec -T postgres sh -c 'dropdb -U edgar edgar && createdb -U edgar edgar'
docker compose exec -T postgres pg_restore -U edgar -d edgar --no-owner < backup/edgar-JJJJMMTT-HHMMSS.dump
# Dateien zurück ins Datenvolume (nur fehlende; Volume-Name = Projektname "edgar" + "_edgardata")
docker run --rm -v edgar_edgardata:/data -v "$PWD/backup/files:/restore:ro" postgres:17-alpine sh -c \
  'mkdir -p /data/repo /data/releases; cp -n /restore/repo/* /data/repo/ 2>/dev/null; cp -n /restore/releases/* /data/releases/ 2>/dev/null; chown -R 65532:65532 /data/repo /data/releases'
docker compose run --rm --no-deps api restore-check     # muss mit "Wiederherstellung in Ordnung" enden
docker compose start api worker
```

### Wiederherstellungsprüfung
`edgar-server restore-check` prüft nur lesend:
- Schema
- Datenstand
- Master-Key: CA- und Auftragsschlüssel, TOTP-, BitLocker- und OSD-Geheimnisse
- Audit-Kette
- jede Repository-Datei und jedes Agent-Paket mit Prüfsumme (`--quick`: nur Größe)

Bei einem Fehler endet die Prüfung mit Exit-Code 1. Voraussetzung ist **derselbe Master-Key** wie zum Zeitpunkt der Sicherung. Das Protokoll des halbjährlichen Restore-Tests steht in `docs/notfallhandbuch.md`.

## 5. SSO (optional)

1. Beim Anbieter eine App bzw. einen Client anlegen.
   - **Redirect-URI:** `https://edgar.example.com/api/v1/auth/oidc/<id>/callback` (`<id>` wie in der Konfiguration, z. B. `pocketid`).
   - Gruppen-Claim aktivieren:
     - **Pocket ID:** Scope `groups`.
     - **Entra ID:** In der App-Registrierung unter „Tokenkonfiguration“ einen Gruppenanspruch hinzufügen. In `allowedGroups` steht dann die **Objekt-ID** der Gruppe.
2. [`deploy/oidc.example.json`](../deploy/oidc.example.json) nach `oidc/oidc.json` kopieren und anpassen. Das Client-Secret kommt in eine eigene Datei, z. B. `oidc/pocketid.secret`, mit `chmod 644`, und gehört **nicht** in die JSON-Datei.
3. Bei internem Zertifikat des Anbieters das Firmen-Root-Zertifikat als `oidc/firmen-root-ca.pem` ablegen.
4. In `.env`: `EDGAR_OIDC_CONFIG_FILE=/etc/edgar/oidc/oidc.json`, danach `docker compose up -d`.

**Regeln:**
- Neue SSO-Admins werden **nur** angelegt, wenn sie in einer der `allowedGroups` sind.
- Die Gruppe wird bei **jeder** Anmeldung erneut geprüft. Wer beim Anbieter aus der Gruppe fliegt, kommt nicht mehr hinein.
- Ein SSO-Konto übernimmt **nie** ein gleichnamiges lokales Konto.
- Den zweiten Faktor bei SSO erzwingt der Anbieter. Bitte dort MFA aktivieren.

## 6. Update-Cache (Windows Update) und apt-Cache (Linux)

**Update-Cache** (Dienst `update-cache`, läuft standardmäßig mit): speichert die Downloads von Windows Update. Aktiviert wird er im **internen DNS**, indem diese Download-Domains auf die IP des Docker-Servers zeigen (z. B. 192.0.2.11):

| DNS-Eintrag (Zone bzw. Platzhalter) | Zweck |
|---|---|
| `*.download.windowsupdate.com`, `download.windowsupdate.com` | Update-Pakete |
| `*.au.download.windowsupdate.com` | automatische Updates |
| `*.dl.delivery.mp.microsoft.com`, `*.delivery.mp.microsoft.com` | Delivery Optimization / Express-Pakete |
| `*.windowsupdate.com` (nur falls erforderlich) | weitere Downloads |

Nicht umleiten: `*.update.microsoft.com` mit HTTPS (Suche/Metadaten) – diese Verbindungen bleiben verschlüsselt direkt bei Microsoft. Port 80 des Servers muss für die Clients erreichbar sein (`EDGAR_CACHE_PORT`).

Prüfen und Trefferquote:
```
curl -sI http://download.windowsupdate.com/ | grep -i x-cache   # vom Client aus: Antwort kommt vom Cache
docker compose exec update-cache sh /cache-stats.sh 7           # Trefferquote der letzten 7 Tage
```
Einstellungen in `.env`: `EDGAR_CACHE_MAX_SIZE` (Standard 200g), `EDGAR_CACHE_UPSTREAM_DNS` (öffentliche DNS-Server, über die der Cache die echten Microsoft-Adressen auflöst), `EDGAR_CACHE_PORT`.

Fällt der Cache aus, schlagen Downloads fehl, bis der DNS-Eintrag entfernt ist – deshalb Healthcheck/Monitoring auf `http://<server>/cache-health`.

**apt-Cache** (optional): `docker compose --profile apt-cache up -d`, danach in der Oberfläche unter **Updates → Einstellungen** den apt-Proxy `http://<server>:3142` eintragen. Die Agenten setzen ihn auf den Linux-Geräten (`/etc/apt/apt.conf.d/90edgar-proxy`); HTTPS-Quellen werden nur zu bekannten Paketquellen durchgereicht (Debian, Ubuntu, Launchpad, Docker, Microsoft, dl.google.com). Weitere Quellen: `EDGAR_APT_HTTPS_DOMAINS` in `.env` setzen; die Angabe ersetzt die ganze Liste.

**WSUS** (optional, statt Microsoft Update): WSUS läuft nur auf Windows Server (eigene VM). Adresse unter **Updates → Einstellungen** eintragen; die Agenten setzen die Windows-Update-Richtlinie. Im WSUS die benötigten Produkte/Klassifizierungen automatisch genehmigen – die Freigabe je Ring bleibt in der Plattform.

## 7. Schwachstellen-Feeds

Der Worker lädt täglich öffentliche Schwachstellendaten, aber nur die, für die es passende Geräte gibt:

| Feed | Quelle (nur HTTPS) | wofür |
|---|---|---|
| Debian, Ubuntu | `osv-vulnerabilities.storage.googleapis.com` (OSV: Debian Security Tracker, Ubuntu USN/OVAL) | Pakete der Linux-Geräte |
| Microsoft | `api.msrc.microsoft.com` (CVRF) | Windows: CVE → behebendes KB-Update |
| NVD | `services.nvd.nist.gov` | Drittsoftware unter Windows (über Software-Zuordnungen) |

- Die Firewall muss diese Ziele vom Server aus per HTTPS (443) erlauben. Ein Proxy wird über `HTTPS_PROXY`/`NO_PROXY` in `.env` gesetzt.
- Das Debian-Archiv ist mehrere hundert MB groß. Es landet kurz unter `/var/lib/edgar/tmp` im Daten-Volume.
- Optional schaltet ein kostenloser NVD-API-Schlüssel ein höheres Abruflimit frei. Den Schlüssel als Datei ablegen (z. B. `secrets/nvd_api_key`, nur für root lesbar) und in einer `docker-compose.override.yml` als Secret für `server` und `worker` einbinden. Danach in `.env` `EDGAR_NVD_API_KEY_FILE=/run/secrets/nvd_api_key` setzen.
- Stand und Fehler der Feeds: Oberfläche → Schwachstellen → Feeds.

## 8. OS-Deployment (PXE)

1. In `.env` `EDGAR_OSD_IP` setzen: die IP dieses Hosts im PXE-VLAN. Optional auch `EDGAR_OSD_HTTP_PORT` (Standard 8090) und `EDGAR_OSD_MEDIA_DIR` (Standard `./osd-media`).
2. Medien ablegen, siehe `docs/osd-handbuch.md`: WinPE aus `deploy/osd/prepare-winpe.ps1`, Windows-Images, Treiber, Linux-Netboot-Dateien.
3. Starten: `docker compose --profile osd up -d osd`.
   - Der Dienst läuft im Host-Netz. Er braucht UDP 67, 4011 und 69 sowie TCP 8090 und erreicht die Datenbank über `127.0.0.1:5432`. Postgres ist dafür nur an die Loopback-Adresse des Hosts gebunden.
   - Läuft auf diesem Host ein DHCP-Server, setzen Sie `EDGAR_OSD_PROXYDHCP=off` und am DHCP-Server Option 66/67.
4. In der Oberfläche unter OS-Deployment steht oben, ob der Dienst läuft (Lebenszeichen alle 30 s).

**Wichtig:** Der OSD-Dienst gehört nur ins PXE-VLAN. Er antwortet ausschließlich Geräten mit offener Zuweisung und löscht dann deren Festplatte.