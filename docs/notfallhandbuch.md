# Notfallhandbuch

Für Störungen und Sicherheitsvorfälle. Alle Befehle laufen auf dem Docker-Host im Installationsordner, z. B. `/opt/edgar`, (als Benutzer mit Docker-Rechten).
Ergänzend: BitLocker-Wiederherstellung am Endgerät → `docs/bitlocker-notfall.md`.

**Vorab bereitlegen** (offline bzw. im Passwort-Tresor):
- Master-Key und DB-Passwort (Kopie von `secrets/`)
- Zugang zur VM-Sicherung
- dieses Handbuch ausgedruckt
- Liste der Administratoren mit Telefonnummer

## 1. Schnelle Lageprüfung

```bash
docker compose ps                                  # api "healthy"? worker/postgres/backup "running"?
docker compose logs --since 30m api | tail -50     # Fehler? (JSON, Feld "fehler")
curl -fsS http://127.0.0.1:8080/readyz             # {"status":"ready"} = Datenbank erreichbar
cat backup/LAST_SUCCESS                            # letzte erfolgreiche Sicherung
df -h /var/lib/docker .                            # Platte voll?
```

| Symptom | Wahrscheinliche Ursache | Maßnahme |
|---|---|---|
| Oberfläche nicht erreichbar, `api` läuft | Reverse Proxy, DNS, Zertifikat | Proxy prüfen; direkt `http://<host>:8080` aus dem Servernetz testen |
| `api` startet neu (Restart-Schleife) | Datenbank nicht erreichbar, Master-Key falsch, Migration fehlgeschlagen | `docker compose logs api` (letzte Zeile „Abbruch“) |
| „Migration … wurde nach dem Anwenden verändert“ / „Datenbank hat Migration … die diese Programmversion nicht kennt“ | falsches Image (zu alt) gestartet | richtige Version setzen (`EDGAR_VERSION`), nie ältere Version auf neuere Datenbank |
| Alle Geräte offline | Agent-Port 8443 gesperrt, Server-Zertifikat passt nicht zum Namen | Firewall/Passthrough prüfen; `EDGAR_AGENT_HOSTS` enthält den Namen, den die Agenten nutzen |
| `/readyz` 503 | PostgreSQL gestoppt oder Platte voll | `docker compose logs postgres`, Platz schaffen (alte Dumps, Docker-Images `docker image prune`) |
| `LAST_SUCCESS` älter als 1 Tag | Backup-Dienst gestoppt, Platte voll | `docker compose logs backup`, `docker compose run --rm backup now` |

## 2. Wiederherstellung

### 2a. Ganze VM aus der VM-Sicherung (Server defekt, Ransomware, Fehlbedienung)
1. VM aus dem letzten **sauberen** Sicherungsstand wiederherstellen. Bei Verdacht auf Kompromittierung einen Stand **vor** dem Vorfall wählen und zunächst isoliert starten.
2. Nach dem Start: `docker compose ps`. Die Container starten von selbst (`restart: unless-stopped`).
3. Prüfen:
   ```bash
   docker compose run --rm --no-deps api restore-check
   ```
   Die Ausgabe muss mit **„ERGEBNIS: Wiederherstellung in Ordnung.“** enden.
4. Ist die Datenbank im Image inkonsistent (Postgres startet nicht oder `restore-check` meldet Fehler), weiter mit 2b und dem Dump aus `backup/`, der vor der VM-Sicherung entstanden ist.
5. Agenten verbinden sich selbstständig neu. Was nach dem Sicherungszeitpunkt geschah, ist verloren: Aufträge, Inventaränderungen, **neu hinterlegte BitLocker-Schlüssel**. Darum nach dem Restore in der Oberfläche *Sicherheit → Geräte* den Status abfragen. Agenten liefern fehlende Schlüssel beim nächsten Bericht nach.

### 2b. Nur Datenbank aus dem Dump (Datenbank beschädigt, Fehlbedienung)
Vorgehen wie in `docs/installation.md` Abschnitt 4 „Wiederherstellung aus Dump und Dateispiegel“, danach `restore-check`.

### 2c. Neuer Server (alte VM verloren)
1. Docker installieren, Installationsordner (`docker-compose.yml`, `.env`, `secrets/`) bereitstellen, dieselbe Programmversion wie zuletzt verwenden (`EDGAR_VERSION`).
2. `secrets/`, `.env`, `oidc/` aus der Sicherung bzw. dem Tresor zurückspielen. **Ohne den alten Master-Key sind CA, Auftragsschlüssel, TOTP- und BitLocker-Daten verloren.**
3. `docker compose up -d postgres`, dann Dump und Dateispiegel wie in 2b einspielen.
4. `docker compose run --rm --no-deps api restore-check`, danach `docker compose up -d`.
5. Behält der neue Server Namen und IP (`EDGAR_AGENT_HOSTS`, DNS), bemerken die Agenten den Wechsel nicht, denn die CA ist dieselbe.

### Protokoll Restore-Test (halbjährlich)

| Feld | Eintrag |
|---|---|
| Datum, durchgeführt von | |
| Stand der VM-Sicherung (Datum/Uhrzeit) | |
| Ziel | Test-VM in **isoliertem Netz**, ohne Verbindung zu den Produktiv-Agenten (sonst bauen Agenten Verbindungen zum Testsystem auf) |
| Dauer bis Oberfläche erreichbar | |
| `restore-check`: Ergebnis (Ausgabe anhängen) | |
| Anmeldung mit persönlichem Konto + TOTP möglich | ja / nein |
| Audit-Log → Integrität prüfen | ja / nein |
| Stichprobe BitLocker-Schlüssel anzeigen (Testgerät, Grund „Restore-Test“) | ja / nein |
| Datenstand passt zum Sicherungszeitpunkt (letzter Audit-Eintrag laut `restore-check`) | ja / nein |
| Test-VM danach gelöscht | ja / nein |
| Abweichungen / Maßnahmen | |

## 3. Kein Administrator kann sich anmelden

Ursachen: TOTP-Gerät verloren, Konto gesperrt (5 Fehlversuche → 15 min), SSO-Anbieter ausgefallen, einziges Konto deaktiviert.

1. Gibt es einen **zweiten Admin**, setzt er unter *Administratoren* den zweiten Faktor zurück bzw. aktiviert das Konto. Gesperrte Konten entsperren sich nach 15 Minuten von selbst.
2. Sonst den Notfallzugang über die Server-Konsole nutzen:
   ```bash
   docker compose run --rm --no-deps api admin-recover <benutzername>
   ```
   - **Bestehendes lokales Konto:** Es bekommt ein Einmal-Passwort. Zweiter Faktor, Sperre und alle Sitzungen werden zurückgesetzt.
   - **Unbekannter Name:** Es wird ein neues lokales Notfallkonto angelegt. Das ist der Weg, wenn nur SSO-Konten existieren und der Anbieter ausgefallen ist.
   - Beim ersten Login muss das Passwort geändert und die Authenticator-App eingerichtet werden.
   - Das Einmal-Passwort erscheint nur im Terminal, den Terminalverlauf danach löschen.
   - Der Vorgang steht im Audit-Log (Akteur „Server-Konsole“). Ein Notfallkonto später deaktivieren.

## 4. Sicherheitsvorfälle

### 4a. Admin-Konto kompromittiert (Passwort/TOTP abgeflossen, verdächtige Aktionen)
1. Mit einem anderen Admin-Konto unter *Administratoren* das Konto **deaktivieren**. Alle Sitzungen enden sofort.
2. *Audit-Log* nach Aktionen dieses Kontos filtern, exportieren (Beweissicherung) und *Integrität prüfen*.
3. Kritisch sind vor allem:
   - freigegebene Aufgabenversionen und angelegte Aufträge (*Aufträge* → laufende **abbrechen**)
   - angezeigte BitLocker-Schlüssel (betroffene Schlüssel **rotieren**: Sicherheit → Aktion „Schlüssel rotieren“)
   - angelegte Registrierungstokens (widerrufen)
   - neue Admins (deaktivieren)
   - geänderte Update-Freigaben
4. Danach das Konto mit neuem Passwort und neuem TOTP wieder aktivieren (`admin-recover` oder durch zweiten Admin).

### 4b. Gerät verloren/gestohlen oder Agent kompromittiert
1. *Geräte* → Gerät → **Sperren**. Das Zertifikat ist sofort ungültig, und die Verbindung wird getrennt.
2. BitLocker-Wiederherstellungsschlüssel des Geräts nur bei Bedarf abrufen. Er steht weiterhin zur Verfügung, die Schlüssel bleiben auch bei gesperrten Geräten erhalten.
3. Zusätzlich *Bisherige Pakete sperren* (4c), falls auf dem Gerät ein Agent-Paket lag.
4. Ein wiedergefundenes Gerät erst *Wieder zulassen*, dann wird es mit einem neu heruntergeladenen Agent-Paket neu registriert (vorher den alten Agenten samt Daten entfernen).

### 4c. Agent-Paket oder Registrierungstoken abgeflossen
*Geräte → Agent herunterladen → Bisherige Pakete sperren*. Gerätenamen der Registrierungen seit dem Erstellen des Tokens prüfen, fremde Geräte sperren.

### 4d. Fehlerhafter Massenauftrag (falsche Aufgabe an viele Geräte)
1. *Aufträge* → Auftrag öffnen → offene Ausführungen **abbrechen**. Laufende Schritte werden am Gerät beendet, sobald es online ist.
2. Aufgabenversion zurückweisen bzw. archivieren, damit sie nicht erneut gestartet werden kann (auch nicht über den Kiosk).
3. Bei Update-Freigaben: Freigabe zurücknehmen bzw. Update ablehnen.

### 4e. Verdacht: Server-Host kompromittiert (Root-Zugriff Dritter)
Wer Root auf dem Host hat, hat Master-Key, Datenbank und den Auftrags-Signaturschlüssel. Er kann also signierte Aufträge an alle Geräte erzeugen. Darum:
1. **Agent-Port 8443 sofort an der Firewall sperren.** Ohne Verbindung gibt es keine neuen Aufträge, bereits zugestellte laufen ab.
2. VM vom Netz nehmen, Beweise sichern (Snapshot), Informationssicherheit einbinden.
3. **Neuaufbau** auf neuem Host aus einer Sicherung vor dem Vorfall, mit **neuem** Master-Key. Ein neuer Master-Key heißt: neue CA, neuer Auftragsschlüssel, alle Agenten neu registrieren, alle Admins richten TOTP neu ein, BitLocker-Schlüssel neu hinterlegen. Die Agenten haben dafür die Aktion „Schlüssel rotieren“.
4. Gefälschte Agent-*Updates* kann der Angreifer nicht verteilen: Der Update-Signaturschlüssel lag nie auf dem Server. Signierte *Aufträge* aber schon, darum Schritt 1.

### 4f. Update-Signaturschlüssel (Build-Rechner) kompromittiert
Der öffentliche Schlüssel ist **fest im Agenten eingebaut**. Mit dem gestohlenen privaten Schlüssel allein kann ein Angreifer aber noch nichts verteilen: Updates kommen nur über den Server (Upload durch einen Admin, Prüfung gegen `EDGAR_UPDATE_PUBLIC_KEYS`) und die mTLS-Verbindung zu den Agenten. Vorgehen:
1. Neues Schlüsselpaar auf einem sauberen Rechner erzeugen (`edgar-release keygen`).
2. Einen Agenten bauen, der **nur den neuen** öffentlichen Schlüssel enthält (CI-Variable `AGENT_UPDATE_PUBLIC_KEYS`). Diese Version **mit dem alten Schlüssel** signieren, hochladen und an alle Ringe verteilen.
3. Sobald alle Geräte die neue Version melden (Geräteliste, Spalte Agent-Version): In `EDGAR_UPDATE_PUBLIC_KEYS` nur noch den neuen Schlüssel eintragen, API neu starten und alte Versionen löschen.
4. Geräte, die in dieser Zeit offline waren, per MSI/GPO bzw. .deb aktualisieren.
5. Audit-Log auf unbekannte Uploads unter *Agent-Updates* prüfen.
Ablauf des regulären Schlüsselwechsels: `docs/agent-updates.md`.

## 5. OS-Deployment außer Kontrolle (z. B. Geräte im falschen Netz werden neu installiert)
1. `docker compose stop osd`. Damit gibt es sofort keine PXE-Antworten mehr.
2. In der Oberfläche *OS-Deployment* alle offenen Zuweisungen prüfen bzw. abbrechen.
3. VLAN-Zuordnung des OSD-Hosts prüfen, bevor der Dienst wieder gestartet wird.

## 6. Nach jedem Notfall
- Audit-Log *Integrität prüfen* und exportieren.
- Ereignis, Ursache und Maßnahmen dokumentieren. Bei schweren Vorfällen gelten gegebenenfalls gesetzliche Meldepflichten.
- Notfallkonten deaktivieren, Einmal-Passwörter sind bereits ungültig, sobald sie geändert wurden.
