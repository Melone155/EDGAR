# Agent-Updates: Ablauf

## Sicherheitsprinzip
- Jede Agent-Version wird **offline** mit einem Ed25519-Schlüssel signiert (Werkzeug `edgar-release`).
- Der **öffentliche** Schlüssel ist **fest im Agenten eingebaut**. Der Agent installiert nur Versionen mit gültiger Signatur, nur für sein Betriebssystem und seine Architektur, und **nur höhere Versionen** (kein Downgrade).
- Der Server prüft beim Hochladen zusätzlich Signatur und Prüfsumme. Er verteilt die Dateien aber nur, die Entscheidung trifft der Agent.
- Folge: Selbst wer den Server übernimmt, kann keine fremde Software als Agent-Update verteilen, solange der private Schlüssel sicher ist.
- Jeder Schritt (Hochladen, Freigabe, Rückmeldung der Agenten) steht im Audit-Log.

## Einmalige Einrichtung

1. **Schlüssel erzeugen** (auf einem vertrauenswürdigen Rechner, nicht auf dem EDGAR-Server):
   ```powershell
   edgar-release.exe keygen --out E:\update-key
   ```
   - `update-signing.key`: **privat**. Offline aufbewahren (Tresor/USB-Stick), Sicherungskopie anlegen. Niemals auf den Server, ins Git oder in einen Chat.
   - `update-signing.pub`: öffentlich (Base64).
2. **Server:** In `.env` `EDGAR_UPDATE_PUBLIC_KEYS=<Inhalt von update-signing.pub>` eintragen, dann `docker compose up -d`.
3. **Agent-Build (CI):** Repository-Variable (keine Secret-Variable nötig, der Schlüssel ist öffentlich) `AGENT_UPDATE_PUBLIC_KEYS` mit demselben Wert anlegen. Ab dem nächsten CI-Lauf enthalten Agent und MSI den Schlüssel.
   - Agenten, die **ohne** Schlüssel gebaut wurden (z. B. die ersten Testversionen), nehmen keine Selbstupdates an. Sie müssen einmal per MSI/GPO aktualisiert werden.

## Neue Version verteilen

1. CI baut das MSI (Version aus Git-Tag `vX.Y.Z` oder `0.1.<Laufnummer>`), Download aus den CI-Artefakten.
2. Optional signieren (Authenticode, siehe `scripts/sign-artifacts.ps1`).
3. **Signieren für das Update** (offline):
   ```powershell
   edgar-release.exe sign --key E:\update-key\update-signing.key `
       --file edgar-agent-0.1.42-x64.msi --version 0.1.42
   ```
   Ergebnis: `edgar-agent-0.1.42-x64.msi.sig.json`.
   **Wichtig:** Das Authenticode-Signieren muss **vorher** passieren, denn es verändert die Datei und damit die Prüfsumme.
4. **Oberfläche → Agent-Updates:** MSI und `.sig.json` hochladen.
5. **Testring:** Einige Testgeräte über Gerät → „In Ring Test verschieben“ zuordnen. Bei der Version „→ Test“ wählen. Die verbundenen Testgeräte aktualisieren sich innerhalb von Sekunden, Offline-Geräte beim nächsten Verbindungsaufbau.
6. Prüfen: Geräteliste (Agent-Version), Audit-Log (`agent_update.result`), auf dem Gerät `C:\ProgramData\EDGAR\Agent\updates\update-<version>.log`.
7. **→ Alle** wählen. Bei Problemen „Stoppen“: Es werden keine weiteren Geräte aktualisiert, bereits aktualisierte bleiben auf der neuen Version.

## Verhalten des Agenten
- Aktualisiert sich ohne Zutun am Gerät, sobald eine Version für seinen Ring freigegeben ist. Die Kiosk-App steckt im MSI und wird mit aktualisiert; unter Linux ist sie ein eigenes Paket und wird getrennt verteilt.
- Lädt über die verschlüsselte Agent-Verbindung, setzt abgebrochene Downloads fort, prüft SHA-256 und Größe gegen das signierte Manifest.
- Startet `msiexec /i … /qn /norestart`. Das MSI stoppt den Dienst, ersetzt die Datei und startet den Dienst neu. Scheitert die Installation, rollt Windows Installer automatisch zurück.
- Dieselbe Version wird frühestens nach 6 Stunden erneut versucht (keine Endlosschleife bei Fehlern).

## Schlüsselwechsel (falls nötig)
1. Neuen Schlüssel erzeugen und **beide** öffentlichen Schlüssel kommagetrennt eintragen (Server + CI-Variable).
2. Eine Version mit beiden Schlüsseln im Agenten verteilen (signiert mit dem alten Schlüssel).
3. Danach mit dem neuen Schlüssel signieren und den alten aus der Konfiguration entfernen.
