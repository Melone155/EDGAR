# Notfallanleitung: BitLocker-Wiederherstellung

## Wann kommt der Wiederherstellungsbildschirm?
- nach BIOS/UEFI- oder Firmware-Updates, ohne dass BitLocker vorher angehalten wurde
- nach Hardwaretausch (Mainboard, TPM), nach Änderungen der Startreihenfolge oder Secure-Boot-Einstellungen
- nach zu vielen falschen PIN-Eingaben (TPM + PIN)
- wenn eine Festplatte in einen anderen Rechner eingebaut wird

## Ablauf am Telefon (Helpdesk)
1. Den Benutzer die **Schlüssel-ID** vorlesen lassen. Der Bildschirm zeigt sie als „Wiederherstellungsschlüssel-ID“ an, die ersten 8 Zeichen genügen.
2. In der Plattform **Sicherheit → Defender & Verschlüsselung → BitLocker-Schlüssel** öffnen und die 8 Zeichen oder den Gerätenamen suchen.
3. Prüfen, dass die angezeigte Schlüssel-ID **genau** zu der auf dem Bildschirm passt. Bei mehreren Treffern den Eintrag mit „aktuell“ wählen. Bei Abbildern oder älteren Sicherungen kann ein „ersetzter“ Schlüssel nötig sein.
4. **Anzeigen** wählen und einen Grund eingeben, z. B. die Ticketnummer. Der Abruf wird mit Namen, Zeit und Grund im Audit-Log protokolliert.
5. Den 48-stelligen Schlüssel in 8 Blöcken vorlesen. Der Benutzer gibt ihn mit den Funktionstasten F1–F10 als Ziffern ein, die Bindestriche entfallen.
6. Nach dem Start:
   - Ursache klären, z. B. das BIOS-Update.
   - In den Gerätedetails (Reiter **Sicherheit**) die Aktion **„Wiederherstellungsschlüssel erneuern“** ausführen. Der vorgelesene Schlüssel gilt als bekannt. Der neue wird vor dem Entfernen des alten hinterlegt.

## Wenn kein Schlüssel gefunden wird
- In den Gerätedetails nachsehen, ob „Schlüssel: fehlt“ angezeigt wird. Dann hat das Gerät seinen Schlüssel nie gemeldet, z. B. weil es offline war oder vor der Plattform verschlüsselt wurde und seitdem keine Verbindung hatte.
- Weitere Quellen prüfen:
  - Microsoft-Konto des Benutzers (privat eingerichtete Geräte)
  - Entra ID / Intune (Geräteobjekt → BitLocker-Schlüssel)
  - Active Directory (Computerobjekt, Reiter „BitLocker-Wiederherstellung“)
  - ausgedruckte oder gespeicherte Schlüssel
- Ohne Schlüssel lassen sich die Daten nicht wiederherstellen. Das Gerät muss dann neu installiert werden (siehe `osd-handbuch.md`).

## Vorbeugen
- **Vor BIOS-/Firmware-Updates** BitLocker anhalten, mit der Aktion „BitLocker für 1 Neustart anhalten“ oder dem Aufgabenschritt „BitLocker anhalten“ vor dem Update-Schritt. Nach dem Neustart setzt Windows den Schutz selbst fort.
- Auf der Seite „Sicherheit“ regelmäßig den Filter **„Schlüssel: fehlt“** prüfen.
- Geräte ohne TPM werden nicht verschlüsselt. Der Schritt bricht mit Hinweis ab, im BIOS/UEFI das TPM einschalten.

## Wie die Plattform die Schlüssel schützt
- **Reihenfolge beim Aktivieren:** Der Agent legt das Wiederherstellungskennwort an und überträgt es über die mTLS-Verbindung. Der Server prüft das Format (Prüfziffern je Block), speichert es verschlüsselt, entschlüsselt es zur Probe und bestätigt erst dann. **Ohne Bestätigung startet keine Verschlüsselung.** Dasselbe gilt bei Rotation: Der alte Schlüssel wird erst entfernt, wenn der neue bestätigt ist.
- **Speicherung:** Envelope-Verschlüsselung (AES-256-GCM). Jeder Schlüssel hat einen eigenen Datenschlüssel. Dieser ist mit einem aus dem Master-Key abgeleiteten Schlüssel verschlüsselt und an Gerät und Schutzvorrichtung gebunden, ein umkopierter Datensatz ist also nicht entschlüsselbar.
- **Nirgends im Klartext:** nicht in Datenbank, Logs, Auftragsprotokollen oder Audit-Log. Das Audit-Log enthält nur Gerät, Laufwerk und Schlüssel-ID.
- **Datensicherung:** Die Datenbank-Sicherung enthält die Schlüssel nur verschlüsselt. Zur Wiederherstellung wird zusätzlich der **Master-Key** gebraucht, Sicherung siehe `docs/installation.md` Abschnitt 4. **Master-Key und Datenbank-Sicherung getrennt aufbewahren**, aber beide sicher.
- Bereits vor der Plattform verschlüsselte Geräte: Der Agent hinterlegt vorhandene Schlüssel automatisch beim nächsten Statusbericht.
