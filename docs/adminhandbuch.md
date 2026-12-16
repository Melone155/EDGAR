# Administrationshandbuch

Für Administratoren der Plattform (Weboberfläche oder Admin-Client, beide gleich).
Einzelthemen stehen in den Modulhandbüchern:

| Thema | Handbuch |
|---|---|
| Software-Kiosk | `kiosk-handbuch.md`, für Mitarbeitende `kiosk-kurzanleitung.md` |
| Windows-/Linux-Updates, Ringe, Patchday | `patch-handbuch.md` |
| Schwachstellen | `schwachstellen-handbuch.md` |
| Defender und BitLocker, Wiederherstellung am Gerät | `bitlocker-notfall.md` |
| OS-Deployment | `osd-handbuch.md` |
| Linux-Agent | `linux-agent.md` |
| Agentlose Linux-Geräte (SSH) | `agentlos-ssh.md` |
| Agent-Updates | `agent-updates.md` |
| Admin-Client (Desktop) | `admin-client.md` |
| REST-API für Skripte | `openapi.yaml` |

## 1. Anmelden und Konto
- Anmeldung mit Benutzername, Passwort und Authenticator-App (TOTP), oder per SSO, falls eingerichtet.
- Nach 30 Minuten ohne Aktivität bzw. spätestens nach 12 Stunden ist eine neue Anmeldung nötig.
- **Passwort:** mindestens 12 Zeichen. Abgelehnt werden der eigene Benutzername, häufige Passwörter wie „Sommer2026!“ und reine Ziffernfolgen. Am besten eignet sich ein Satz aus mehreren Wörtern.
- Nach 5 Fehlversuchen ist das Konto 15 Minuten gesperrt.
- **Handy verloren:** Ein anderer Admin setzt unter *Administratoren* den zweiten Faktor zurück. Gibt es keinen anderen Admin, hilft das Notfallhandbuch, Abschnitt 3.

## 2. Administratoren verwalten
- *Administratoren → Neu*: Konto mit Startpasswort anlegen. Beim ersten Login muss die Person das Passwort ändern und die Authenticator-App einrichten. Das Startpasswort persönlich übergeben, nicht per E-Mail.
- Ausscheidende Kollegen **deaktivieren** (nicht löschen, damit das Audit-Log zuordenbar bleibt). Ihre Sitzungen enden sofort.
- Es gibt nur die Rolle Administrator: Jeder Admin darf alles. Die Zahl der Konten deshalb klein halten.

## 3. Geräte aufnehmen
1. *Geräte → Registrierung*:
   - Bootstrap-Datei herunterladen
   - Registrierungstoken erzeugen (Gültigkeit und Anzahl der Geräte begrenzen, z. B. 7 Tage / 50 Geräte für eine Abteilung)
2. **Am einfachsten:** Nach dem Erzeugen des Tokens zeigt die Seite fertige Skripte für Windows (`edgar-install.ps1`) und Debian/Ubuntu (`edgar-install.sh`). Sie laden den Agenten vom Server, prüfen die SHA-256-Summe, installieren und registrieren ihn. Auf bereits registrierten Geräten aktualisieren sie nur den Agenten. Die Pakete lassen sich dort auch einzeln herunterladen. Die Skripte enthalten das Token: nach Gebrauch löschen.
3. **Windows von Hand:** MSI per GPO/Softwareverteilung oder von Hand. Den Befehl mit `BOOTSTRAP` und `ENROLLTOKEN` zeigt die Seite an. Das Token wird nach der Registrierung vom Gerät gelöscht.
4. **Debian/Ubuntu von Hand:** .deb und `enroll.json`, siehe `linux-agent.md`. Ohne Agent: *Agentlose Geräte*, siehe `agentlos-ssh.md`.
5. Das Gerät erscheint nach wenigen Sekunden in der Geräteliste, mit Inventar nach dem ersten Bericht.
6. Tokens, die nicht mehr gebraucht werden, widerrufen.

**Gerät sperren** (verloren, ausgemustert, verdächtig): *Geräte* → Gerät → *Sperren*. Das Gerät wird sofort getrennt. Hinterlegte BitLocker-Schlüssel bleiben abrufbar.

## 4. Aufgaben und Aufträge
- Eine **Aufgabe** besteht aus Schritten, etwa Paket installieren, Skript ausführen, Datei kopieren, Registry setzen oder Dienst steuern. Die Schritt-Typen und ihre Felder zeigt der Editor.
- **Versionen:** Entwurf → *Zum Test* → *Freigeben*. Nur freigegebene Versionen lassen sich ausführen und im Kiosk anbieten. Jede Freigabe wird signiert und steht im Audit-Log.
- Dateien kommen ins **Repository** (*Aufgaben → Repository*, bis 8 GB je Datei). Die Aufgabe verweist auf die Prüfsumme, deshalb ändert sich eine freigegebene Aufgabe nie unbemerkt.
- **Auftrag:** Version und Geräte wählen, sofort oder geplant. Den Fortschritt je Gerät zeigt *Aufträge*, mit Schrittprotokoll. Offene Ausführungen lassen sich abbrechen.
- **Bündel:** mehrere Aufgaben in fester Reihenfolge, z. B. für die Grundausstattung neuer Geräte.
- Vor der breiten Verteilung jede neue Version auf Testgeräten ausführen. Das ist der Sinn des Status „Test“.

## 5. Updates, Schwachstellen, Sicherheit (Kurzfassung)
- **Updates:**
  - Geräte sind Ringen zugeordnet (Test, Pilot, Alle).
  - Freigaben gelten je Ring mit Verzögerung und Wartungsfenster.
  - Am Patchday Ergebnis und Fehler im Ring Test prüfen, bevor der nächste Ring freigegeben wird.
- **Schwachstellen:**
  - „Sicher“ bedeutet: Paket oder KB eindeutig betroffen. „Wahrscheinlich“ bedeutet: Treffer über den Softwarenamen (CPE).
  - Bei Windows-Schwachstellen führt der Link direkt zum fehlenden Update und dessen Freigabe.
- **Sicherheit:**
  - Defender-Status, Verschlüsselung und TPM je Gerät.
  - Schnellaktionen (Signaturen aktualisieren, Scan, BitLocker aktivieren/rotieren) laufen als signierte Aufträge.
  - **Wiederherstellungsschlüssel anzeigen** nur mit Grund (z. B. Ticketnummer). Der Abruf wird protokolliert. Nach Herausgabe an den Anwender den Schlüssel **rotieren**.

## 6. Audit-Log
- Jede ändernde Aktion steht mit Person, Zeit, IP und Details im Log. Das gilt auch für fehlgeschlagene Anmeldungen und den Notfallzugang über die Konsole.
- *Integrität prüfen* rechnet die Hash-Kette nach. Ein Fehler bedeutet: Daten wurden außerhalb der Plattform verändert. Dann Notfallhandbuch, Abschnitt 4.
- *Export* (JSON Lines) für die Revision bzw. das SIEM.

## 7. Gute Praxis
- Persönliche Konten, keine geteilten Konten.
- Aufgaben vor der Freigabe testen, Freigaben klein halten.
- Registrierungstokens kurz befristen.
- BitLocker-Schlüssel nach jeder Herausgabe rotieren.
- Wöchentlich Dashboard und Audit-Log ansehen (Betriebshandbuch, Abschnitt 4).
