# Software-Kiosk – Handbuch für Administratoren

## Was der Kiosk ist
Mitarbeiter installieren freigegebene Software und Hilfsmittel selbst – **ohne Adminrechte und ohne Anmeldung**. Die Kiosk-App läuft im Benutzerkontext; ausgeführt wird ausschließlich vom Agenten (Dienst, SYSTEM) über einen vom Server signierten Auftrag, genau wie bei Aufträgen aus der Verwaltung.

```
Kiosk-App (Benutzer) ──Eintrags-ID──▶ Agent (SYSTEM) ──Antrag (mTLS)──▶ Server
                                                                         │ prüft: Eintrag aktiv, Aufgabe freigegeben,
                                                                         │ Plattform passt, Gerät nicht gesperrt, Ratenlimit
Kiosk-App ◀──Fortschritt── Agent ◀──signierter Auftrag (nur dieses Gerät)─┘
```

## Einrichten (Weboberfläche oder Admin-Client → Softwareverteilung → Software-Kiosk)
1. **Kategorien** anlegen (z. B. Büro, Drucker, Hilfsmittel). Name deutsch (Pflicht) und englisch, Reihenfolge.
2. **Einträge** anlegen: Name und Beschreibung (DE/EN), Kategorie, **Aufgabe**, Symbol (16 eingebaute oder eigenes Bild PNG/SVG bis ca. 70 KB), **Parameter** (`NAME=WERT`, z. B. `DRUCKER=OG2-Farbe`), Reihenfolge, „im Kiosk anbieten“.
   - Ausgeführt wird immer die **aktuell freigegebene Version** der Aufgabe. Ohne Freigabe bleibt der Eintrag ausgeblendet (Status „ausgeblendet“); eine neue Freigabe gilt sofort.
   - Ein Eintrag erscheint nur auf Geräten, deren Plattform die Aufgabe unterstützt.
   - Parameter legt nur der Administrator fest; Mitarbeiter können nichts übergeben.
3. **Erscheinungsbild**: Titel (DE/EN), Akzentfarbe, Logo oder Kürzel, Hinweistext unten (z. B. Hotline).
4. **Vorschau** je Plattform zeigt den Kiosk so, wie ein Gerät ihn sieht.

Änderungen erreichen verbundene Geräte innerhalb weniger Sekunden (der Server benachrichtigt die Agenten, die Kiosk-App lädt neu). Nicht verbundene Geräte holen den Katalog beim nächsten Verbindungsaufbau, spätestens alle 30 Minuten.

## Auswertung
- **Aufträge**: Kiosk-Starts stehen mit der Art „Kiosk“ in der Auftragsliste; „Angelegt von“ nennt Benutzer und Gerät (z. B. `Kiosk: FIRMA\anna @ PC-0815`). Protokoll wie bei jedem Auftrag.
- **Kiosk-Einträge**: Spalte „Starts (30 T.)“.
- **Audit-Log**: Bereich „Software-Kiosk“ (Änderungen an Kategorien, Einträgen, Erscheinungsbild) und „Auftrag angelegt“ mit Herkunft Kiosk.

## Installation auf den Geräten
Die Kiosk-App ist im Agent-MSI enthalten (`edgar-kiosk.exe`):
- Autostart bei jeder Anmeldung, nur Symbol im Infobereich (`--tray`); Klick öffnet das Fenster.
- Unter Windows 11 steht das EDGAR-Symbol direkt neben Netzwerk und Ton. Blendet ein Benutzer es in den Taskleisten-Einstellungen aus, bleibt das so. Unter Windows 10 kann es hinter dem Pfeil liegen.
- Nach Installation oder Update startet der Agent die App einmal selbst (etwa 30 Sekunden nach dem Dienststart), falls sie beim angemeldeten Benutzer nicht läuft.
- Startmenü-Eintrag „Software-Kiosk“.
- Ohne Kiosk installieren: `msiexec /i edgar-agent-<version>-x64.msi NOKIOSK=1 …`

## Sicherheit
| Maßnahme | Wirkung |
|---|---|
| Kiosk-App sendet nur Eintrags-IDs | keine freien Befehle, Pfade oder Parameter |
| Agent prüft gegen seinen Katalog, Server prüft erneut | nicht freigegebene, deaktivierte oder fremde Aufgaben sind nicht startbar (auch nicht mit manipuliertem Agenten) |
| Signierter Auftrag nur für dieses Gerät, 1 Tag gültig | wie jeder Auftrag (Ed25519) |
| Named Pipe `\\.\pipe\edgar-kiosk`: Netzwerkzugriff verweigert, nur interaktive Benutzer, SYSTEM, Administratoren | kein Zugriff aus dem Netz oder aus Dienstkonten |
| Agent ermittelt Benutzer und Sitzung über das Betriebssystem (nicht von der App), Sitzung 0 abgelehnt | Protokoll nennt den echten Benutzer |
| Kiosk-App verbindet sich nur mit einem Pipe-Besitzer, der als SYSTEM läuft | Schutz gegen eine untergeschobene Pipe |
| Begrenzungen: 10 Starts/Minute je Benutzer, 3 gleichzeitig je Gerät, 20 je 10 Minuten je Gerät am Server, kein Doppelstart desselben Eintrags | Schutz vor Missbrauch und Fehlbedienung |
| Bilder nur als geprüfte `data:`-Bilder, strikte CSP in der App | keine Fremdinhalte, kein Skript aus dem Katalog |

## Fehlerbilder
| Anzeige in der Kiosk-App | Ursache |
|---|---|
| „Verbindung zum Systemdienst wird hergestellt …“ | Agent-Dienst läuft nicht → Dienst „EDGAR Agent“ prüfen |
| „Keine Verbindung zum Server …“ | Gerät offline / kein VPN; Katalog ist sichtbar, Starten nicht möglich |
| „Dieser Eintrag ist nicht mehr verfügbar …“ | Eintrag wurde deaktiviert oder Freigabe entzogen; Katalog lädt neu |
| „Bitte warten Sie einen Moment …“ | Begrenzung erreicht |
| Fehlermeldung mit Grund in Klammern | Aufgabe ist fehlgeschlagen → Protokoll in der Verwaltung (Aufträge, Art „Kiosk“) |

## Noch nicht auf echten Geräten geprüft
- Standardbenutzer startet einen Eintrag, der Adminrechte braucht (z. B. MSI) → erfolgreich.
- Negativtest: fremder Prozess verbindet sich mit der Pipe und versucht eine nicht freigegebene/unbekannte ID → abgelehnt (automatisiert getestet, zusätzlich am Gerät).
- Terminalserver: mehrere Sitzungen gleichzeitig, Speicherbedarf der Kiosk-App je Sitzung messen (WebView2, Richtwert 40–80 MB).
- Branding-Änderung erscheint ohne Neustart.
