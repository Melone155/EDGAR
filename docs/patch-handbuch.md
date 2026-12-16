# Patch-Prozess – Handbuch

## Grundsatz
Die Geräte suchen Updates mit den Mitteln des Betriebssystems (Windows Update Agent über Microsoft Update bzw. WSUS, unter Linux apt) und melden sie. **Installiert wird nur, was in der Plattform für den Ring des Geräts freigegeben ist.** Damit nichts an der Freigabe vorbei installiert wird, schaltet der Agent die automatische Installation des Betriebssystems ab (Windows: Richtlinie „Automatische Updates“ aus; Linux: unattended-upgrades aus). Die Signaturprüfung der Update-Dateien durch Windows bzw. apt bleibt unverändert aktiv.

## Ringe (Standard: Test → Server → Alle)
| Ring | Geräte | Automatische Freigabe (Vorgabe) | Wartungsfenster | Neustart |
|---|---|---|---|---|
| Test | IT-Testgeräte | Sicherheit, Kritisch, Definition sofort | Mo–Fr 12–14 Uhr | automatisch (15 min Ankündigung) |
| Server | Server | dieselben, 3 Tage nach Freigabe im Test | Sa 22–2 Uhr | automatisch |
| Alle (Standard) | alle übrigen | dieselben, 7 Tage nach Freigabe in Server | Mo–Fr 12–14 Uhr | nicht automatisch (Hinweis „Neustart offen“) |

Alle Werte sind unter **Updates → Ringe** änderbar (Ringe anlegen, Reihenfolge, Regeln, Wartungsfenster, Neustart, Standard-Ring). Geräte ohne Zuordnung gehören zum Standard-Ring. Zuordnen: **Geräte** (Auswahl → „Patch-Ring zuweisen“) oder Gerätedetails → Reiter **Updates**.

Staffelung: Regeln des ersten Rings zählen ab dem ersten Auftreten eines Updates, jeder weitere Ring ab der Freigabe im vorherigen Ring. Regeln werden alle 10 Minuten ausgewertet (Worker).

## Ablauf Patchday
1. **Suche:** Die Agenten suchen kurz nach dem Start und danach alle 6 Stunden; „Jetzt suchen“ in den Gerätedetails stößt eine Suche sofort an.
2. **Prüfen:** **Updates → Updates** zeigt alle gemeldeten Updates mit Klassifizierung, Verbreitung (fehlt/installiert/fehlgeschlagen) und Freigabe je Ring.
3. **Freigeben:** je Ring per Knopf in der Zeile oder für eine Auswahl („Freigeben für Ring …“). Unerwünschte Updates **ablehnen** – sie werden nirgends installiert, auch nicht über Regeln.
4. **Installation:** automatisch im Wartungsfenster des Rings (einmal je Fenster) oder sofort per Aufgabe mit dem Schritt **„Freigegebene Updates installieren“** (Optionen: nur Sicherheitsupdates; Neustart wie Ring / nie / in 5 Minuten). Der Schritt lässt sich in **Aufgabenpakete** aufnehmen (z. B. „Patchday: Updates + Neustart + Prüfskript“).
5. **Kontrolle:** **Updates → Übersicht** zeigt je Ring den Anteil konformer Geräte, offene freigegebene Updates, Fehler, ausstehende Neustarts und Geräte ohne aktuelle Suche; darunter die Geräteliste mit CSV-Export. Einzelheiten je Gerät: Gerätedetails → Updates.

## Quelle
- **Standard: Microsoft Update + Update-Cache** im Server-Stack (DNS-Umleitung der Download-Domains, Anleitung und Trefferquote: `docs/installation.md`, Abschnitt 6).
- **Optional WSUS:** Adresse unter **Updates → Einstellungen**; die Agenten setzen die Windows-Update-Richtlinie. Im WSUS die benötigten Produkte/Klassifizierungen automatisch genehmigen – die Freigabe je Ring bleibt in der Plattform. Per GPO gesetzte WSUS-Einstellungen haben Vorrang; der Agent entfernt nur Werte, die er selbst gesetzt hat.
- **Linux:** konfigurierte apt-Quellen, optional über den apt-Cache (`apt-cache`-Profil, apt-Proxy in den Einstellungen).

## Fehlerbilder
| Anzeige | Ursache / Abhilfe |
|---|---|
| Gerät „nie gesucht“ / „ohne aktuelle Suche“ | Agent offline oder Suche schlägt fehl → Gerätedetails → Updates → „Fehler der Suche“ |
| Fehler 0x8024402C / 0x80072EE2 | Update-Server nicht erreichbar (Proxy, VPN, WSUS-Adresse, Cache ausgefallen) |
| Update „fehlgeschlagen“ mit HRESULT | Meldung in Gerätedetails → Updates; Protokoll der Aufgabe; Windows-Ereignisprotokoll „WindowsUpdateClient“ |
| „Neustart offen“ bleibt | Ring mit „Neustart nicht automatisch“ → Aufgabe mit Schritt „Neustart anfordern“ oder Ring anpassen |

## Noch nicht auf echten Geräten geprüft
- Patchday komplett über Test → Server → Alle auf Windows-Testgeräten (echtes Windows Update).
- Neustart-Szenarien (automatisch mit Ankündigung, nicht automatisch), Offline-Geräte (Installation im nächsten Fenster nach Wiederverbindung).
- Cache-Trefferquote mit `cache-stats.sh` dokumentieren; WSUS-Option mit einer Test-WSUS-VM.
- Linux: echte apt-Updates über Ringe (CI prüft Suche und Konfiguration).
