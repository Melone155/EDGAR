# Threat Model

Dieses Dokument beschreibt, was EDGAR schützt, wem es vertraut, welche Bedrohungen betrachtet wurden und was bewusst nicht abgedeckt ist. Es gehört zur [Sicherheitsprüfung](sicherheitspruefung.md) (ASVS-Prüfliste, Restrisiken R1–R7). Den Aufbau zeigt [architektur.md](architektur.md).

Stand: 2026-12-16. Grundlage ist die Durchsicht des Quelltexts. Einen externen Penetrationstest gab es noch nicht.

## 1. Was geschützt wird

| Wert | Warum er wichtig ist |
|---|---|
| Befehlsgewalt über die Geräte | Aufträge laufen als SYSTEM bzw. root. Wer Aufträge erteilen kann, kontrolliert alle Geräte. |
| Master-Key (`secrets/master_key`) | Schützt alle Geheimnisse in der Datenbank, auch den CA-Schlüssel und den Auftragsschlüssel |
| Auftragsschlüssel (Ed25519) | Agenten führen nur damit signierte Aufträge aus |
| Update-Signaturschlüssel | Signiert Agent-Versionen. Liegt **nicht** auf dem Server |
| Geräte-CA und Gerätezertifikate | Identität von Server und Geräten |
| BitLocker-Wiederherstellungsschlüssel | Öffnen verschlüsselte Laufwerke |
| SSH-Schlüssel agentloser Geräte | In der Stufe „Verwaltung“ gleichbedeutend mit root |
| OSD-Geheimnisse | Admin-Kennwort, Domänenbeitritt und Registrierungstoken je Installation |
| Agent-Pakete mit eingebauter Registrierung | Wer ein Paket besitzt, kann Geräte anmelden |
| Admin-Konten und Sitzungen | Es gibt nur eine Rolle: Jeder Admin darf alles |
| Audit-Log | Nachweis, wer was getan hat |

## 2. Angreifer

| Angreifer | Fähigkeiten | Betrachtet |
|---|---|---|
| Unbekannter im Netz | erreicht Weboberfläche und Agent-Port | ja |
| Normaler Benutzer eines verwalteten Geräts | eigene Programme, Kiosk, keine Adminrechte | ja |
| Admin eines verwalteten Geräts | voller Zugriff auf dieses eine Gerät und dessen Zertifikat | ja: Andere Geräte und der Server dürfen nicht betroffen sein |
| Teilnehmer im PXE-Netz | sieht und sendet DHCP, TFTP und HTTP | nur eingeschränkt, siehe T13–T15 |
| Besitzer eines Agent-Pakets | kann Geräte registrieren | ja, siehe T6 |
| EDGAR-Admin mit böser Absicht | alles, was die Oberfläche bietet | nur Nachweis über das Audit-Log (T4, T5) |
| Root auf dem Server-Host | Master-Key und Datenbank | nein, akzeptiert (T18) |

## 3. Vertrauensgrenzen

| Grenze | Strecke | Schutz |
|---|---|---|
| **G1** | Admin-Browser/Admin-Client → Reverse Proxy → API | TLS am Proxy, Anmeldung mit zweitem Faktor oder SSO, CSRF-Schutz |
| **G2** | Agent → Agent-Port | TLS 1.3 mit Gerätezertifikat, festgelegte CA |
| **G3** | Benutzer bzw. Kiosk-App → Agent auf demselben Gerät | Rechte auf Dateien und Registry, Prüfung der Gegenseite, nur Eintrags-IDs |
| **G4** | PXE-Client → OSD-Dienst | **nicht authentifiziert**, Schutz durch getrenntes Netz |
| **G5** | Server → Internet (Feeds, Updates) | nur HTTPS, feste Ziele |
| **G6** | Server-Host und Backup | Betrieb, Dateirechte |
| **G7** | Worker → agentlose Linux-Geräte | SSH mit bestätigtem Host-Key |
| **G8** | Quelltext → CI → veröffentlichte Pakete und Images | GitHub-Rechte, Prüfungen in der CI, Signatur der Updates |

## 4. Annahmen

Trifft eine Annahme nicht zu, gelten die Bewertungen unten nicht.

1. Die Weboberfläche ist nur über **HTTPS** erreichbar. Ohne TLS sind Passwörter und Sitzungen im Netz mitlesbar.
2. `EDGAR_TRUSTED_PROXIES` enthält nur den eigenen Reverse Proxy.
3. Das PXE-Netz ist getrennt, und nur vertrauenswürdige Personen haben dort Zugang.
4. Server-Host, Docker und Backup sind nur wenigen Admins zugänglich.
5. Agent-Pakete liegen nicht auf Freigaben, die jeder lesen kann. Gerät ein Paket in falsche Hände, wird es in der Oberfläche gesperrt.
6. Der Update-Signaturschlüssel liegt getrennt vom Server.
7. Die Fingerabdrücke agentloser Geräte werden über einen zweiten Weg verglichen.

## 5. Regeln, die immer gelten müssen

Änderungen am Code dürfen diese Regeln nicht verletzen:

1. Der Agent führt nur Aufträge aus, die mit dem bei der Registrierung gemerkten Schlüssel signiert, für dieses Gerät bestimmt und nicht abgelaufen sind.
2. Der Agent installiert nur Updates mit gültiger Offline-Signatur.
3. Ein Gerät sieht und ändert nur eigene Daten. Die Geräte-ID kommt aus dem Zertifikat, nie aus der Nachricht.
4. Ein normaler Benutzer kann keine Datei beeinflussen, der der Agent vertraut oder in die er mit vollen Rechten schreibt.
5. Der Kiosk startet nur freigegebene Einträge und kann keine Parameter bestimmen.
6. Jede Route unter `/api/` verlangt eine volle Sitzung. Ausnahmen sind nur Einrichtung, Anmeldung und Versionsabfrage.
7. Geheimnisse stehen nie im Klartext in Datenbank, Protokoll oder Audit-Log.
8. Wer einen BitLocker-Schlüssel oder ein OSD-Kennwort abruft, hinterlässt immer einen Audit-Eintrag.

## 6. Bedrohungen (STRIDE)

S = falsche Identität, T = Manipulation, R = Abstreiten, I = Datenabfluss, D = Ausfall, E = mehr Rechte als erlaubt.

| # | Grenze | Bedrohung | Gegenmaßnahme | Restrisiko |
|---|---|---|---|---|
| T1 | G1 | S: Passwort erraten/gestohlen | MFA Pflicht, gemeinsame Sperre für Passwort und zweiten Faktor (Zähler endet erst mit der vollständigen Anmeldung), Ratenbegrenzung, Sperrliste | gering bis mittel: Wer das Passwort kennt, kann das Konto durch falsche Codes sperren |
| T2 | G1 | S: Sitzung stehlen (XSS, Netzwerk) | HttpOnly/Secure/`__Host-`, CSP, TLS, Leerlauf 30 min | gering |
| T3 | G1 | T: CSRF | Token + Origin + SameSite, automatisch getestet | gering |
| T4 | G1 | E: kompromittiertes Admin-Konto | nur persönliche Konten, Audit-Log, Abruf von Schlüsseln mit Grund; **aber:** ein Admin kann alles (eine Rolle) | **mittel**: organisatorisch (wenige Admins, Audit-Auswertung) |
| T5 | G1 | R: Admin bestreitet Aktion | Audit-Log mit Hash-Kette, Trigger gegen Änderung, Export | gering |
| T6 | G2 | S: gefälschter Agent | Registrierung nur mit Token oder Paketschlüssel (unbefristet, sperrbar), Gerätezertifikat, Sperre, Grenze je Absenderadresse. Ein gesperrter Rechner kommt mit einem Paket erst nach Zulassung zurück | mittel: Wer ein Agent-Paket besitzt, kann Geräte anmelden. Die Sperre erkennt den Rechner an seiner selbst gemeldeten Maschinen-ID, ein Angreifer kann sie ändern. Nach einem Vorfall deshalb auch die Pakete sperren |
| T7 | G2 | S: gefälschter Server | Agent pinnt die Geräte-CA aus der Bootstrap-Datei | gering |
| T8 | G2 | T: manipulierter Auftrag/Paket | Ed25519-Signatur, SHA-256, Nonce, Ablauf | gering |
| T9 | G2 | I: Diebstahl des Gerätezertifikats | Schlüssel nur für SYSTEM/root lesbar, Zertifikat kurzlebig, Sperre in der Oberfläche | gering |
| T10 | G2 | D: viele Verbindungen / große Inventare | Größenlimits, TLS 1.3, Datenbankprüfung je Anfrage | mittel bei sehr vielen Geräten (Lasttest offen) |
| T11 | G3 | E: Benutzer startet beliebige Befehle über den Kiosk | nur freigegebene Einträge, IPC prüft Gegenseite, keine freien Parameter | gering |
| T12 | G3 | S: fremdes Programm gibt sich als Kiosk aus und fragt die BitLocker-PIN ab | PIN-Abfrage geht vom Agenten aus und nur an die aktive Sitzung; PIN gilt nur für den Start | gering |
| T13 | G4 | S: Rogue-PXE / falscher Bootserver | Secure Boot (nur signierte Bootloader), eigenes VLAN | mittel: VLAN-Disziplin nötig |
| T14 | G4 | I: Abruf von Antwortdateien/Images durch Dritte im VLAN | eigenes, getrenntes Netz; Token je Installation, Abrufgrenze, nur offene Zuweisung, keine Klartext-Kennwörter (Linux). Die Antwortdateien gehen nur an die erste abrufende Adresse, andere werden abgewiesen und in der Zuweisung gemeldet | **mittel**: Geräte werden nur an MAC/UUID erkannt. Wer schneller ist als das Gerät oder dessen Adresse fälscht, bekommt die Daten; im ersten Fall scheitert die echte Installation mit einer Warnung. Das Windows-Kennwort ist nur verschleiert, es wird nach der Einrichtung gelöscht und sollte per LAPS rotiert werden |
| T15 | G4 | T/D: Neuinstallation fremder Geräte | Antwort nur bei offener Zuweisung (MAC/UUID), Zuweisung nur durch Admin | gering |
| T16 | G5 | T: manipulierte Feeds | nur HTTPS, Parser mit Größenlimits; Feeds beeinflussen nur Berichte, keine Ausführung | gering |
| T17 | G6 | I: Diebstahl des Backups | Backup enthält Master-Key → Sicherung verschlüsseln, Zugriff beschränken | **mittel**: hängt am Betrieb der Sicherung |
| T18 | G6 | I/T: Root auf dem Server-Host | Root hat Master-Key und Datenbank. Gegenmaßnahmen sind nur organisatorisch (Härtung des Hosts, wenige Admins). Der Update-Signaturschlüssel liegt nicht auf dem Server, Agent-Updates bleiben also geschützt | **hoch, akzeptiert** (inhärent) |
| T19 | G6 | D: Verlust des Master-Keys | separate Kopie im Passwort-Tresor (Betriebsvorgabe), `restore-check` erkennt falschen Key | mittel |
| T20 | G7 | S: gefälschtes Zielsystem (Man-in-the-Middle) | Host-Key wird beim ersten Kontakt angezeigt und erst nach Bestätigung durch einen Admin (oder bei vorab eingetragenem Fingerabdruck) festgelegt; danach nur noch dieser Schlüsseltyp; eine Änderung stoppt alle Verbindungen | gering, wenn der Fingerabdruck über einen zweiten Weg verglichen wird |
| T21 | G7 | I/E: Diebstahl der SSH-Schlüssel | je Gerät eigener Ed25519-Schlüssel, verschlüsselt mit dem Master-Key (AAD = Geräte-ID); `restrict` in authorized_keys (keine Weiterleitungen, kein Terminal), optional `from=` auf die Server-Adresse; Sperre löscht den Schlüssel | **mittel**: Stufe „Verwaltung“ bedeutet Root per sudo. Wer Datenbank und Master-Key hat (T18), kann auf allen agentlosen Geräten Befehle ausführen – vergleichbar mit dem Auftrags-Signaturschlüssel, aber ohne Signaturprüfung auf dem Ziel |
| T22 | G7 | D/T: offener SSH-Port auf den Zielsystemen | Port 22 nur vom Server aus erlauben (Firewall des Ziels), keine Kennwort-Anmeldung | gering |
| T23 | G3 | E: lokaler Benutzer beeinflusst Dateien oder Ordner des Agenten | Der Dienst prüft `C:\ProgramData\EDGAR` vor jedem Start (Besitzer, Rechte, Verknüpfungen) und übernimmt nichts Fremdes. Bei Schritten „als Benutzer“ legt er Skripte und Programme in einem Ordner ab, den der Benutzer nicht ändern kann | gering: Ein Benutzer kann den Start stören, aber nichts unterschieben. Die MSI-Kopie mit dem Registrierungsschlüssel ist nach der Installation kurz lesbar, bis der Dienst sie schützt |
| T24 | G2 | S/D: Besitzer eines Agent-Pakets verdrängt ein vorhandenes Gerät | Maschinen-ID nötig, alter Eintrag wird als „ersetzt“ angezeigt, Audit-Eintrag, Paket sperrbar | gering bis mittel |
| T25 | G8 | T: manipulierte Abhängigkeit oder CI-Aktion verändert Pakete | Lockfiles, alle Aktionen auf Commits und Go-Werkzeuge auf Versionen festgelegt, `govulncheck`, Trivy, SBOM, Veröffentlichung nur nach bestandenen Prüfungen | gering bis mittel: Selbstupdates schützt die Offline-Signatur, die Erstinstallation nicht |

## 7. Offene Arbeiten

| # | Punkt | Betrifft |
|---|---|---|
| A1 | Externer Penetrationstest | alle |
| A2 | Optionale Freigabe durch einen Admin, bevor Installationsdaten im PXE-Netz herausgegeben werden | T14 |
| A3 | Lasttest mit Ziel-Mengengerüst | T10 |

## 8. Nicht abgedeckt

- Angriffe durch Root auf dem Server-Host
- Sicherheitslücken in Windows, Linux, Docker, PostgreSQL oder im Reverse Proxy
- Physischer Zugriff auf ein laufendes, entsperrtes Gerät
- Überlastungsangriffe auf das Netz

## 9. Pflege

Das Dokument wird angepasst, wenn eine neue Schnittstelle, ein neues Geheimnis, eine neue Rolle oder ein neuer Schritt mit vollen Rechten dazukommt. Schwachstellen bitte vertraulich melden, siehe [SECURITY.md](../SECURITY.md).
