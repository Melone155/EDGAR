# Schwachstellenmanagement – Handbuch

## Was wird abgeglichen?
| Plattform | Grundlage am Gerät | Feed | Erkennung |
|---|---|---|---|
| Debian, Ubuntu | installierte Pakete mit **Quellpaket und -version** (dpkg) | OSV (Debian Security Tracker, Ubuntu USN/OVAL) | **sicher** |
| Windows (Betriebssystem, Office über Microsoft Update) | **installierter Windows-Build** und **fehlende Updates** aus der Update-Suche (KB-Nummern) | MSRC (Microsoft, monatlich) | **sicher** |
| Windows-Drittsoftware | Softwareliste (Name, Version) über **Software-Zuordnungen** | NVD (CPE-Bereiche) | **wahrscheinlich** |

Der Abgleich läuft alle 10 Minuten neu, nach jedem Inventar und jeder Update-Suche. Die Feeds lädt der Worker täglich (Neuladen von Hand: Schwachstellen → Feeds). Ein Befund verschwindet beim nächsten Abgleich, sobald das Gerät eine behobene Version oder das Update meldet.

## Erkennungsgenauigkeit: „sicher“ und „wahrscheinlich“
- **Sicher (Linux):** Debian und Ubuntu führen für jede Schwachstelle je Release die Paketversion, die sie behebt. Verglichen wird die installierte Quellpaket-Version nach den Regeln von dpkg (Epoche, Revision, `~`). Das ist dieselbe Grundlage wie bei `debsecan` oder dem Ubuntu-Tool `pro fix`. Schwachstellen, für die die Distribution (noch) keinen Fix hat, erscheinen mit „kein Fix bekannt“. Darunter sind viele, die Debian als „unimportant“ einstuft. Filter „Behoben durch“ nutzen.
- **Sicher (Windows):** Microsoft nennt je CVE die behebenden KB-Updates. Fehlt eines davon laut Windows-Update-Suche des Geräts, ist das Gerät betroffen. Zusätzlich wird der installierte Build (z. B. 26100.1742) mit dem Build verglichen, der die Schwachstelle behebt. Das findet auch die Lücken übersprungener Monate, denn Windows meldet nur das neueste kumulative Update als fehlend. Grenzen: Berücksichtigt werden nur die geladenen MSRC-Monate (Standard 24). Ohne erfolgreiche Update-Suche fehlen Befunde für Office und andere Microsoft-Produkte; der Reiter „Schwachstellen“ weist darauf hin. Abgelehnte Updates bleiben als Befund stehen, was gewollt ist.
- **Wahrscheinlich (Drittsoftware):** Der Softwarename aus der Registry wird über eine Zuordnung (regulärer Ausdruck → Hersteller/Produkt im CPE-Namen) mit den Versionsbereichen der NVD verglichen. Unscharf ist das, weil Namen und Versionsschemata der Hersteller nicht einheitlich sind und NVD-Daten mitunter zu weit oder zu eng gefasst sind. Einträge der NVD ohne Versionsangabe („alle Versionen“) werden bewusst nicht verwendet. **Befunde vor dem Handeln prüfen.**

## Ansichten
- **Schwachstellen → Übersicht:** offene Schwachstellen nach Schweregrad, betroffene Geräte, die am weitesten verbreiteten kritischen und hohen Schwachstellen, Warnung bei veralteten Feeds. Die Kachel steht auch auf der Startseite.
- **Schwachstellen → Schwachstellen:** je CVE mit Schweregrad/CVSS, Zahl der Geräte, betroffenen Paketen/KBs/Programmen, Erkennung und „Behoben durch“ (filtern, gruppieren, CSV).
- **CVE-Detail:** Beschreibung, Aliasse (z. B. DSA/USN), behebende KBs und je Gerät die installierte Version und den Fix. Bei KB-Befunden steht dabei, ob das Update für den Ring des Geräts **freigegeben** ist, also die Verknüpfung zum Update-Management.
- **Gerätedetails → Schwachstellen:** alle offenen Befunde eines Geräts.

## Beheben
1. **Windows:** das genannte KB unter **Updates** für die Ringe freigeben. Die Installation läuft im Wartungsfenster oder per Aufgabe „Freigegebene Updates installieren“.
2. **Linux:** die Pakete per Update-Management (apt) freigeben und installieren, oder per Aufgabe mit dem Schritt „apt: Paket installieren“.
3. **Drittsoftware:** neue Version über Softwareverteilung oder Kiosk bereitstellen.

## Software-Zuordnungen
20 gängige Programme sind vorbelegt (7-Zip, Notepad++, Chrome, Edge, Firefox, VLC, PuTTY, WinRAR, KeePass …). Eigene Zuordnungen: Schwachstellen → Software-Zuordnungen → „Zuordnung“. Das Muster sollte möglichst genau sein (`^Programmname`). Hersteller und Produkt stehen so in der NVD, wie unter nvd.nist.gov → CPE-Suche angezeigt. Vorgaben lassen sich abschalten, aber nicht löschen. Neue Zuordnungen wirken nach dem nächsten Laden des NVD-Feeds.

## Feeds und Netz
Downloads laufen ausschließlich über HTTPS (TLS-Prüfung gegen die Zertifikate des Systems). OSV und MSRC bieten keine separaten Signaturen an. Die Integrität sichert TLS, die Archive werden auf Größe begrenzt und auf Format geprüft. Freigaben in der Firewall und den Proxy beschreibt `docs/installation.md` Abschnitt 7.
