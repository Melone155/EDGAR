# Linux-Agent (Debian, Ubuntu)

Unterstützt: Debian 12/13, Ubuntu 22.04/24.04 (Desktop und Server), amd64 und arm64.

## Pakete
| Paket | Inhalt |
|---|---|
| `edgar-agent_<version>_<arch>.deb` | `/usr/bin/edgar-agent`, systemd-Dienst `edgar-agent.service` (startet automatisch), Datenordner `/var/lib/edgar-agent` (nur root) |
| `edgar-kiosk_<version>_<arch>.deb` | Software-Kiosk für den Desktop (`/usr/bin/edgar-kiosk`), Startmenü-Eintrag, Autostart bei der Anmeldung (`/etc/xdg/autostart`); benötigt `libwebkit2gtk-4.1-0` und GTK3 (werden von apt mitinstalliert) |

Gebaut werden beide in der CI (Job `linux-agent`, Artefakt `agent-linux`) – ohne dpkg-Werkzeuge über `tools/mkdeb`, geprüft mit `dpkg-deb` und einer Probeinstallation.

## Installation und Registrierung
Am einfachsten das Paket unter **Agent herunterladen** laden und mit `apt install ./edgar-agent_<version>_amd64.deb` installieren: Serveradresse und Registrierungsschlüssel sind eingebaut (`/etc/edgar-agent/enroll.json`, nur root; der Agent löscht die Datei nach der Registrierung).

Mit einem unveränderten Paket aus der CI und einem eigenen Token (`POST /api/v1/enrollment-tokens`):

**Einzelnes Gerät**
```
sudo apt install ./edgar-agent_<version>_amd64.deb
sudo edgar-agent enroll --bootstrap-b64 <Base64> --token pt_…
sudo edgar-agent status
```

**Verteilung per Skript/Ansible** – Registrierung beim ersten Start, das Token liegt nur kurz und nur für root lesbar auf dem Gerät:
```
printf '%s' '{"bootstrap":"<Base64>","token":"pt_…"}' | sudo install -D -m 600 -o root -g root /dev/stdin /etc/edgar-agent/enroll.json
sudo apt install -y ./edgar-agent_<version>_amd64.deb
```
Der Agent prüft, dass die Datei root gehört und die Rechte 600 hat, registriert sich und löscht sie.

**Software-Kiosk** (nur Desktop): `sudo apt install ./edgar-kiosk_<version>_amd64.deb`. Unter GNOME braucht das Symbol im Infobereich die AppIndicator-Erweiterung (Ubuntu: vorinstalliert; Debian: Paket `gnome-shell-extension-appindicator`, wird empfohlen). Ohne Erweiterung: Kiosk über das Startmenü öffnen.

## Betrieb
- Protokoll: `journalctl -u edgar-agent`
- Zustand: `sudo edgar-agent status`
- Entfernen: `sudo apt remove edgar-agent` (Identität bleibt), `sudo apt purge edgar-agent` (alles weg; das Gerät danach in der Oberfläche sperren)
- Selbstupdate: `.deb` mit `edgar-release sign --os linux --arch amd64 --file edgar-agent_<v>_amd64.deb --version <v>` signieren und unter **Agent-Updates** hochladen. Der Agent installiert in einer eigenen systemd-Unit (`systemd-run`), damit der Neustart des Dienstes die Installation nicht unterbricht.

## Inventar
Rechner (DMI: Hersteller, Modell, Seriennummer, BIOS, Mainboard), Virtualisierung, Betriebssystem (os-release, Kernel, Startzeit), Prozessoren, Arbeitsspeicher und Speicherriegel (dmidecode), Datenträger (NVMe/SATA/virtio, SSD/HDD), Laufwerke mit Belegung, Netzwerk (MAC, IP, Gateway, DNS, DHCP), Grafik (lspci), TPM, angemeldeter Benutzer (logind), installierte Pakete (dpkg), Dienste mit Zustand und Starttyp (systemd).

## Schritte für Aufgaben
| Schritt | Linux |
|---|---|
| Shell-Skript | `/bin/sh`, `/bin/bash`, `/bin/zsh`; als root oder **als angemeldeter Benutzer** (aktive Sitzung laut logind, mit DISPLAY/DBus; Arbeitsordner ist ein eigener Ordner des Benutzers, Skript und mitgelieferte Programme liegen daneben und sind dort nicht austauschbar) |
| Pakete installieren / entfernen (apt) | neu; nicht interaktiv, wartet auf die apt-Sperre, Konfigurationsdateien bleiben erhalten; Paketnamen werden streng geprüft (keine Optionen einschleusbar) |
| .deb-Paket installieren | neu; Datei aus dem Repository, Abhängigkeiten über apt |
| Dienst steuern | systemd: starten/stoppen/neu starten, Starttyp automatisch/manuell/deaktiviert (maskiert) |
| Bedingung „Software installiert“ | über dpkg (Paketname) |
| Programm ausführen, Dateien, Variablen, Neustart | wie Windows |

## Geprüft
- CI (`linux-agent`, Ubuntu, als root, echter Agent): Inventar; Aufgabe mit Shell, apt install, Bedingung, .deb aus dem Repository, systemd-Dienst starten/stoppen, „als Benutzer“ ohne Sitzung (sauberer Fehler), apt remove, abgewehrte Options-Einschleusung; Kiosk über den Unix-Socket mit root-Agent. Paket: `dpkg-deb`-Prüfung, Installation, Dienst aktiv und eingerichtet, Datenordner 700, purge entfernt alles.
- Lokal unter Windows: Auswertung aller Linux-Quellen mit Beispieldaten, Bau beider Pakete (amd64/arm64).

## Noch nicht auf echten Geräten geprüft
Debian 12/13 und Ubuntu 22.04/24.04 (Desktop + Server): Registrierung, Inventar, Beispielaufgabe, Kiosk-Eintrag am Desktop (GNOME, ggf. KDE), Selbstupdate.
