# OS-Deployment – Handbuch

Neuinstallation von **Windows 11**, **Ubuntu 24.04** und **Debian 12** über das Netzwerk (UEFI, Secure Boot bleibt an), vom leeren Gerät bis zum registrierten Agenten.

## Ablauf
1. **Vorlage** anlegen (OS-Deployment → Vorlagen). Sie legt fest:
   - Bootmedium
   - bei Windows: Image und Edition
   - Sprache, Tastatur, Zeitzone
   - Name des lokalen Administrators
   - bei Windows: Treiber je Modell und Produktschlüssel (optional)
2. **Zuweisung** anlegen: Gerätename, MAC-Adresse und/oder SMBIOS-UUID, Vorlage, optional der Domänenbeitritt. Es gibt drei Wege:
   - OS-Deployment → „Zuweisung“
   - Gerätedetails → „Neu installieren“ (MAC und UUID kommen aus dem Inventar)
   - „Unbekannte PXE-Geräte“ → „Zuweisen“ (Geräte, die schon per Netzwerk starten wollten)
3. Gerät **per Netzwerk starten** (Boot-Menü, meist F12). Der OSD-Dienst antwortet nur Geräten mit offener Zuweisung.
4. Fortschritt und Protokoll stehen in der Zuweisung. Die Zustände sind: wartet → startet → wird installiert → wird abgeschlossen → **fertig**. Fertig heißt: Der Agent hat sich mit dem Einmal-Registrierungstoken dieser Installation angemeldet. Das Gerät erscheint dann in der Geräteliste.
5. Das Kennwort des lokalen Administrators ist je Installation zufällig. Abrufbar ist es in der Zuweisung, nur mit Grund und mit Audit-Eintrag.

**Wiederholen** setzt eine beendete Zuweisung zurück, mit neuem Token und neuem Kennwort. **Abbrechen** beendet eine offene Zuweisung.

Zeitlimits:
- Ohne Rückmeldung seit 6 Stunden gilt die Installation als fehlgeschlagen.
- Registriert sich der Agent nicht innerhalb von 4 Stunden nach dem Abschluss, ebenso.
- Nie gestartete Zuweisungen verfallen nach 7 Tagen (einstellbar bis 30).

## Medienverzeichnis
Standard: `osd-media` (`EDGAR_OSD_MEDIA_DIR`). Die Oberfläche (Reiter „Medien“) prüft die Vollständigkeit. Groß- und Kleinschreibung spielt keine Rolle.

```
osd-media/
  winpe/<name>/          bootmgfw.efi, BCD, boot.sdi, boot.wim   (aus prepare-winpe.ps1)
  windows/<name>/        install.wim oder install.esd           (aus Ihrem Installationsmedium, Ordner sources)
  drivers/<Hersteller>/<Modell>/   Treiber (.inf/.sys/.cat), beliebig verschachtelt
  linux/<name>/          shimx64.efi, grubx64.efi, Kernel, initrd [, ISO]
```

### Windows
1. Auf einem Windows-Admin-PC das **Windows ADK** und das **Windows PE add-on** installieren (kostenlos von Microsoft).
2. In einer PowerShell „Als Administrator ausführen“:
   `.\deploy\osd\prepare-winpe.ps1 -Name win11 -ServerUrl http://<OSD-IP>:8090`
   Das erzeugt `out\win11\` mit dem **von Microsoft signierten** Boot-Manager, BCD, boot.sdi und boot.wim. WinPE enthält PowerShell und das Installationsskript, aber keine Geheimnisse.
3. Den Ordner nach `osd-media/winpe/win11/` kopieren und `install.wim` (oder `install.esd`) aus dem Installationsmedium nach `osd-media/windows/win11-24h2/` (Ihre Lizenzen).
4. Den Image-Index der Edition ermitteln: `dism /Get-WimInfo /WimFile:install.wim` (z. B. 3 = Pro).
5. Treiber: Herstellerpakete für die Bereitstellung (Dell „Driver Pack“, HP „Driver Pack“, Lenovo „SCCM Package“) entpacken nach `drivers/<Hersteller>/<Modell>/`.
   - Der Hersteller wird über den Anfang des Namens zugeordnet („Dell“ passt zu „Dell Inc.“).
   - Das Modell wird als Präfix des WMI-Modellnamens zugeordnet.

Ablauf in WinPE:
1. Erste interne Festplatte (kein USB, mindestens 30 GB) **vollständig löschen** und als GPT/UEFI einrichten.
2. Image per HTTP laden und anwenden, Treiber einbinden.
3. `unattend.xml` und `SetupComplete.cmd` mit dem Agent-MSI ablegen, `bcdboot`, Neustart.
4. Die Windows-Einrichtung läuft ohne Eingriff. `SetupComplete.cmd` installiert den Agenten und löscht sich danach samt Antwortdatei und MSI.

**Domänenbeitritt** ohne Kennwort in der Antwortdatei, per Offline-Domänenbeitritt:
1. Auf einem Domänenrechner `djoin /provision /domain example.com /machine PC-0815 /savefile pc-0815.txt` ausführen.
2. Den Dateiinhalt bei der Zuweisung einfügen. Er wird verschlüsselt gespeichert.

### Ubuntu 24.04
Aus dem Ubuntu-Archiv (bzw. den Paketen `shim-signed` und `grub-efi-amd64-signed`) nach `osd-media/linux/ubuntu-24.04/`:

| Datei | Quelle |
|---|---|
| `shimx64.efi` | `shimx64.efi.signed` (Paket shim-signed) |
| `grubx64.efi` | `grubnetx64.efi.signed` (Paket grub-efi-amd64-signed) |
| `vmlinuz`, `initrd` | aus dem live-server-ISO (`casper/vmlinuz`, `casper/initrd`) |
| `ubuntu-24.04.x-live-server-amd64.iso` | das ISO selbst (wird per HTTP geladen) |

Die Installation läuft über **autoinstall**: LVM auf der ganzen Platte, OpenSSH-Server, Benutzer mit SHA-512-Kennwort-Hash und optional der apt-Proxy aus den Update-Einstellungen. Am Ende wird der Agent als .deb installiert, über `/etc/edgar-agent/enroll.json` mit Einmal-Token.

### Debian 12
Aus `debian-installer` (netboot, `bookworm/main/installer-amd64/current/images/netboot/`) und den signierten Paketen nach `osd-media/linux/debian-12/`:

| Datei | Quelle |
|---|---|
| `shimx64.efi` | `shimx64.efi.signed` (Paket shim-signed) |
| `grubx64.efi` | `grubnetx64.efi.signed` (Paket grub-efi-amd64-signed) |
| `linux`, `initrd.gz` | `debian-installer/amd64/linux` und `initrd.gz` aus netboot |

Die Installation läuft über **Preseed**: LVM, Standard und SSH, Spiegel deb.debian.org, optional über den apt-Proxy (apt-Cache des Server-Stacks).

## Netz und Sicherheit
- Der OSD-Dienst (`docker compose --profile osd up -d`) läuft im **Host-Netz** und gehört **nur ins PXE-VLAN**.
  - Ports: UDP 67/4011 (DHCP-Proxy), UDP 69 (TFTP), TCP 8090 (HTTP).
  - Der vorhandene DHCP-Server vergibt weiter die Adressen. Der DHCP-Proxy nennt nur Bootserver und Bootdatei.
  - Läuft auf demselben Host ein DHCP-Server, oder sollen DHCP-Optionen statt des Proxys genutzt werden: `EDGAR_OSD_PROXYDHCP=off`. Dann am DHCP-Server Option 66 = OSD-IP und Option 67 = Bootdatei setzen: Windows `winpe/<name>/bootmgfw.efi` plus Option 252 = `\winpe\<name>\BCD`, Linux `linux/<name>/shimx64.efi`. Das gilt dann für alle PXE-Geräte im Netz, die PXE-Antwort hängt also nicht mehr an einer Zuweisung. Die Installation selbst startet trotzdem nur mit Zuweisung.
  - Über DHCP-Relay (IP-Helper) funktioniert der Proxy ebenfalls.
- Nur **UEFI x64**. BIOS/Legacy-Clients werden abgewiesen, mit Hinweis im Protokoll.
  - Windows startet per PXE/TFTP mit Microsofts signiertem Boot-Manager.
  - Linux startet per PXE oder UEFI-HTTP-Boot mit shim/GRUB der Distribution. Secure Boot bleibt an.
- **Zugriffsschutz:**
  - Bootdateien (winpe/, linux/) enthalten nichts Geheimes.
  - Images, Treiber, Antwortdateien und Agent gibt es nur mit dem **Installations-Token** der Zuweisung (32 Byte Zufall). Gültig ist es nur, solange die Zuweisung offen ist.
  - Antwortdateien sind nur begrenzt oft abrufbar und nur von der ersten IP-Adresse, die sie holt. Andere Adressen werden abgewiesen, die Zuweisung zeigt dann eine **Warnung** mit beiden Adressen. Linux darf zwischen Antwortdatei und Abschlussskript einmal die Adresse wechseln, auch das wird gemeldet.
- **Kennwörter:**
  - Linux-Antwortdateien enthalten nur den SHA-512-Hash.
  - Die Windows-Antwortdatei enthält das Kennwort im von Windows vorgegebenen Format (nur verschleiert). Sie ist nur per Token abrufbar und wird nach der Einrichtung gelöscht.
  - Das Registrierungstoken gilt einmal und 48 Stunden.
- Empfehlung: lokale Admin-Kennwörter danach per Windows LAPS verwalten.

## Fehlerbilder
| Anzeige | Ursache / Abhilfe |
|---|---|
| Warnung „… abgewiesen: Die Antwortdateien gingen bereits an …“ | Das Gerät wurde während der Installation neu gestartet und hat eine andere Adresse bekommen: Zuweisung abbrechen und wiederholen. Gehört eine Adresse nicht zum Gerät, hat jemand anderes im PXE-Netz die Daten abgerufen: Installation abbrechen, Netz prüfen. |
| Gerät erscheint unter „Unbekannte PXE-Geräte“ | keine offene Zuweisung für diese MAC/UUID. Zuweisen, oder MAC der Boot-Netzwerkkarte prüfen (Dockingstation/USB-Adapter haben eigene MACs). |
| „nur UEFI x64 wird unterstützt“ | Im Firmware-Setup Legacy/CSM abschalten. |
| Gerät startet nicht per Netzwerk | PXE im Firmware-Setup einschalten, OSD-Dienst läuft? (Hinweis oben auf der Seite), VLAN/IP-Helper prüfen. |
| WinPE: „Kein Installationsauftrag“ | Zuweisung inzwischen abgebrochen oder abgelaufen. |
| „Windows-Image fehlt auf dem Server“ | Medien prüfen (Reiter „Medien“). |
| „keine Rückmeldung seit 6 Stunden“ | Bildschirm am Gerät prüfen, Zuweisung wiederholen. |
| „Agent hat sich nicht registriert“ | Netz vom neuen System zum Agent-Port, enthält das Server-Image Agent-Pakete (*Geräte → Agent herunterladen*) oder ist unter Agent-Updates eine Version „für alle“ freigegeben? |
