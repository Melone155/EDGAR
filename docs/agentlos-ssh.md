# Agentlose Linux-Geräte (SSH) – Handbuch

Für Debian und Ubuntu, auf denen kein Agent laufen soll oder kann, zum Beispiel Appliances, kurzlebige Server oder Systeme mit strengen Softwarevorgaben. Der Server verbindet sich per SSH mit einem eigenen Schlüssel je Gerät. Auf dem Zielsystem wird nichts installiert.

## 1. Was geht und was nicht

| Funktion | Agent | Agentlos (SSH) |
|---|---|---|
| Inventar (Hardware, Software, Dienste, Netzwerk, Anmeldungen) | bei jeder Änderung | alle 6 Stunden und auf Anforderung |
| Update-Suche (apt) | täglich und auf Anforderung | alle 6 Stunden und auf Anforderung |
| Updates im Wartungsfenster des Patch-Rings | ja | ja (Stufe „Verwaltung“), ein Versuch je Fenster, Neustart nach Ring-Einstellung |
| Aufgaben und Pakete | alle Schritte | nur Schritte mit dem Hinweis „agentlos“ (siehe unten), immer als root |
| Software-Kiosk, Ausführung als angemeldeter Benutzer | ja | nein |
| Echtzeit-Status („online“) | ja | nein – Liste zeigt „agentlos“ und den letzten Kontakt |
| Schwachstellen-Abgleich | ja | ja (aus dem Inventar) |

Schritte für agentlose Geräte: Datei herunterladen/löschen/kopieren, Shell-Skript, Programm ausführen, apt installieren/entfernen, .deb installieren, Dienst steuern, Neustart, Update-Suche, Updates installieren, Variable setzen, Bedingung, Gruppe. Bedingungen: alle außer „Registry-Wert vorhanden“. Aufträge mit anderen Schritten lehnt der Server für agentlose Geräte schon beim Anlegen ab.

## 2. Stufen

- **Nur Inventar:** Anmeldung als normaler Benutzer ohne Root-Rechte. Liefert Inventar und verfügbare Updates (aus den vorhandenen Paketlisten, ohne `apt-get update`). Einzelne Inventarbereiche, die Root brauchen (z. B. `dmidecode`), fehlen dann.
- **Verwaltung:** zusätzlich Updates und Aufgaben. Braucht `sudo` ohne Kennwort für den Zielbenutzer, also **faktisch Root-Zugriff** des Servers auf das Gerät. Nur wählen, wo das gewollt ist.

## 3. Gerät einrichten

1. **Weboberfläche → Agentlose Geräte → Gerät hinzufügen:** Adresse, Port, Benutzer (empfohlen: eigener Benutzer `edgar`) und Stufe eintragen. Wer den Fingerabdruck des Host-Keys schon kennt, trägt ihn gleich ein; dann entfällt Schritt 3.
2. **Zielsystem vorbereiten:** Der Dialog zeigt die passenden Befehle zum Kopieren. Sie legen den Benutzer an, tragen den öffentlichen Schlüssel ein und richten bei „Verwaltung“ `/etc/sudoers.d/edgar` ein. Die Schlüsselzeile sieht so aus:

   ```
   restrict ssh-ed25519 AAAA… edgar:<name>
   ```

   `restrict` verbietet Port- und Agent-Weiterleitung, X11 und Terminals; Befehle sind weiter möglich. Empfohlen ist zusätzlich `from="<Adresse des Servers>"` am Zeilenanfang (`from="10.0.0.5",restrict ssh-ed25519 …`). Dann ist der Schlüssel woanders wertlos.
3. **Verbindung prüfen und Host-Key bestätigen:** „Verbindung prüfen“ zeigt Erreichbarkeit, Anmeldung, sudo und den angebotenen Host-Key. Den Fingerabdruck **über einen zweiten Weg** vergleichen, an der Konsole oder in der VM-Verwaltung:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Erst nach der Bestätigung verbindet sich der Worker. Inventar und Update-Suche folgen innerhalb einer Minute.
4. Patch-Ring zuweisen wie bei anderen Geräten (Gerätedetails → Updates).

Voraussetzungen auf dem Ziel: OpenSSH-Server, POSIX-`sh`, `coreutils` (`timeout`, `sha256sum`, `mktemp`), `apt`/`dpkg`, für die Stufe „Verwaltung“ `sudo`. Kennwort-Anmeldung darf ausgeschaltet sein und sollte es auch.

## 4. Betrieb

- **Firewall:** Ausgehend vom Server (Worker-Container) zu den Zielsystemen TCP 22 bzw. den eingetragenen Port. Auf den Zielen SSH nur von der Server-Adresse erlauben.
- **Fehler:** Nach einem Fehlschlag wartet der Worker 2, 4, 8 … höchstens 60 Minuten. Grund und nächster Versuch stehen in der Liste. „Pausiert“ stoppt alle Verbindungen zu einem Gerät.
- **Host-Key geändert:** Der Worker verbindet sich nicht mehr, die Prüfung meldet „GEÄNDERT“. Nur wenn das Gerät nachweislich neu installiert wurde: „Host-Key zurücksetzen“, dann prüfen und den neuen bestätigen. Sonst wie einen Sicherheitsvorfall behandeln (`notfallhandbuch.md`).
- **Schlüssel erneuern** (empfohlen jährlich und bei Verdacht): „Schlüssel erneuern“ erzeugt einen zweiten Schlüssel. Ihn zusätzlich in authorized_keys eintragen. Nach der ersten erfolgreichen Anmeldung gilt nur noch er (Audit „Neuer SSH-Schlüssel aktiv“). Danach die alte Zeile auf dem Ziel entfernen.
- **Gerät sperren** (Gerätedetails → Sperren): Der Server löscht den privaten Schlüssel sofort. Die Zeile in authorized_keys und `/etc/sudoers.d/edgar` auf dem Ziel bitte selbst entfernen.
- **Aufträge abbrechen:** wirkt innerhalb von etwa 5 Sekunden. Der laufende Befehl auf dem Ziel wird beendet.
- **Datensicherung:** Die Schlüssel liegen verschlüsselt in der Datenbank, `restore-check` prüft sie mit („SSH-Schlüssel (agentlos)“).

## 5. Sicherheit

Siehe `threat-model.md`, Bedrohungen T20–T22, und `sicherheitspruefung.md`, Restrisiko R7. Kurz: Der Server hält bei der Stufe „Verwaltung“ Root-Zugänge zu diesen Geräten. Anders als beim Agenten prüft das Ziel keine Auftragssignatur, es vertraut dem Schlüssel. Die Schlüssel sind mit dem Master-Key verschlüsselt und je Gerät verschieden. `from=`, Firewall und die Stufe „Nur Inventar“ begrenzen den Schaden.
