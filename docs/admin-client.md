# Admin-Client (Windows und macOS)

## Prinzip
Der Admin-Client ist ein schlankes Desktop-Programm (Wails, System-WebView). Er zeigt **die Weboberfläche des gewählten Servers**. Dadurch hat er immer genau den Funktionsumfang des Servers, auch nach Server-Updates; es gibt keine zweite Oberfläche, die gepflegt werden müsste.

Zusätzlich zum Browser bietet er:

| Funktion | Umsetzung |
|---|---|
| Serverprofile | mehrere Server (z. B. Produktion, Test); beim Start wird das zuletzt verwendete Profil automatisch verbunden |
| Angemeldet bleiben | Das Sitzungs-Cookie liegt im **Schlüsselbund des Betriebssystems** (Windows-Anmeldeinformationsverwaltung bzw. macOS-Schlüsselbund, Eintrag „EDGAR Admin-Client“). Die WebView selbst sieht das Cookie nie. Abmelden löscht den Eintrag. |
| SSO (Pocket ID, Entra ID) | Anmeldung im **Standardbrowser** nach RFC 8252: Der Browser meldet sich beim Anbieter an, der Server gibt einen einmaligen, 60 s gültigen Code an den Client (lokale Rückleitung auf 127.0.0.1) und der Client tauscht ihn mit PKCE gegen die Sitzung. Beim Anbieter ist **nichts zusätzlich einzutragen** – die Rückleitungsadresse ist dieselbe wie bei der Browser-Anmeldung. |
| Firmenzertifikat | Vertrauen über den Zertifikatsspeicher des Betriebssystems. Ist das Stammzertifikat der Firma nicht installiert, meldet der Client das beim Verbinden verständlich. |
| Nur https | Profile akzeptieren nur `https://`-Adressen (Ausnahme: `localhost` für Entwicklung). |

Technisch arbeitet der Client als Reverse-Proxy zwischen WebView und Server: Er ergänzt die Sitzung, setzt den `Origin`-Header auf den Server (dessen CSRF-Prüfung greift unverändert) und entfernt alle `Set-Cookie`-Header vor der WebView. Rechte hat der Client keine zusätzlichen – er nutzt dieselbe API wie der Browser.

## Dateien
| Plattform | Datei | Hinweise |
|---|---|---|
| Windows 10/11 x64 | `edgar-admin-windows-x64.exe` | eine Datei, keine Installation nötig; braucht die WebView2-Laufzeit (in Windows 10/11 enthalten). Signiert mit dem Codesignatur-Zertifikat (`scripts/build-admin.ps1 -Sign` bzw. CI). |
| macOS 11+ Apple Silicon | `EDGAR-Admin-macos-arm64.zip` | enthält `EDGAR Admin.app` |
| macOS 11+ Intel | `EDGAR-Admin-macos-amd64.zip` | enthält `EDGAR Admin.app` |

Bauen: `powershell -File scripts\build-admin.ps1 -Version 0.1.0` (Ergebnis in `dist\admin-client\`). Die macOS-Pakete entstehen ohne Mac (Wails „purego“); die CI baut alles im Job `admin-client`.

**macOS ohne Apple-Developer-ID:** Die App ist nicht notarisiert. Beim ersten Start einmalig im Finder per Rechtsklick → „Öffnen“ bestätigen, oder im Terminal:
```
xattr -dr com.apple.quarantine "/Programme/EDGAR Admin.app"
```
Für eine Verteilung ohne diese Rückfrage wird eine Developer ID mit Notarisierung benötigt.

## Bedienung
1. Starten → „Server hinzufügen“: Adresse (z. B. `https://edgar.example.com`) und optional einen Namen eingeben. Der Client prüft, ob dort ein EDGAR-Server antwortet, und verbindet.
2. Anmelden wie im Browser (lokal mit zweitem Faktor oder per SSO-Knopf – dann öffnet sich der Standardbrowser).
3. Menü **Server → Server wechseln …** (Strg/Cmd+Umschalt+S) führt zurück zur Profilauswahl; **Neu laden** (Strg/Cmd+R).

Profile liegen ohne Geheimnisse in `%AppData%\EDGAR\admin-profile.json` bzw. `~/Library/Application Support/EDGAR/admin-profile.json`.

## Noch nicht auf echten Geräten geprüft
- Windows: Start, Anmeldung lokal + SSO (Pocket ID, Entra ID), Neustart ohne erneute Anmeldung, Downloads (CSV, Protokoll, Repository-Datei), Ziehen und Ablegen ins Repository, Bestätigungsdialoge
- macOS (Testgerät vorhanden): dieselben Punkte; zusätzlich Schlüsselbund-Abfrage beim ersten Zugriff, Downloads in WKWebView, Start nach `xattr`
