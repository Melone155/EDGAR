# Sicherheitsprüfung – ASVS Level 2

Grundlage: OWASP ASVS 4.0.3, Level 2. Prüfgegenstand: Server (Web-API, Agent-Schnittstelle, OSD-Dienst, Worker), Weboberfläche, Admin-Client, Agent und Kiosk.
Art der Prüfung: **Selbstprüfung durch die Entwicklung** (Code-Durchsicht und automatisierte Tests). Sie ersetzt **nicht** den externen Penetrationstest (Abschnitt 4).

Legende: ✅ erfüllt · ⚠️ teilweise / mit Restrisiko · ⛔ offen · — nicht anwendbar

## 1. Befunde dieser Prüfung (behoben)

| # | Befund | Schwere | Behebung |
|---|---|---|---|
| B1 | Neues Passwort gleich dem alten führte zu HTTP 500 statt einer Meldung | niedrig | eigener Fehler `weak_password` (400) |
| B2 | Passwortregel prüfte nur die Länge; „Sommer2026!!!“ oder der eigene Benutzername wurden angenommen (ASVS 2.1.7) | mittel | Sperrliste häufiger Passwortstämme, Benutzername, nur Ziffern, mindestens 5 verschiedene Zeichen |
| B3 | Passwortänderung ohne Ratenbegrenzung: Mit gestohlener Sitzung ließ sich das alte Passwort beliebig oft raten (ASVS 2.2.1) | mittel | eigenes Limit, 5 Versuche, dann 1 je 12 s pro IP |
| B4 | NATS-Container lief im Stack mit, wurde aber nicht genutzt: unnötige Angriffsfläche (ASVS 14.1) | niedrig | aus Compose entfernt |
| B5 | Kein Notfallzugang: Verlor der einzige Admin sein TOTP-Gerät, half nur ein Eingriff direkt in der Datenbank | mittel (Verfügbarkeit) | `edgar-server admin-recover` (Konsole, Audit-Eintrag) |
| B6 | Backup sicherte nur die Datenbank. Repository-Dateien und Agent-Pakete hingen allein an der VM-Sicherung | mittel (Verfügbarkeit) | Spiegel in `backup/files/`, Prüfung mit `restore-check` |
| B7 | Download aus dem Repository: Dateiname unmaskiert im `Content-Disposition`-Header; Umlaute wurden falsch angezeigt, Steuerzeichen im Namen waren erlaubt | niedrig | `mime.FormatMediaType` (RFC 2231), Steuerzeichen beim Hochladen abgelehnt |
| B8 | CI-Workflow beschädigt: Der Schritt „Container-Image bauen“ war in die Zeile davor gerutscht, der Workflow war damit ungültig | mittel (Prozess) | korrigiert, zusätzlich `sh -n`/shellcheck für `backup.sh` |

Neue automatische Prüfungen (laufen bei jedem `scripts/check.ps1` und in der CI):
- `httpapi/routes_test.go`: Liest **alle** API-Routen aus dem Quelltext und prüft jede einzelne: ohne Sitzung 401, mit halber Sitzung (ohne zweiten Faktor) 401, ändernd ohne CSRF-Token 403, fremde Herkunft 403. Eine neue Route ohne Schutz lässt den Build scheitern.
- `agentapi/routes_test.go`: Jede Agent-Route prüft das Gerätezertifikat, einzige Ausnahme ist die Registrierung mit Einmal-Token.
- `httpapi/openapi_test.go`: Die API-Doku `docs/openapi.yaml` entspricht genau den Routen.
- `restorecheck`: Wiederherstellungsprüfung gegen korrekte, verschlüsselte, manipulierte und fehlende Daten.

## 2. ASVS-L2-Prüfliste (Kapitelweise)

### V1 Architektur
| Punkt | Stand | Nachweis |
|---|---|---|
| Threat Model, Vertrauensgrenzen | ✅ | `docs/threat-model.md`, `docs/architektur.md` |
| Zentrale Zugriffskontrolle | ✅ | `requireAuth` bzw. `requireDevice` vor jedem Handler, Tests siehe oben |
| Nur ausgehende Verbindungen vom Agenten, kein offener Port am Client | ✅ | WebSocket über mTLS |
| Komponenten mit minimalen Rechten | ✅ | Container distroless/nonroot, read-only, `cap_drop: ALL` |

### V2 Authentifizierung
| Punkt | Stand | Nachweis |
|---|---|---|
| 2.1 Passwortlänge ≥ 12, ≤ 256, Unicode, keine Kompositionsregeln | ✅ | `auth.CheckPasswordPolicy` |
| 2.1.7 Abgleich mit häufigen Passwörtern | ⚠️ | eingebaute Sperrliste (Stämme + Muster), keine vollständige Liste geleakter Passwörter (offline-Betrieb ohne Have-I-Been-Pwned) |
| 2.2.1 Schutz gegen Durchprobieren | ✅ | Sperre nach 5 Fehlversuchen für 15 min, gemeinsam für Passwort und zweiten Faktor, Ratenbegrenzung je IP |
| 2.2.3 / 2.5 Benachrichtigung, Wiederherstellung | ⚠️ | keine E-Mail-Benachrichtigung; Wiederherstellung durch zweiten Admin (MFA zurücksetzen) oder Konsole (`admin-recover`) |
| 2.4 Passwortspeicherung | ✅ | Argon2id m=64 MiB, t=3, p=2, Salz 16 Byte; automatische Neuberechnung bei höheren Parametern |
| 2.7/2.8 Zweiter Faktor | ✅ | TOTP Pflicht für lokale Konten, Code nur einmal verwendbar (`totp_last_step`), Schlüssel verschlüsselt |
| Konten unterscheiden sich nicht in der Fehlermeldung | ✅ | gleiche Meldung und Laufzeit (`BurnTime`) für unbekannte Benutzer |
| SSO | ✅ | OIDC Authorization Code + PKCE, state, nonce; keine Übernahme lokaler Konten (Test) |
| Erst-Einrichtung | ✅ | Einmalcode nur im Server-Log, verfällt mit dem ersten Admin |

### V3 Sitzungen
| Punkt | Stand | Nachweis |
|---|---|---|
| Token zufällig, ≥ 128 Bit | ✅ | 256 Bit, in der Datenbank nur als SHA-256 |
| Cookie-Attribute | ✅ | `__Host-`-Präfix, HttpOnly, Secure, SameSite=Lax |
| Neue Sitzungs-ID nach Anmeldung/MFA | ✅ | `completeLogin` ersetzt die halbe Sitzung (Test) |
| Leerlauf 30 min, absolut 12 h | ✅ | `EDGAR_*`-Standard, serverseitig geprüft |
| Abmelden, Deaktivieren, Passwortwechsel beenden Sitzungen | ✅ | Tests in `auth` und `httpapi` |
| Admin-Client | ✅ | Token im Schlüsselbund des Betriebssystems, Desktop-SSO mit Einmalcode + PKCE |

### V4 Zugriffskontrolle
| Punkt | Stand | Nachweis |
|---|---|---|
| Jede Route geschützt | ✅ | `routes_test.go` (127 Routen) |
| CSRF | ✅ | Token-Header + Origin/Referer-Prüfung + SameSite (Test für jede ändernde Route) |
| Rollen / Trennung von Aufgaben | ⚠️ | nur die Rolle Administrator. Freigabe einer Aufgabe ist auch durch den Ersteller möglich (kein Vier-Augen-Zwang). Nachvollziehbarkeit über Audit-Log |
| Abruf besonders schützenswerter Daten | ✅ | BitLocker-Schlüssel und OSD-Kennwort nur mit Grund, Audit-Eintrag in derselben Transaktion, `no-store` |

### V5 Eingaben und Ausgaben
| Punkt | Stand | Nachweis |
|---|---|---|
| Strenges JSON | ✅ | unbekannte Felder abgelehnt, Größenlimit je Anfrage |
| SQL-Injection | ✅ | ausschließlich parametrisierte Abfragen (pgx), LIKE-Muster maskiert |
| Command Injection auf Endgeräten | ✅ | PowerShell-Parameter nur über Umgebungsvariablen; Sonderzeichen in `SetupComplete.cmd` abgelehnt |
| Pfade | ✅ | Repository nur über SHA-256; OSD-Medien ohne Symlinks/`..`; TFTP-Pfadschutz (Tests) |
| XML/Antwortdateien | ✅ | XML-Escaping, Test auf gültiges XML |
| XSS | ✅ | React maskiert Ausgaben; einzige Ausnahme `dangerouslySetInnerHTML` für Kiosk-Symbole aus einer festen Tabelle im Code (keine Eingaben); CSP `script-src 'self'` |

### V6 Kryptografie im Ruhezustand
| Punkt | Stand | Nachweis |
|---|---|---|
| Verfahren | ✅ | AES-256-GCM, HKDF-SHA256 je Zweck, Ed25519 für Aufträge und Agent-Updates |
| Envelope-Verschlüsselung BitLocker | ✅ | je Schlüssel eigener DEK, AAD = Gerät + Schutzvorrichtung |
| Zufall | ✅ | `crypto/rand` überall |
| 6.4 Schlüsselverwaltung | ⚠️ | Master-Key als Docker-Secret (Datei, root-only). **Kein Werkzeug zum Wechsel des Master-Keys** (Neuverschlüsselung): offen, siehe Restrisiken |
| Update-Signaturschlüssel nicht auf dem Server | ✅ | nur öffentliche Schlüssel in der Konfiguration |

### V7 Fehlerbehandlung und Protokollierung
| Punkt | Stand | Nachweis |
|---|---|---|
| Keine Geheimnisse in Logs | ✅ | Zugriffslog ohne Query, Header und Body; Kennwörter nie geloggt |
| Generische Fehlermeldungen mit Request-ID | ✅ | `writeError`, Panic-Schutz |
| Audit-Log manipulationssicher | ✅ | HMAC-Hash-Kette, DB-Trigger verbietet UPDATE/DELETE, Prüfung in der Oberfläche und in `restore-check` |
| Zeitquelle | ⚠️ | Zeit des Docker-Hosts. NTP auf dem Host ist Betriebsvoraussetzung |

### V8 Datenschutz
| Punkt | Stand | Nachweis |
|---|---|---|
| Kein Caching sensibler Antworten | ✅ | `Cache-Control: no-store` für `/api/` |
| Aufbewahrung | ✅ | Ausführungsprotokolle 30 Tage, Sitzungen werden aufgeräumt |
| Datensparsamkeit Inventar | ✅ | keine Benutzerdateien und Browserdaten, nur Systeminventar |

### V9 Kommunikation
| Punkt | Stand | Nachweis |
|---|---|---|
| Weboberfläche | ⚠️ | TLS am Reverse Proxy (außerhalb der Software), HSTS bei HTTPS. Zwischen Proxy und API HTTP im Servernetz |
| Agent | ✅ | TLS 1.3, mTLS, Geräte-CA wird vom Agenten gepinnt, Sperre wirkt sofort |
| Datenbank | ⚠️ | Unverschlüsselt im internen Docker-Netz, Port nur an 127.0.0.1 des Hosts gebunden |
| Ausgehend | ✅ | Feeds nur über HTTPS, feste Ziele (kein SSRF über Eingaben) |

### V10 Schadcode / Lieferkette
| Punkt | Stand | Nachweis |
|---|---|---|
| Signierte Aufträge und Dateien | ✅ | Ed25519, SHA-256 jeder Datei, Ablauf und Nonce |
| Signierte Agent-Updates | ✅ | Agent prüft die Signatur selbst |
| Abhängigkeiten | ✅ | `govulncheck`, Trivy (bricht bei HIGH/CRITICAL ab), SBOM in der CI |
| Codesignatur MSI | ⚠️ | eigenes Zertifikat, Vertrauen per GPO nötig |

### V11 Geschäftslogik
| Punkt | Stand | Nachweis |
|---|---|---|
| Freigabeprozess | ✅ | Entwurf → Test → Freigegeben, nur freigegebene Versionen werden signiert |
| Missbrauchsschutz Kiosk | ✅ | nur freigegebene Einträge, Ratenbegrenzung, IPC prüft die Gegenseite |
| Einmal-Tokens | ✅ | Registrierung (Ablauf, Nutzungszahl), OSD (Abrufgrenze, nur bei offener Zuweisung) |

### V12 Dateien
| Punkt | Stand | Nachweis |
|---|---|---|
| Größenlimits | ✅ | Repository 8 GiB, Agent-Pakete begrenzt, JSON-Anfragen begrenzt |
| Ablage außerhalb des Web-Roots, Name = Hash | ✅ | |
| Download mit `Content-Disposition`, `nosniff` | ✅ | |

### V13 API
| Punkt | Stand | Nachweis |
|---|---|---|
| Dokumentiert | ✅ | `docs/openapi.yaml`, gegen den Code geprüft |
| Nur JSON, korrekte Content-Types, JSON-404 | ✅ | |

### V14 Konfiguration
| Punkt | Stand | Nachweis |
|---|---|---|
| Härtung der Container | ✅ | distroless, nonroot, read-only, no-new-privileges, `cap_drop: ALL` (OSD nur `NET_BIND_SERVICE`) |
| Sicherheits-Header | ✅ | CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, COOP, Permissions-Policy |
| Geheimnisse nicht im Repository | ✅ | `.gitignore`, Docker-Secrets |
| Unnötige Dienste | ✅ | NATS entfernt (B4). OSD nur mit eigenem Compose-Profil |

## 3. Threat Model

Das Threat Model steht in einem eigenen Dokument: [threat-model.md](threat-model.md) (Werte, Angreifer, Vertrauensgrenzen, Bedrohungen T1–T25).

## 4. Externer Penetrationstest (empfohlen, noch nicht erfolgt)

Umfang:
1. Web-API und Oberfläche mit gültigem Admin-Konto (authentifiziert) und ohne (Angriff von außen). Schwerpunkte: Session, CSRF, Zugriffskontrolle, Upload.
2. Agent-Schnittstelle: Registrierung, mTLS, Ersatz von Gerätezertifikaten, WebSocket-Nachrichten.
3. Agent auf einem Testgerät: lokale Rechteausweitung über Dienst, Dateirechte, Kiosk-IPC (Named Pipe / Unix-Socket).
4. OSD im Labor-VLAN: Token-Raten, Abruf von Antwortdateien, DHCP/TFTP-Robustheit.
5. Container und Host-Konfiguration nach Installationsanleitung.
6. Agentlose Verwaltung (SSH): Host-Key-Prüfung, Befehlsinjektion über Aufgaben-Parameter, Rechte des Zielbenutzers.

Unterlagen für den Tester: dieses Dokument, `docs/architektur.md`, `docs/openapi.yaml`, ein Testsystem mit Laborgeräten.

## 5. Restrisiken und offene Punkte

| # | Punkt | Vorschlag |
|---|---|---|
| R1 | Nur eine Rolle, kein Vier-Augen-Prinzip bei Freigaben | akzeptieren (kleines Admin-Team), Audit-Log regelmäßig auswerten; Vier-Augen-Freigabe wäre eine spätere Erweiterung |
| R2 | Kein Werkzeug zum Wechsel des Master-Keys | akzeptieren bis zum ersten Bedarf; bei Verdacht auf Kompromittierung siehe Notfallhandbuch (Neuaufbau) |
| R3 | Datenbank und API-Proxy-Strecke unverschlüsselt im Servernetz | akzeptieren (ein Host, internes Docker-Netz); alternativ TLS am Proxy bis zum Container |
| R4 | Sperrliste statt vollständiger Liste geleakter Passwörter | akzeptieren; SSO mit Firmen-Passwortrichtlinie bevorzugen |
| R5 | Keine E-Mail-Benachrichtigung bei Sperre/Anmeldung | Audit-Log und Log-Weiterleitung an SIEM |
| R6 | Lasttest mit Ziel-Mengengerüst fehlt | im Pilot beobachten, vor dem vollen Rollout mit simulierten Agenten messen |
| R7 | Agentlose Geräte: der Server hält Schlüssel mit Root-Rechten auf den Zielsystemen (T21) | Stufe „Nur Inventar“ bevorzugen, „Verwaltung“ nur, wo kein Agent möglich ist; `from=` setzen; Port 22 nur vom Server; Schlüssel jährlich erneuern |
