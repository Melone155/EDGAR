<img src="docs/images/logo.svg" alt="EDGAR" width="96">

# EDGAR

**E**ndpoint **D**eployment, **G**overnance **A**nd **R**eporting

[![CI](https://github.com/Melone155/EDGAR/actions/workflows/ci.yml/badge.svg)](https://github.com/Melone155/EDGAR/actions/workflows/ci.yml)
[![Lizenz](https://img.shields.io/badge/Lizenz-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | **Deutsch**

EDGAR ist eine selbst betriebene Geräteverwaltung für Windows, Debian und Ubuntu. Sie umfasst Inventar, Softwareverteilung, Patchmanagement, Schwachstellenberichte, Laufwerksverschlüsselung und OS-Deployment.

> **Status: frühe Entwicklung (0.x).** Es gab noch keinen externen Penetrationstest, und mehrere Module sind noch nicht auf echter Hardware geprüft. Vor einem produktiven Einsatz bitte die [Sicherheitsprüfung](docs/sicherheitspruefung.md) lesen.

## Funktionen

- **Inventar:** Hardware, Software, Dienste und Updates jedes Geräts
- **Softwareverteilung:** versionierte Aufgaben mit Freigabe, Bündel und geplante Aufträge
- **Software-Kiosk:** Mitarbeitende installieren freigegebene Software selbst, ohne Administratorrechte
- **Patchmanagement:** Windows Update und apt, Freigabe in Ringen mit Wartungsfenstern
- **Schwachstellen:** Abgleich mit OSV (Debian/Ubuntu), Microsoft MSRC und NVD
- **Sicherheit:** Status von Microsoft Defender und BitLocker mit Hinterlegung der Wiederherstellungsschlüssel
- **OS-Deployment:** PXE-Boot für Windows, Debian und Ubuntu, Secure Boot bleibt an
- **Agentloser Betrieb:** Linux-Systeme über SSH verwalten, ohne etwas zu installieren

**Sicherheitskonzept:** Agenten bauen nur ausgehende Verbindungen auf, mit TLS 1.3 und einem Zertifikat je Gerät. Aufträge und Agent-Updates sind mit Ed25519 signiert. Administratoren melden sich mit TOTP oder OpenID Connect an, und jede Änderung steht in einem Audit-Log mit Hash-Kette.

## Schnellstart

Voraussetzung ist ein Linux-Host mit Docker Engine und Compose-Plugin. Die fertigen Images kommen von `ghcr.io`, auf dem Server genügen `docker-compose.yml`, `.env` und die Secrets.

Die Schritte stehen in der [Installationsanleitung](docs/installation.md).

## Dokumentation

Die Übersicht aller Handbücher steht in [docs/README.md](docs/README.md), der Aufbau des Systems in [docs/architektur.md](docs/architektur.md).

## Entwicklung

Voraussetzungen: Go (Version siehe [go.mod](go.mod)) und Node.js ab Version 22.

```bash
npm ci --prefix web/app && npm run build --prefix web/app
go build ./...
go test ./...
```

Die Tests starten eine eigene PostgreSQL-Instanz, die beim ersten Lauf heruntergeladen wird. Mehr dazu in [CONTRIBUTING.md](CONTRIBUTING.md) (Englisch).

## Sicherheit

Schwachstellen bitte nicht als öffentliches Issue melden, siehe [SECURITY.md](SECURITY.md).

## Lizenz

[Apache License 2.0](LICENSE)
