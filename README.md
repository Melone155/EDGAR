<img src="docs/images/logo.svg" alt="EDGAR" width="96">

# EDGAR

**E**ndpoint **D**eployment, **G**overnance **A**nd **R**eporting

[![CI](https://github.com/Melone155/EDGAR/actions/workflows/ci.yml/badge.svg)](https://github.com/Melone155/EDGAR/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**English** | [Deutsch](README.de.md)

EDGAR is a self-hosted endpoint management system for Windows, Debian and Ubuntu. It covers inventory, software distribution, patching, vulnerability reporting, disk encryption and OS deployment.

> **Status: early development (0.x).** There has been no external penetration test, and several modules have not yet been verified on real hardware. See the [security review](docs/sicherheitspruefung.md) before using EDGAR in production.

The user interface and the manuals are currently in German.

## Features

- **Inventory:** hardware, software, services and updates of every device
- **Software distribution:** versioned tasks with approval, bundles and scheduled jobs
- **Software kiosk:** users install approved software themselves, without admin rights
- **Patch management:** Windows Update and apt, released in rings with maintenance windows
- **Vulnerabilities:** matching against OSV (Debian/Ubuntu), Microsoft MSRC and NVD
- **Security:** Microsoft Defender status and BitLocker with recovery key escrow
- **OS deployment:** PXE boot for Windows, Debian and Ubuntu, with Secure Boot left on
- **Agentless mode:** manage Linux hosts over SSH without installing anything

**Security design:** agents only open outbound connections, using TLS 1.3 with a certificate per device. Jobs and agent updates are signed with Ed25519. Administrators sign in with TOTP or OpenID Connect, and every change is written to a hash-chained audit log.

## Architecture

```
 Browser / admin client ──HTTPS──► reverse proxy ──► edgar-server :8080   web UI, REST API
 Agent (Windows, Linux) ──mTLS / WebSocket─────────► edgar-server :8443   agent endpoint
 Kiosk app ──named pipe / Unix socket──► agent
                                                     PostgreSQL 17
```

| Path | Content |
|---|---|
| `cmd/` | Programs: `edgar-server`, `edgar-agent`, `edgar-release` (signs agent updates) |
| `internal/` | Server, agent and shared Go packages |
| `web/app/` | Web UI (React, TypeScript), embedded into the server |
| `desktop/` | Admin client and kiosk app (Wails), separate Go module |
| `docker-compose.yml` | Server stack using the published images |
| `deploy/` | Dockerfiles, MSI, .deb and WinPE |
| `docs/` | Manuals and OpenAPI specification (German) |
| `scripts/`, `tools/` | Build, signing and packaging helpers |
| `tests/ui/` | End-to-end test of the web UI |

## Quick start

You need a Linux host with Docker Engine and the Compose plugin. The images are pulled from `ghcr.io`, so you do not need the source code.

```bash
mkdir edgar && cd edgar
curl -fLO https://raw.githubusercontent.com/Melone155/EDGAR/main/docker-compose.yml
curl -fL -o .env https://raw.githubusercontent.com/Melone155/EDGAR/main/.env.example
mkdir -p secrets backup oidc

# edit .env: addresses and proxy

openssl rand -base64 32 | tr -d '\n' > secrets/db_password
openssl rand -base64 32 | tr -d '\n' > secrets/master_key
sudo chown -R root:root secrets && sudo chmod 700 secrets && sudo chmod 644 secrets/*
chmod 700 backup

docker compose up -d
docker compose logs api | grep -i einrichtungscode   # one-time setup code
```

Open the address from `EDGAR_PUBLIC_URL` and create the first administrator with the setup code. Keep a separate copy of `secrets/master_key`: without it, encrypted data cannot be recovered.

The [installation guide](docs/installation.md) covers backups, single sign-on, update caches and OS deployment.

To build the images yourself, clone the repository and run `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.

## Development

You need Go (version in [go.mod](go.mod)) and Node.js 22 or later.

```bash
npm ci --prefix web/app && npm run build --prefix web/app
go build ./...
go test ./...
```

The tests start their own PostgreSQL instance, which is downloaded on the first run. On Windows, `scripts/check.ps1` runs most of the CI checks locally. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Security

Please do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
