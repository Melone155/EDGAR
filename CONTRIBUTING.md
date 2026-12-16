# Contributing to EDGAR

Contributions are welcome. For larger changes, please open an issue first so we can agree on the approach. Issues and pull requests can be in English or German.

## Setup

You need Go (version in `go.mod`) and Node.js 22 or later.

```bash
npm ci --prefix web/app && npm run build --prefix web/app
go test ./...
cd desktop && go test ./...
```

- Database tests download and start an embedded PostgreSQL. To use your own instance, set `EDGAR_TEST_DB_URL`.
- The end-to-end UI test runs on Windows: `npm ci --prefix tests/ui`, then `go test ./internal/smoke` with `EDGAR_SMOKE=1`.
- The Linux agent test changes the system it runs on. It only runs as root with `EDGAR_LINUX_E2E=1`, so use a disposable machine or leave it to CI.

On Windows, `scripts/check.ps1` runs most of the CI checks.

## Guidelines

- The user interface, code comments and manuals are in German. Please keep to that within existing files.
- Format Go code with `gofmt`. `go vet ./...` must pass.
- Add tests for new behaviour. New API routes also need an entry in `docs/openapi.yaml`, which a test enforces.
- Never edit a migration in `internal/server/db/migrations` after it has been released. Add a new one instead.
- Do not commit secrets, build output or data from real environments. Use `example.com` and documentation IP ranges in examples.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
