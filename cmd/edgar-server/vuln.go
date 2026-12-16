package main

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/vuln"
)

// newVuln erzeugt den Schwachstellen-Dienst. Feeds laufen über HTTPS; ein
// Proxy wird wie üblich über HTTPS_PROXY/NO_PROXY gesetzt.
func newVuln(cfg *config.Config, pool *pgxpool.Pool, a *audit.Log, log *slog.Logger) *vuln.Service {
	s := vuln.New(pool, a)
	s.Log = log
	s.NVDKey = cfg.NVDAPIKey
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = 2 * time.Minute
	s.HTTP.Transport = tr // Zeitlimit und HTTPS-Pflicht bei Umleitungen aus vuln.New behalten
	dir := filepath.Join(cfg.DataDir, "tmp")
	if err := os.MkdirAll(dir, 0o700); err == nil {
		s.TempDir = dir
	}
	return s
}
