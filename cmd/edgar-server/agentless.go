package main

import (
	"context"
	"log/slog"
	"path/filepath"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/repo"
)

// newAgentlessWorker richtet die agentlose Verwaltung für die Worker-Rolle
// ein. Der Worker braucht dafür Lesezugriff auf das Repository
// (Compose: Volume edgardata, schreibgeschützt) und ausgehend SSH zu
// den Zielsystemen.
func newAgentlessWorker(ctx context.Context, cfg *config.Config, log *slog.Logger, pool *pgxpool.Pool, a *audit.Log) (*agentless.Service, error) {
	svc, err := agentless.New(pool, a, cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	js, err := jobs.New(ctx, pool, a, cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	svc.Jobs, svc.Patches, svc.Log = js, patches.New(pool, a), log
	if rs, err := repo.New(pool, a, filepath.Join(cfg.DataDir, "repo")); err == nil {
		svc.RepoPath = rs.Path
	} else {
		log.Warn("agentlos: Repository nicht lesbar, Aufträge mit Dateien schlagen fehl", "fehler", err)
	}
	return svc, nil
}
