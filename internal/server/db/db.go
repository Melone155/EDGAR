// Package db kapselt die PostgreSQL-Verbindung und die Schema-Migrationen.
package db

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Open baut den Verbindungspool auf und wartet (z. B. beim gemeinsamen
// Start mit dem Datenbank-Container) bis zu maxWait auf die Datenbank.
func Open(ctx context.Context, url string, maxWait time.Duration) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("Datenbank-URL: %w", err)
	}
	cfg.MaxConns = 20
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.RuntimeParams["application_name"] = "edgar"

	deadline := time.Now().Add(maxWait)
	for attempt := 1; ; attempt++ {
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = pool.Ping(pctx)
			cancel()
			if err == nil {
				return pool, nil
			}
			pool.Close()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("Datenbank nicht erreichbar: %w", err)
		}
		slog.Info("warte auf Datenbank", "versuch", attempt, "fehler", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
