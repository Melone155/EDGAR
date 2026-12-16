package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/vuln"
)

// runWorker führt periodische Hintergrundaufgaben aus: Sitzungen und
// Aufträge aufräumen (Aufbewahrung), automatische Update-Freigaben nach den
// Regeln der Ringe, alte Update-Daten entfernen, Schwachstellen-Feeds laden und
// abgleichen (Feeds täglich, Abgleich bei jedem Durchlauf).
func runWorker(ctx context.Context, log *slog.Logger, pool *pgxpool.Pool, upd *patches.Service, vul *vuln.Service, osdSvc *osd.Service) error {
	log.Info("Worker gestartet")
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		cleanupSessions(ctx, log, pool)
		cleanupJobs(ctx, log, pool)
		if n, err := upd.AutoApprove(ctx); err != nil && ctx.Err() == nil {
			log.Warn("automatische Update-Freigaben fehlgeschlagen", "fehler", err)
		} else if n > 0 {
			log.Info("Updates automatisch freigegeben", "anzahl", n)
		}
		if err := upd.Cleanup(ctx); err != nil && ctx.Err() == nil {
			log.Warn("Update-Daten aufräumen fehlgeschlagen", "fehler", err)
		}
		if osdSvc != nil {
			if _, err := osdSvc.CheckCompleted(ctx); err != nil && ctx.Err() == nil {
				log.Warn("OS-Deployment: Abschlussprüfung fehlgeschlagen", "fehler", err)
			}
		}
		if vul != nil {
			if err := vul.RunDue(ctx); err != nil && ctx.Err() == nil {
				log.Warn("Schwachstellen-Abgleich fehlgeschlagen", "fehler", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// retention: Aufbewahrung von Ausführungsprotokollen (Entscheidung: 30 Tage).
const retention = 30 * 24 * time.Hour

func cleanupJobs(ctx context.Context, log *slog.Logger, pool *pgxpool.Pool) {
	if n, err := pool.Exec(ctx, `UPDATE execution SET status = 'expired', finished_at = now(), message = 'Gerät war bis zum Ablauf nicht erreichbar'
		WHERE status IN ('pending','delivered') AND expires_at < now()`); err == nil && n.RowsAffected() > 0 {
		log.Info("abgelaufene Ausführungen markiert", "anzahl", n.RowsAffected())
	}
	if n, err := pool.Exec(ctx, `DELETE FROM execution WHERE finished_at IS NOT NULL AND finished_at < $1`, time.Now().Add(-retention)); err == nil && n.RowsAffected() > 0 {
		log.Info("alte Ausführungen gelöscht (Aufbewahrung 30 Tage)", "anzahl", n.RowsAffected())
	}
	_, _ = pool.Exec(ctx, `DELETE FROM job j WHERE NOT EXISTS (SELECT 1 FROM execution e WHERE e.job_id = j.id) AND j.created_at < $1`, time.Now().Add(-retention))
}

func cleanupSessions(ctx context.Context, log *slog.Logger, pool *pgxpool.Pool) {
	tag, err := pool.Exec(ctx, "DELETE FROM admin_session WHERE expires_at < now()")
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("Sitzungen aufräumen fehlgeschlagen", "fehler", err)
		}
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		log.Info("abgelaufene Sitzungen entfernt", "anzahl", n)
	}
}
