package main

import (
	"context"
	"log/slog"
	"path/filepath"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/patch"
)

// startPatches startet das Update-Management (Suche, Richtlinie,
// Installation im Wartungsfenster) und stellt es den Aufgaben-Schritten
// "updates.scan"/"updates.install" zur Verfügung.
func startPatches(ctx context.Context, log *slog.Logger, c *client.Client) {
	m := &patch.Manager{Backend: c, Platform: patch.NewSystem(), StateFile: filepath.Join(dataDir(), "updates", "state.json"), Log: log.With("bereich", "updates")}
	m.Load()
	c.OnPatchPolicy = func() {
		if err := m.RefreshPolicy(ctx); err != nil && ctx.Err() == nil {
			log.Warn("Update-Richtlinie nicht abrufbar", "fehler", err)
		}
	}
	c.OnPatchScan = func() { _, _ = m.Scan(ctx) }
	c.Runner.Updates = m
	go m.Run(ctx)
}
