package main

import (
	"context"
	"log/slog"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/security"
	"github.com/Melone155/EDGAR/internal/kioskipc"
)

// startSecurity startet das Sicherheitsmodul (Status alle 6 h, Hinterlegung
// der BitLocker-Schlüssel) und stellt es den Sicherheitsschritten bereit.
// Die BitLocker-PIN fragt die Kiosk-App des angemeldeten Benutzers ab.
func startSecurity(ctx context.Context, log *slog.Logger, c *client.Client, ks *kioskipc.Server) {
	m := &security.Manager{Backend: c, Platform: security.NewSystem(), Log: log.With("bereich", "sicherheit")}
	if ks != nil {
		m.PIN = func(ctx context.Context, mount string, minLen int) (string, error) {
			return ks.RequestPIN(ctx, mount, minLen, kioskipc.I18n{})
		}
	}
	c.OnSecurityRefresh = m.Refresh
	c.Runner.Security = m
	go m.Run(ctx)
}
