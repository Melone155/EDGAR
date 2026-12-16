package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/kiosk"
	"github.com/Melone155/EDGAR/internal/kioskipc"
	"github.com/Melone155/EDGAR/internal/version"
)

// startKiosk stellt die lokale Schnittstelle für die Kiosk-App bereit
// (Windows: Named Pipe \\.\pipe\edgar-kiosk, sonst Unix-Socket). Fehler
// hier stoppen den Agenten nicht – Aufträge laufen auch ohne Kiosk.
func startKiosk(ctx context.Context, log *slog.Logger, c *client.Client) *kioskipc.Server {
	k := &kiosk.Kiosk{Backend: c, CacheFile: filepath.Join(dataDir(), "kiosk", "catalog.json"), Log: log.With("bereich", "kiosk")}
	k.Load()
	l, err := kioskipc.Listen(kioskipc.ListenOptions{})
	if err != nil {
		log.Warn("Kiosk-Schnittstelle nicht verfügbar", "fehler", err)
		return nil
	}
	host, _ := os.Hostname()
	srv := &kioskipc.Server{
		Handler:   k,
		Info:      kioskipc.HelloResult{ProtocolVersion: kioskipc.ProtocolVersion, AgentVersion: version.Version, DeviceName: host},
		Authorize: kiosk.Authorize,
		PINPeer:   inActiveSession,
		Logf:      func(f string, a ...any) { log.Debug(fmt.Sprintf(f, a...), "bereich", "kiosk") },
	}
	k.Broadcast = srv.Broadcast
	c.OnKioskChanged = func() {
		if err := k.Refresh(ctx); err != nil {
			log.Warn("Kiosk-Katalog nicht abrufbar", "fehler", err)
		}
	}
	c.Runner.Observer = k.Observe
	go k.RefreshLoop(ctx, 30*time.Minute)
	go func() {
		if err := srv.Serve(ctx, l); err != nil {
			log.Warn("Kiosk-Schnittstelle beendet", "fehler", err)
		}
	}()
	log.Info("Kiosk-Schnittstelle bereit")
	go showKioskAfterUpdate(ctx, log, kioskDelay, filepath.Join(dataDir(), "kiosk", "app-version"))
	return srv
}
