// Package kiosk ist die Agent-Seite des Software-Kiosks: Katalog vorhalten
// (auch offline anzeigbar), Starts der Kiosk-App prüfen und begrenzen, den
// Start beim Server beantragen und den Fortschritt der Ausführung in
// verständliche Meldungen übersetzen.
//
// Sicherheit: Die Kiosk-App liefert nur eine Eintrags-ID. Der Agent kennt
// nur Einträge seines Katalogs, der Server prüft erneut (aktiv, freigegeben,
// Plattform) und erstellt den signierten Auftrag. Benutzer und Sitzung
// stammen vom Betriebssystem, nicht von der App.
package kiosk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/kioskipc"
)

// Backend ist die Verbindung zum Server (internal/agent/client).
type Backend interface {
	KioskCatalog(ctx context.Context, known string) (*agentproto.KioskCatalog, error)
	KioskRun(ctx context.Context, entryID, user string) (*agentproto.KioskRunResponse, error)
	Online() bool
}

const (
	maxStartsPerUser = 10 // je Minute
	maxConcurrent    = 3  // gleichzeitige Kiosk-Ausführungen je Gerät
	earlyEvents      = 200
)

type run struct {
	entryID string
	user    string
	emit    func(kioskipc.Progress)
	percent int
}

type Kiosk struct {
	Backend   Backend
	CacheFile string // zuletzt bekannter Katalog (für Anzeige ohne Serververbindung)
	Log       *slog.Logger
	// Broadcast informiert verbundene Kiosk-Apps (kioskipc.Server.Broadcast).
	Broadcast func(event string, data any)
	Now       func() time.Time

	mu      sync.Mutex
	catalog *agentproto.KioskCatalog
	runs    map[string]*run   // Ausführungs-ID -> Lauf
	busy    map[string]string // Eintrags-ID -> Ausführungs-ID
	starts  map[string][]time.Time
	early   map[string][]agentexec.RunEvent // Meldungen, die vor der Zuordnung eintreffen
	refresh sync.Mutex
}

func (k *Kiosk) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *Kiosk) log() *slog.Logger {
	if k.Log != nil {
		return k.Log
	}
	return slog.Default()
}

// Load liest den zwischengespeicherten Katalog.
func (k *Kiosk) Load() {
	b, err := os.ReadFile(k.CacheFile)
	if err != nil {
		return
	}
	var c agentproto.KioskCatalog
	if json.Unmarshal(b, &c) == nil {
		k.mu.Lock()
		k.catalog = &c
		k.mu.Unlock()
	}
}

// Refresh lädt den Katalog vom Server (nur wenn er sich geändert hat).
func (k *Kiosk) Refresh(ctx context.Context) error {
	k.refresh.Lock()
	defer k.refresh.Unlock()
	k.mu.Lock()
	known := ""
	if k.catalog != nil {
		known = k.catalog.Version
	}
	k.mu.Unlock()
	cat, err := k.Backend.KioskCatalog(ctx, known)
	if err != nil || cat == nil {
		return err
	}
	k.mu.Lock()
	k.catalog = cat
	k.mu.Unlock()
	if k.CacheFile != "" {
		b, _ := json.Marshal(cat)
		_ = os.MkdirAll(filepath.Dir(k.CacheFile), 0o700)
		tmp := k.CacheFile + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, k.CacheFile)
		}
	}
	n := 0
	for _, c := range cat.Categories {
		n += len(c.Entries)
	}
	k.log().Info("Kiosk-Katalog aktualisiert", "version", cat.Version, "eintraege", n)
	if k.Broadcast != nil {
		k.Broadcast(kioskipc.EventCatalogChanged, map[string]string{"version": cat.Version})
	}
	return nil
}

// Authorize lässt nur Prozesse aus Benutzersitzungen zu (Windows: nicht
// Sitzung 0 der Dienste) und verlangt eine vom System ermittelte Identität.
func Authorize(p kioskipc.Peer) error {
	if p.User == "" {
		return errors.New("Benutzer der Gegenseite nicht ermittelbar")
	}
	if runtime.GOOS == "windows" && p.Session <= 0 {
		return errors.New("Kiosk nur aus einer Benutzersitzung")
	}
	return nil
}

func (k *Kiosk) Catalog(ctx context.Context, peer kioskipc.Peer) (*kioskipc.Catalog, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.catalog == nil {
		return &kioskipc.Catalog{Branding: agentproto.KioskBranding{Title: agentproto.I18n{DE: "Software-Kiosk", EN: "Software Kiosk"}, AccentColor: "#2563eb", LogoText: "IT"},
			Categories: []agentproto.KioskCategory{}}, nil
	}
	c := *k.catalog
	return &c, nil
}

func (k *Kiosk) knownEntry(id string) bool {
	if k.catalog == nil {
		return false
	}
	for _, c := range k.catalog.Categories {
		for _, e := range c.Entries {
			if e.ID == id {
				return true
			}
		}
	}
	return false
}

func ipcErr(code, msg string) error { return &kioskipc.Error{Code: code, Message: msg} }

func (k *Kiosk) Run(ctx context.Context, peer kioskipc.Peer, entryID string, emit func(kioskipc.Progress)) (string, error) {
	user := peer.UserName
	if user == "" {
		user = peer.User
	}
	now := k.now()
	k.mu.Lock()
	if k.runs == nil {
		k.runs, k.busy, k.starts, k.early = map[string]*run{}, map[string]string{}, map[string][]time.Time{}, map[string][]agentexec.RunEvent{}
	}
	if !k.knownEntry(entryID) {
		k.mu.Unlock()
		return "", ipcErr(kioskipc.ErrCodeNotFound, "Eintrag nicht im Katalog")
	}
	recent := k.starts[peer.User][:0]
	for _, t := range k.starts[peer.User] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	k.starts[peer.User] = recent
	switch {
	case len(recent) >= maxStartsPerUser:
		k.mu.Unlock()
		return "", ipcErr(kioskipc.ErrCodeRateLimited, "zu viele Starts, bitte kurz warten")
	case k.busy[entryID] != "":
		k.mu.Unlock()
		return "", ipcErr(kioskipc.ErrCodeBusy, "läuft bereits")
	case len(k.runs) >= maxConcurrent:
		k.mu.Unlock()
		return "", ipcErr(kioskipc.ErrCodeRateLimited, "es laufen bereits mehrere Aktionen")
	}
	k.starts[peer.User] = append(recent, now)
	k.busy[entryID] = "pending"
	k.mu.Unlock()

	release := func() {
		k.mu.Lock()
		if k.busy[entryID] == "pending" {
			delete(k.busy, entryID)
		}
		k.mu.Unlock()
	}
	if !k.Backend.Online() {
		release()
		return "", ipcErr(kioskipc.ErrCodeOffline, "keine Verbindung zum Server")
	}
	rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // unabhängig von der App-Verbindung
	defer cancel()
	res, err := k.Backend.KioskRun(rctx, entryID, user)
	if err != nil {
		release()
		switch {
		case errors.Is(err, client.ErrKioskUnavailable):
			go func() { _ = k.Refresh(context.Background()) }() // Katalog ist offenbar veraltet
			return "", ipcErr(kioskipc.ErrCodeNotFound, "Eintrag nicht mehr verfügbar")
		case errors.Is(err, client.ErrKioskRateLimited):
			return "", ipcErr(kioskipc.ErrCodeRateLimited, "zu viele Starts auf diesem Gerät")
		case errors.Is(err, client.ErrOffline):
			return "", ipcErr(kioskipc.ErrCodeOffline, "keine Verbindung zum Server")
		}
		k.log().Warn("Kiosk-Start fehlgeschlagen", "eintrag", entryID, "benutzer", user, "fehler", err)
		return "", ipcErr(kioskipc.ErrCodeInternal, "Start fehlgeschlagen")
	}
	id := res.ExecutionID
	k.log().Info("Kiosk-Start", "eintrag", entryID, "aufgabe", res.TaskName, "benutzer", user, "ausfuehrung", id)
	r := &run{entryID: entryID, user: user, emit: emit}
	k.mu.Lock()
	k.runs[id], k.busy[entryID] = r, id
	early := k.early[id]
	delete(k.early, id)
	k.mu.Unlock()
	emit(kioskipc.Progress{RunID: id, EntryID: entryID, State: kioskipc.StateQueued, Percent: 0,
		Message: kioskipc.I18n{DE: "Wird vorbereitet …", EN: "Preparing …"}})
	for _, ev := range early {
		k.Observe(ev)
	}
	return id, nil
}

// Observe erhält die Fortschrittsmeldungen des Runners (agentexec.Runner.Observer).
func (k *Kiosk) Observe(ev agentexec.RunEvent) {
	k.mu.Lock()
	r := k.runs[ev.ExecutionID]
	if r == nil {
		// Möglicherweise trifft die Meldung vor der Antwort des Servers ein.
		if k.early != nil && len(k.early) < earlyEvents && k.busyPending() {
			k.early[ev.ExecutionID] = append(k.early[ev.ExecutionID], ev)
		}
		k.mu.Unlock()
		return
	}
	p := kioskipc.Progress{RunID: ev.ExecutionID, EntryID: r.entryID}
	switch ev.Type {
	case "start":
		p.State, p.Percent = kioskipc.StateRunning, 5
		p.Message = kioskipc.I18n{DE: "Wird gestartet …", EN: "Starting …"}
	case "step":
		p.State = kioskipc.StateRunning
		p.Percent = 5
		if ev.StepsTotal > 0 {
			p.Percent = 5 + 90*ev.StepsDone/ev.StepsTotal
		}
		p.Message = kioskipc.I18n{
			DE: fmt.Sprintf("Schritt %d von %d: %s", ev.StepsDone+1, max(ev.StepsTotal, ev.StepsDone+1), ev.StepLabel),
			EN: fmt.Sprintf("Step %d of %d: %s", ev.StepsDone+1, max(ev.StepsTotal, ev.StepsDone+1), ev.StepLabel),
		}
	case "done":
		p.Percent = 100
		switch ev.Status {
		case "succeeded":
			p.State = kioskipc.StateSucceeded
			p.Message = kioskipc.I18n{DE: "Erfolgreich abgeschlossen.", EN: "Completed successfully."}
		case "canceled":
			p.State, p.Percent = kioskipc.StateFailed, r.percent
			p.Message = kioskipc.I18n{DE: "Die Ausführung wurde abgebrochen.", EN: "The action was canceled."}
		default:
			p.State, p.Percent = kioskipc.StateFailed, r.percent
			reason := ev.Message
			if len([]rune(reason)) > 200 {
				reason = string([]rune(reason)[:200]) + " …"
			}
			p.Message = kioskipc.I18n{
				DE: "Der Vorgang ist fehlgeschlagen. Bitte versuchen Sie es später erneut; besteht das Problem weiter, wenden Sie sich an die IT. (" + reason + ")",
				EN: "The action failed. Please try again later; if the problem persists, contact IT. (" + reason + ")",
			}
		}
		delete(k.runs, ev.ExecutionID)
		delete(k.busy, r.entryID)
	default:
		k.mu.Unlock()
		return
	}
	if p.Percent < r.percent { // Fortschritt läuft nie rückwärts
		p.Percent = r.percent
	}
	r.percent = p.Percent
	emit := r.emit
	k.mu.Unlock()
	emit(p)
	if ev.Type == "done" {
		k.log().Info("Kiosk-Ausführung beendet", "ausfuehrung", ev.ExecutionID, "status", ev.Status, "benutzer", r.user)
	}
}

// busyPending: Gibt es einen Start, dessen Server-Antwort noch aussteht?
func (k *Kiosk) busyPending() bool {
	for _, v := range k.busy {
		if v == "pending" {
			return true
		}
	}
	return false
}

// RefreshLoop hält den Katalog aktuell (zusätzlich zum Hinweis des Servers).
func (k *Kiosk) RefreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if k.Backend.Online() {
				if err := k.Refresh(ctx); err != nil && ctx.Err() == nil {
					k.log().Warn("Kiosk-Katalog nicht abrufbar", "fehler", err)
				}
			}
		}
	}
}
