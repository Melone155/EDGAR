package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/jobs"
)

// KioskCatalog liefert den Katalog für eine Plattform (internal/server/kiosk).
type KioskCatalog interface {
	Catalog(ctx context.Context, osFamily string) (*agentproto.KioskCatalog, error)
}

const (
	kioskRunsPerWindow = 20 // Kiosk-Starts je Gerät ...
	kioskWindow        = 10 * time.Minute
)

var kioskIDRE = regexp.MustCompile(`^[0-9a-f-]{36}$`)

type kioskLimiter struct {
	mu    sync.Mutex
	times map[string][]time.Time
}

func (l *kioskLimiter) allow(deviceID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.times == nil {
		l.times = map[string][]time.Time{}
	}
	keep := l.times[deviceID][:0]
	for _, t := range l.times[deviceID] {
		if now.Sub(t) < kioskWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= kioskRunsPerWindow {
		l.times[deviceID] = keep
		return false
	}
	l.times[deviceID] = append(keep, now)
	return true
}

func (s *Server) handleKioskCatalog(w http.ResponseWriter, r *http.Request) {
	if s.Kiosk == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Kiosk nicht eingerichtet")
		return
	}
	d, err := s.Devices.Get(r.Context(), leafCert(r).Subject.CommonName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	cat, err := s.Kiosk.Catalog(r.Context(), d.OSFamily)
	if err != nil {
		s.Log.Error("Kiosk-Katalog fehlgeschlagen", "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if r.URL.Query().Get("known") == cat.Version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, cat)
}

func (s *Server) handleKioskRun(w http.ResponseWriter, r *http.Request) {
	id := leafCert(r).Subject.CommonName
	var req agentproto.KioskRunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || !kioskIDRE.MatchString(req.EntryID) || len(req.User) > 200 {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Anfrage")
		return
	}
	if s.Jobs == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Aufträge nicht eingerichtet")
		return
	}
	if !s.kioskLimit.allow(id, time.Now()) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Kiosk-Starts auf diesem Gerät, bitte später erneut")
		return
	}
	run, err := s.Jobs.CreateForKiosk(r.Context(), id, req.EntryID, req.User)
	if errors.Is(err, jobs.ErrKioskItemUnavailable) {
		s.Log.Warn("Kiosk-Start abgelehnt", "geraet", id, "eintrag", req.EntryID, "benutzer", req.User)
		writeErr(w, http.StatusNotFound, "not_found", "Eintrag nicht verfügbar")
		return
	}
	if err != nil {
		s.Log.Error("Kiosk-Start fehlgeschlagen", "geraet", id, "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	s.Log.Info("Kiosk-Start", "geraet", id, "aufgabe", run.TaskName, "benutzer", req.User, "ausfuehrung", run.ExecutionID)
	writeJSON(w, http.StatusOK, agentproto.KioskRunResponse{ExecutionID: run.ExecutionID, TaskName: run.TaskName})
	// Zustellung über den bestehenden Kanal (wie bei Aufträgen aus der Oberfläche)
	go s.pushJobs(context.Background(), id, []string{run.ExecutionID})
}

// NotifyKiosk teilt allen verbundenen Agenten mit, dass sich der Katalog geändert hat.
func (s *Server) NotifyKiosk() {
	e, _ := agentproto.Marshal(agentproto.TypeKioskChanged, "", struct{}{})
	for _, id := range s.Hub.OnlineIDs() {
		s.Hub.Send(id, e)
	}
}
