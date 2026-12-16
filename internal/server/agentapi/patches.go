package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// PatchService: Update-Management (internal/server/patches).
type PatchService interface {
	StoreScan(ctx context.Context, deviceID, osFamily string, scan agentproto.UpdateScan) error
	StoreResults(ctx context.Context, deviceID string, res agentproto.PatchResults) error
	Policy(ctx context.Context, deviceID string) (*agentproto.UpdatePolicy, error)
}

const maxUpdateScan = 8 << 20

func (s *Server) handleUpdatesScan(w http.ResponseWriter, r *http.Request) {
	if s.Patches == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Update-Management nicht eingerichtet")
		return
	}
	id := leafCert(r).Subject.CommonName
	var scan agentproto.UpdateScan
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxUpdateScan)).Decode(&scan); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Update-Liste")
		return
	}
	d, err := s.Devices.Get(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if err := s.Patches.StoreScan(r.Context(), id, d.OSFamily, scan); err != nil {
		s.Log.Warn("Update-Suche nicht gespeichert", "geraet", id, "fehler", err)
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpdatesPolicy(w http.ResponseWriter, r *http.Request) {
	if s.Patches == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Update-Management nicht eingerichtet")
		return
	}
	p, err := s.Patches.Policy(r.Context(), leafCert(r).Subject.CommonName)
	if err != nil {
		s.Log.Error("Update-Richtlinie fehlgeschlagen", "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if r.URL.Query().Get("known") == p.Version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleUpdatesResult(w http.ResponseWriter, r *http.Request) {
	if s.Patches == nil {
		writeErr(w, http.StatusNotFound, "not_found", "Update-Management nicht eingerichtet")
		return
	}
	var res agentproto.PatchResults
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&res); err != nil || len(res.Results) > 5000 {
		writeErr(w, http.StatusBadRequest, "bad_request", "ungültige Ergebnisse")
		return
	}
	id := leafCert(r).Subject.CommonName
	if err := s.Patches.StoreResults(r.Context(), id, res); err != nil {
		s.Log.Error("Update-Ergebnisse nicht gespeichert", "geraet", id, "fehler", err)
		writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// patchNotifier fasst viele Änderungen (z. B. Freigabe von 500 Updates) zu
// einer Benachrichtigung zusammen.
type patchNotifier struct {
	mu      sync.Mutex
	pending bool
}

// NotifyPatches teilt allen verbundenen Agenten mit, dass sich ihre
// Update-Richtlinie geändert haben könnte (sie holen sie mit known=Version ab).
func (s *Server) NotifyPatches() {
	s.patchNotify.mu.Lock()
	if s.patchNotify.pending {
		s.patchNotify.mu.Unlock()
		return
	}
	s.patchNotify.pending = true
	s.patchNotify.mu.Unlock()
	time.AfterFunc(2*time.Second, func() {
		s.patchNotify.mu.Lock()
		s.patchNotify.pending = false
		s.patchNotify.mu.Unlock()
		e, _ := agentproto.Marshal(agentproto.TypeUpdatePolicyChanged, "", struct{}{})
		for _, id := range s.Hub.OnlineIDs() {
			s.Hub.Send(id, e)
		}
	})
}

// RequestUpdateScan bittet ein Gerät um eine sofortige Update-Suche.
func (s *Server) RequestUpdateScan(deviceID string) bool {
	e, _ := agentproto.Marshal(agentproto.TypeUpdatesScanRequest, "", struct{}{})
	return s.Hub.Send(deviceID, e)
}
