package httpapi

import (
	"errors"
	"net/http"

	"github.com/Melone155/EDGAR/internal/server/agentless"
)

// Agentlose Linux-Geräte (SSH). Die Geräte erscheinen zusätzlich in der
// normalen Geräteliste (mode = ssh); hier stehen die SSH-Angaben.
func (s *Server) registerAgentlessRoutes(mux *http.ServeMux) {
	if s.Agentless == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/agentless", s.requireAuth(s.handleListAgentless))
	mux.HandleFunc("POST /api/v1/agentless", s.requireAuth(s.handleCreateAgentless))
	mux.HandleFunc("GET /api/v1/agentless/{id}", s.requireAuth(s.handleGetAgentless))
	mux.HandleFunc("PUT /api/v1/agentless/{id}", s.requireAuth(s.handleUpdateAgentless))
	mux.HandleFunc("POST /api/v1/agentless/{id}/probe", s.requireAuth(s.handleProbeAgentless))
	mux.HandleFunc("POST /api/v1/agentless/{id}/hostkey", s.requireAuth(s.handleConfirmHostKey))
	mux.HandleFunc("DELETE /api/v1/agentless/{id}/hostkey", s.requireAuth(s.handleResetHostKey))
	mux.HandleFunc("POST /api/v1/agentless/{id}/rotate-key", s.requireAuth(s.handleRotateKey))
	mux.HandleFunc("POST /api/v1/agentless/{id}/request", s.requireAuth(s.handleAgentlessRequest))
}

func (s *Server) agentlessError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, agentless.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "agentloses Gerät nicht gefunden")
	case errors.Is(err, agentless.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, agentless.ErrRevoked):
		writeError(w, r, http.StatusConflict, "revoked", "Gerät ist gesperrt")
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handleListAgentless(w http.ResponseWriter, r *http.Request) {
	list, err := s.Agentless.List(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGetAgentless(w http.ResponseWriter, r *http.Request) {
	t, err := s.Agentless.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleCreateAgentless(w http.ResponseWriter, r *http.Request) {
	var in agentless.Input
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Agentless.Create(r.Context(), actor(r), in)
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleUpdateAgentless(w http.ResponseWriter, r *http.Request) {
	var in agentless.Input
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Agentless.Update(r.Context(), actor(r), r.PathValue("id"), in)
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleProbeAgentless(w http.ResponseWriter, r *http.Request) {
	res, err := s.Agentless.Probe(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConfirmHostKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Agentless.ConfirmHostKey(r.Context(), actor(r), r.PathValue("id"), in.Fingerprint)
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleResetHostKey(w http.ResponseWriter, r *http.Request) {
	t, err := s.Agentless.ResetHostKey(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	t, err := s.Agentless.RotateKey(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleAgentlessRequest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		What string `json:"what"` // inventory | scan
	}
	if !readJSON(w, r, &in) {
		return
	}
	ok, err := s.Agentless.Request(r.Context(), actor(r), r.PathValue("id"), in.What)
	if err != nil {
		s.agentlessError(w, r, err)
		return
	}
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "agentloses Gerät nicht gefunden")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
