package httpapi

import (
	"errors"
	"net/http"

	"github.com/Melone155/EDGAR/internal/server/patches"
)

func (s *Server) registerPatchRoutes(mux *http.ServeMux) {
	if s.Patches == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/updates/overview", s.requireAuth(s.handlePatchOverview))
	mux.HandleFunc("GET /api/v1/updates/catalog", s.requireAuth(s.handlePatchCatalog))
	mux.HandleFunc("GET /api/v1/updates/compliance", s.requireAuth(s.handlePatchCompliance))
	mux.HandleFunc("POST /api/v1/updates/approve", s.requireAuth(s.handlePatchApprove))
	mux.HandleFunc("POST /api/v1/updates/decline", s.requireAuth(s.handlePatchDecline))
	mux.HandleFunc("POST /api/v1/updates/rings", s.requireAuth(s.handlePatchSaveRing))
	mux.HandleFunc("PUT /api/v1/updates/rings/{id}", s.requireAuth(s.handlePatchSaveRing))
	mux.HandleFunc("DELETE /api/v1/updates/rings/{id}", s.requireAuth(s.handlePatchDeleteRing))
	mux.HandleFunc("POST /api/v1/updates/assign", s.requireAuth(s.handlePatchAssign))
	mux.HandleFunc("PUT /api/v1/updates/settings", s.requireAuth(s.handlePatchSettings))
	mux.HandleFunc("GET /api/v1/devices/{id}/updates", s.requireAuth(s.handleDeviceUpdates))
	mux.HandleFunc("POST /api/v1/devices/{id}/updates/scan", s.requireAuth(s.handleDeviceUpdateScan))
}

func (s *Server) patchError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, patches.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, patches.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, patches.ErrDefault):
		writeError(w, r, http.StatusConflict, "default_ring", err.Error())
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handlePatchOverview(w http.ResponseWriter, r *http.Request) {
	rings, err := s.Patches.Rings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	comp, _, err := s.Patches.Compliance(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	st, err := s.Patches.Settings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rings": rings, "compliance": comp, "settings": st, "classifications": patches.Classifications})
}

func (s *Server) handlePatchCatalog(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("platform")
	if p != "" && p != "windows" && p != "linux" && p != "darwin" {
		p = ""
	}
	items, err := s.Patches.Catalog(r.Context(), p)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePatchCompliance(w http.ResponseWriter, r *http.Request) {
	rings, devs, err := s.Patches.Compliance(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rings": rings, "devices": devs})
}

func (s *Server) handlePatchApprove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UpdateIDs []string `json:"updateIds"`
		RingID    string   `json:"ringId"`
		Approve   bool     `json:"approve"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	n, err := s.Patches.SetApproval(r.Context(), actor(r), in.UpdateIDs, in.RingID, in.Approve)
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"changed": n})
}

func (s *Server) handlePatchDecline(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UpdateIDs []string `json:"updateIds"`
		Declined  bool     `json:"declined"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	n, err := s.Patches.SetDeclined(r.Context(), actor(r), in.UpdateIDs, in.Declined)
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"changed": n})
}

func (s *Server) handlePatchSaveRing(w http.ResponseWriter, r *http.Request) {
	var ring patches.Ring
	if !readJSON(w, r, &ring) {
		return
	}
	ring.ID = r.PathValue("id")
	out, err := s.Patches.SaveRing(r.Context(), actor(r), ring)
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePatchDeleteRing(w http.ResponseWriter, r *http.Request) {
	if err := s.Patches.DeleteRing(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.patchError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePatchAssign(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceIDs []string `json:"deviceIds"`
		RingID    string   `json:"ringId"` // "" = Standard-Ring
	}
	if !readJSON(w, r, &in) {
		return
	}
	n, err := s.Patches.AssignRing(r.Context(), actor(r), in.DeviceIDs, in.RingID)
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"changed": n})
}

func (s *Server) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	var st patches.Settings
	if !readJSON(w, r, &st) {
		return
	}
	out, err := s.Patches.SaveSettings(r.Context(), actor(r), st)
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeviceUpdates(w http.ResponseWriter, r *http.Request) {
	st, err := s.Patches.DeviceStatus(r.Context(), r.PathValue("id"))
	if err != nil {
		s.patchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDeviceUpdateScan(w http.ResponseWriter, r *http.Request) {
	if s.Agentless != nil {
		if ok, err := s.Agentless.Request(r.Context(), actor(r), r.PathValue("id"), "scan"); err != nil {
			s.internalError(w, r, err)
			return
		} else if ok {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	if s.OnUpdateScan == nil || !s.OnUpdateScan(r.PathValue("id")) {
		writeError(w, r, http.StatusConflict, "offline", "Gerät ist nicht verbunden")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
