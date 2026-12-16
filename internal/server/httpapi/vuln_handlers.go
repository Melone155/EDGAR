package httpapi

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/Melone155/EDGAR/internal/server/vuln"
)

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isUUID(s string) bool { return uuidRE.MatchString(s) }

func (s *Server) registerVulnRoutes(mux *http.ServeMux) {
	if s.Vuln == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/vulns/overview", s.requireAuth(s.handleVulnOverview))
	mux.HandleFunc("GET /api/v1/vulns", s.requireAuth(s.handleVulnList))
	mux.HandleFunc("GET /api/v1/vulns/item/{id}", s.requireAuth(s.handleVulnDetail))
	mux.HandleFunc("POST /api/v1/vulns/refresh", s.requireAuth(s.handleVulnRefresh))
	mux.HandleFunc("PUT /api/v1/vulns/settings", s.requireAuth(s.handleVulnSettings))
	mux.HandleFunc("GET /api/v1/vulns/mappings", s.requireAuth(s.handleVulnMappings))
	mux.HandleFunc("POST /api/v1/vulns/mappings", s.requireAuth(s.handleVulnSaveMapping))
	mux.HandleFunc("PUT /api/v1/vulns/mappings/{id}", s.requireAuth(s.handleVulnSaveMapping))
	mux.HandleFunc("DELETE /api/v1/vulns/mappings/{id}", s.requireAuth(s.handleVulnDeleteMapping))
	mux.HandleFunc("GET /api/v1/devices/{id}/vulns", s.requireAuth(s.handleDeviceVulns))
}

func (s *Server) vulnError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, vuln.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, vuln.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handleVulnOverview(w http.ResponseWriter, r *http.Request) {
	o, err := s.Vuln.Overview(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	st, err := s.Vuln.Settings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overview": o, "settings": st})
}

func (s *Server) handleVulnList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Vuln.Vulns(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleVulnDetail(w http.ResponseWriter, r *http.Request) {
	d, err := s.Vuln.Vuln(r.Context(), r.PathValue("id"))
	if err != nil {
		s.vulnError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleVulnRefresh(w http.ResponseWriter, r *http.Request) {
	if err := s.Vuln.RequestRefresh(r.Context(), actor(r)); err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

func (s *Server) handleVulnSettings(w http.ResponseWriter, r *http.Request) {
	var st vuln.Settings
	if !readJSON(w, r, &st) {
		return
	}
	st, err := s.Vuln.SaveSettings(r.Context(), actor(r), st)
	if err != nil {
		s.vulnError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleVulnMappings(w http.ResponseWriter, r *http.Request) {
	ms, err := s.Vuln.Mappings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ms})
}

func (s *Server) handleVulnSaveMapping(w http.ResponseWriter, r *http.Request) {
	var m vuln.Mapping
	if !readJSON(w, r, &m) {
		return
	}
	m.ID = r.PathValue("id")
	if m.ID != "" && !isUUID(m.ID) {
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	m, err := s.Vuln.SaveMapping(r.Context(), actor(r), m)
	if err != nil {
		s.vulnError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleVulnDeleteMapping(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	if err := s.Vuln.DeleteMapping(r.Context(), actor(r), id); err != nil {
		s.vulnError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeviceVulns(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden")
		return
	}
	fs, err := s.Vuln.DeviceFindings(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": fs})
}
