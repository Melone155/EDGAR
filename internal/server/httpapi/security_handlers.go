package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func (s *Server) registerSecurityRoutes(mux *http.ServeMux) {
	if s.Security == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/security/overview", s.requireAuth(s.handleSecurityOverview))
	mux.HandleFunc("GET /api/v1/security/devices", s.requireAuth(s.handleSecurityDevices))
	mux.HandleFunc("POST /api/v1/security/actions", s.requireAuth(s.handleSecurityAction))
	mux.HandleFunc("GET /api/v1/security/keys", s.requireAuth(s.handleSecurityKeySearch))
	mux.HandleFunc("POST /api/v1/security/keys/{id}/reveal", s.requireAuth(s.handleSecurityReveal))
	mux.HandleFunc("GET /api/v1/devices/{id}/security", s.requireAuth(s.handleDeviceSecurity))
	mux.HandleFunc("POST /api/v1/devices/{id}/security/refresh", s.requireAuth(s.handleDeviceSecurityRefresh))
}

func (s *Server) securityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, security.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, security.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request) {
	o, err := s.Security.Overview(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (s *Server) handleSecurityDevices(w http.ResponseWriter, r *http.Request) {
	list, err := s.Security.Devices(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleDeviceSecurity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden")
		return
	}
	d, err := s.Security.Device(r.Context(), id)
	if err != nil {
		s.securityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleDeviceSecurityRefresh(w http.ResponseWriter, r *http.Request) {
	if s.OnSecurityRefresh == nil || !s.OnSecurityRefresh(r.PathValue("id")) {
		writeError(w, r, http.StatusConflict, "offline", "Gerät ist nicht verbunden")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Schnellaktionen: nur diese Schritttypen und nur diese Parameter.
var securityActions = map[string][]string{
	"security.report":   {},
	"defender.update":   {},
	"defender.scan":     {"scanType"},
	"bitlocker.enable":  {"protector", "method", "usedSpaceOnly"},
	"bitlocker.rotate":  {},
	"bitlocker.suspend": {"rebootCount"},
	"bitlocker.resume":  {},
}

func (s *Server) handleSecurityAction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceIDs []string       `json:"deviceIds"`
		Action    string         `json:"action"`
		Params    map[string]any `json:"params"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	allowed, ok := securityActions[in.Action]
	if !ok {
		writeError(w, r, http.StatusBadRequest, "bad_request", "unbekannte Aktion")
		return
	}
	params := map[string]any{}
	for _, k := range allowed {
		if v, ok := in.Params[k]; ok {
			params[k] = v
		}
	}
	t, _ := tasks.Lookup(in.Action)
	res, err := s.Jobs.CreateAction(r.Context(), actor(r), t.Label, []jobs.ActionStep{{Type: in.Action, Params: params}}, in.DeviceIDs)
	if errors.Is(err, jobs.ErrNoneAccepted) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "none_accepted", "message": "Für keines der Geräte möglich (Plattform oder Sperre)"}, "rejected": res.Rejected})
		return
	}
	if err != nil {
		var ve *tasks.ValidationError
		if errors.As(err, &ve) || errors.Is(err, jobs.ErrNoDevices) || errors.Is(err, jobs.ErrTooMany) {
			writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.internalError(w, r, err)
		return
	}
	accepted := make([]string, 0, len(in.DeviceIDs))
	rejected := map[string]bool{}
	for _, x := range res.Rejected {
		rejected[x.DeviceID] = true
	}
	for _, id := range in.DeviceIDs {
		if !rejected[id] {
			accepted = append(accepted, id)
		}
	}
	if err := s.Security.LogAction(r.Context(), actor(r), accepted, in.Action, nil); err != nil {
		s.Log.Warn("Sicherheitsaktion nicht protokolliert", "fehler", err)
	}
	if s.OnJobsCreated != nil {
		go s.OnJobsCreated(accepted)
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleSecurityKeySearch(w http.ResponseWriter, r *http.Request) {
	ks, err := s.Security.SearchKeys(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		s.securityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ks})
}

func (s *Server) handleSecurityReveal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	pw, k, err := s.Security.Reveal(r.Context(), actor(r), id, strings.TrimSpace(in.Reason))
	if err != nil {
		s.securityError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"recoveryPassword": pw, "key": k})
}
