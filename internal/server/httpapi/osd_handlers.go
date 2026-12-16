package httpapi

import (
	"errors"
	"net/http"

	"github.com/Melone155/EDGAR/internal/server/osd"
)

func (s *Server) registerOSDRoutes(mux *http.ServeMux) {
	if s.OSD == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/osd/overview", s.requireAuth(s.handleOSDOverview))
	mux.HandleFunc("POST /api/v1/osd/templates", s.requireAuth(s.handleOSDSaveTemplate))
	mux.HandleFunc("PUT /api/v1/osd/templates/{id}", s.requireAuth(s.handleOSDSaveTemplate))
	mux.HandleFunc("DELETE /api/v1/osd/templates/{id}", s.requireAuth(s.handleOSDDeleteTemplate))
	mux.HandleFunc("POST /api/v1/osd/assignments", s.requireAuth(s.handleOSDCreateAssignment))
	mux.HandleFunc("GET /api/v1/osd/assignments/{id}", s.requireAuth(s.handleOSDAssignment))
	mux.HandleFunc("POST /api/v1/osd/assignments/{id}/cancel", s.requireAuth(s.handleOSDCancel))
	mux.HandleFunc("POST /api/v1/osd/assignments/{id}/retry", s.requireAuth(s.handleOSDRetry))
	mux.HandleFunc("DELETE /api/v1/osd/assignments/{id}", s.requireAuth(s.handleOSDDelete))
	mux.HandleFunc("POST /api/v1/osd/assignments/{id}/password", s.requireAuth(s.handleOSDPassword))
	mux.HandleFunc("GET /api/v1/devices/{id}/osd-identity", s.requireAuth(s.handleOSDIdentity))
}

func (s *Server) osdError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, osd.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, osd.ErrConflict):
		writeError(w, r, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, osd.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handleOSDOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, _ = s.OSD.CheckCompleted(ctx) // Abschluss sofort sichtbar, auch ohne laufenden Worker
	st, err := s.OSD.Status(ctx)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	tpls, err := s.OSD.Templates(ctx)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	asg, err := s.OSD.Assignments(ctx)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	media, err := s.OSD.MediaList()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	seen, err := s.OSD.SeenClients(ctx)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": st, "templates": tpls, "assignments": asg, "media": media, "seen": seen, "mediaDir": s.OSD.MediaDir})
}

func (s *Server) handleOSDSaveTemplate(w http.ResponseWriter, r *http.Request) {
	var t osd.Template
	if !readJSON(w, r, &t) {
		return
	}
	t.ID = r.PathValue("id")
	if t.ID != "" && !isUUID(t.ID) {
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	out, err := s.OSD.SaveTemplate(r.Context(), actor(r), t)
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleOSDDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	if err := s.OSD.DeleteTemplate(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.osdError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOSDCreateAssignment(w http.ResponseWriter, r *http.Request) {
	var in osd.NewAssignment
	if !readJSON(w, r, &in) {
		return
	}
	a, err := s.OSD.CreateAssignment(r.Context(), actor(r), in)
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) handleOSDAssignment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeError(w, r, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	a, err := s.OSD.Assignment(r.Context(), id)
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	ev, err := s.OSD.Events(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignment": a, "events": ev})
}

func (s *Server) handleOSDCancel(w http.ResponseWriter, r *http.Request) {
	if err := s.OSD.Cancel(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.osdError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOSDRetry(w http.ResponseWriter, r *http.Request) {
	a, err := s.OSD.Retry(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleOSDDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.OSD.DeleteAssignment(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.osdError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOSDPassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	user, pw, err := s.OSD.RevealPassword(r.Context(), actor(r), r.PathValue("id"), in.Reason)
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"user": user, "password": pw})
}

func (s *Server) handleOSDIdentity(w http.ResponseWriter, r *http.Request) {
	host, macs, uuid, err := s.OSD.DeviceIdentity(r.Context(), r.PathValue("id"))
	if err != nil {
		s.osdError(w, r, err)
		return
	}
	if macs == nil {
		macs = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hostname": host, "macs": macs, "uuid": uuid})
}
