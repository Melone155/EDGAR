package httpapi

import (
	"errors"
	"net/http"

	"github.com/Melone155/EDGAR/internal/server/kiosk"
)

func (s *Server) registerKioskRoutes(mux *http.ServeMux) {
	if s.Kiosk == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/kiosk", s.requireAuth(s.handleKioskOverview))
	mux.HandleFunc("POST /api/v1/kiosk/categories", s.requireAuth(s.handleKioskSaveCategory))
	mux.HandleFunc("PUT /api/v1/kiosk/categories/{id}", s.requireAuth(s.handleKioskSaveCategory))
	mux.HandleFunc("DELETE /api/v1/kiosk/categories/{id}", s.requireAuth(s.handleKioskDeleteCategory))
	mux.HandleFunc("POST /api/v1/kiosk/items", s.requireAuth(s.handleKioskSaveItem))
	mux.HandleFunc("PUT /api/v1/kiosk/items/{id}", s.requireAuth(s.handleKioskSaveItem))
	mux.HandleFunc("DELETE /api/v1/kiosk/items/{id}", s.requireAuth(s.handleKioskDeleteItem))
	mux.HandleFunc("PUT /api/v1/kiosk/branding", s.requireAuth(s.handleKioskBranding))
	mux.HandleFunc("GET /api/v1/kiosk/preview", s.requireAuth(s.handleKioskPreview))
}

func (s *Server) kioskError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, kiosk.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, kiosk.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, kiosk.ErrInUse):
		writeError(w, r, http.StatusConflict, "in_use", err.Error())
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) handleKioskOverview(w http.ResponseWriter, r *http.Request) {
	cats, err := s.Kiosk.Categories(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	items, err := s.Kiosk.Items(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	b, err := s.Kiosk.Branding(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"categories": cats, "items": items, "branding": b, "icons": kiosk.BuiltinIcons})
}

func (s *Server) handleKioskSaveCategory(w http.ResponseWriter, r *http.Request) {
	var c kiosk.Category
	if !readJSON(w, r, &c) {
		return
	}
	c.ID = r.PathValue("id")
	out, err := s.Kiosk.SaveCategory(r.Context(), actor(r), c)
	if err != nil {
		s.kioskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleKioskDeleteCategory(w http.ResponseWriter, r *http.Request) {
	if err := s.Kiosk.DeleteCategory(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.kioskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleKioskSaveItem(w http.ResponseWriter, r *http.Request) {
	var it kiosk.Item
	if !readJSON(w, r, &it) {
		return
	}
	it.ID = r.PathValue("id")
	out, err := s.Kiosk.SaveItem(r.Context(), actor(r), it)
	if err != nil {
		s.kioskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleKioskDeleteItem(w http.ResponseWriter, r *http.Request) {
	if err := s.Kiosk.DeleteItem(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.kioskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleKioskBranding(w http.ResponseWriter, r *http.Request) {
	var b kiosk.Branding
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.Kiosk.SaveBranding(r.Context(), actor(r), b)
	if err != nil {
		s.kioskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleKioskPreview zeigt den Katalog so, wie ihn ein Gerät der Plattform sieht.
func (s *Server) handleKioskPreview(w http.ResponseWriter, r *http.Request) {
	os := r.URL.Query().Get("os")
	if os != "windows" && os != "linux" && os != "darwin" {
		os = "windows"
	}
	cat, err := s.Kiosk.Catalog(r.Context(), os)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, cat)
}
