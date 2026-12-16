package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Melone155/EDGAR/internal/release"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/releases"
)

const maxReleaseUpload = 1<<30 + 1<<20 // 1 GiB + Formularanteil

func (s *Server) registerReleaseRoutes(mux *http.ServeMux) {
	if s.Releases == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/agent-releases", s.requireAuth(s.handleListReleases))
	mux.HandleFunc("POST /api/v1/agent-releases", s.requireAuth(s.handleUploadRelease))
	mux.HandleFunc("POST /api/v1/agent-releases/{id}/rollout", s.requireAuth(s.handleRollout))
	mux.HandleFunc("DELETE /api/v1/agent-releases/{id}", s.requireAuth(s.handleDeleteRelease))
	mux.HandleFunc("POST /api/v1/devices/{id}/update-ring", s.requireAuth(s.handleUpdateRing))
}

func (s *Server) notifyUpdates() {
	if s.OnUpdatesChanged != nil {
		go s.OnUpdatesChanged()
	}
}

func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	list, err := s.Releases.List(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "keysConfigured": s.Releases.KeysConfigured()})
}

// handleUploadRelease erwartet multipart/form-data mit zuerst dem Feld
// "signature" (Inhalt der .sig.json) und danach dem Feld "file".
func (s *Server) handleUploadRelease(w http.ResponseWriter, r *http.Request) {
	// Große Dateien über langsame Verbindungen: Lesefrist verlängern.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, maxReleaseUpload)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "bad_request", "multipart/form-data erwartet")
		return
	}
	var signed *release.Signed
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "bad_request", "Upload unvollständig")
			return
		}
		switch part.FormName() {
		case "signature":
			var sgn release.Signed
			if err := json.NewDecoder(io.LimitReader(part, 64<<10)).Decode(&sgn); err != nil {
				writeError(w, r, http.StatusBadRequest, "bad_signature", "Signaturdatei (.sig.json) ungültig")
				return
			}
			signed = &sgn
		case "file":
			if signed == nil {
				writeError(w, r, http.StatusBadRequest, "bad_request", "Signatur muss vor der Datei gesendet werden")
				return
			}
			rel, err := s.Releases.Upload(r.Context(), actor(r), *signed, part)
			switch {
			case errors.Is(err, releases.ErrNoKeys):
				writeError(w, r, http.StatusConflict, "no_keys", err.Error())
			case errors.Is(err, release.ErrSignature):
				writeError(w, r, http.StatusBadRequest, "bad_signature", err.Error())
			case errors.Is(err, releases.ErrMismatch):
				writeError(w, r, http.StatusBadRequest, "mismatch", err.Error())
			case errors.Is(err, releases.ErrDuplicate):
				writeError(w, r, http.StatusConflict, "duplicate", err.Error())
			case err != nil:
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "Datei zu groß (max. 1 GB)")
					return
				}
				if errors.Is(err, release.ErrInvalid) {
					writeError(w, r, http.StatusBadRequest, "bad_manifest", err.Error())
					return
				}
				s.internalError(w, r, err)
			default:
				writeJSON(w, http.StatusCreated, rel)
			}
			return
		}
	}
	writeError(w, r, http.StatusBadRequest, "bad_request", "Feld \"file\" fehlt")
}

func (s *Server) handleRollout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rollout string `json:"rollout"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	err := s.Releases.SetRollout(r.Context(), actor(r), r.PathValue("id"), in.Rollout)
	switch {
	case errors.Is(err, releases.ErrBadRollout):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, releases.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	case err != nil:
		s.internalError(w, r, err)
	default:
		s.notifyUpdates()
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleDeleteRelease(w http.ResponseWriter, r *http.Request) {
	err := s.Releases.Delete(r.Context(), actor(r), r.PathValue("id"))
	switch {
	case errors.Is(err, releases.ErrInUse):
		writeError(w, r, http.StatusConflict, "in_use", err.Error())
	case errors.Is(err, releases.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	case err != nil:
		s.internalError(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleUpdateRing(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ring string `json:"ring"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	err := s.Devices.SetUpdateRing(r.Context(), actor(r), r.PathValue("id"), in.Ring)
	switch {
	case errors.Is(err, devices.ErrBadInput):
		writeError(w, r, http.StatusBadRequest, "bad_request", "Ring muss test oder standard sein")
	case errors.Is(err, devices.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "Gerät nicht gefunden")
	case err != nil:
		s.internalError(w, r, err)
	default:
		s.notifyUpdates()
		w.WriteHeader(http.StatusNoContent)
	}
}
