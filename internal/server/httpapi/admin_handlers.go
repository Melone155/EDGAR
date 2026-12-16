package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
)

func (s *Server) registerAdminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/admins", s.requireAuth(s.handleListAdmins))
	mux.HandleFunc("POST /api/v1/admins", s.requireAuth(s.handleCreateAdmin))
	mux.HandleFunc("POST /api/v1/admins/{id}/activate", s.requireAuth(s.handleSetActive(true)))
	mux.HandleFunc("POST /api/v1/admins/{id}/deactivate", s.requireAuth(s.handleSetActive(false)))
	mux.HandleFunc("POST /api/v1/admins/{id}/reset-mfa", s.requireAuth(s.handleResetMFA))

	mux.HandleFunc("GET /api/v1/audit", s.requireAuth(s.handleAuditList))
	mux.HandleFunc("POST /api/v1/audit/verify", s.requireAuth(s.handleAuditVerify))
	mux.HandleFunc("GET /api/v1/audit/export", s.requireAuth(s.handleAuditExport))
}

func (s *Server) handleListAdmins(w http.ResponseWriter, r *http.Request) {
	users, err := s.Auth.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (s *Server) handleCreateAdmin(w http.ResponseWriter, r *http.Request) {
	var in auth.CreateUserInput
	if !readJSON(w, r, &in) {
		return
	}
	u, err := s.Auth.CreateLocalUser(r.Context(), actor(r), in)
	if err != nil {
		s.authError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleSetActive(active bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.Auth.SetActive(r.Context(), actor(r), r.PathValue("id"), active); err != nil {
			s.authError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleResetMFA(w http.ResponseWriter, r *http.Request) {
	if err := s.Auth.ResetMFA(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.authError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Audit.List(r.Context(), before, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if items == nil {
		items = []audit.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	res, err := s.Audit.Verify(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.Audit.Write(r.Context(), actor(r), audit.ActionAuditVerified, audit.Target{Type: "audit_log"}, res); err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleAuditExport liefert das gesamte Audit-Log als JSON-Lines-Datei
// (ein Eintrag pro Zeile) zur Archivierung. Der Export selbst wird
// protokolliert.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if err := s.Audit.Write(r.Context(), actor(r), audit.ActionAuditExported, audit.Target{Type: "audit_log"}, nil); err != nil {
		s.internalError(w, r, err)
		return
	}
	name := "audit-" + time.Now().UTC().Format("20060102-150405") + ".jsonl"
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	enc := json.NewEncoder(w)
	var before int64
	for {
		items, err := s.Audit.List(r.Context(), before, 500)
		if err != nil {
			s.Log.Error("Audit-Export abgebrochen", "fehler", err)
			return
		}
		for _, e := range items {
			_ = enc.Encode(e)
		}
		if len(items) < 500 {
			return
		}
		before = items[len(items)-1].Seq
	}
}
