package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Melone155/EDGAR/internal/server/agentpkg"
)

func (s *Server) registerAgentPackageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-packages", s.requireAuth(s.handleListAgentPackages))
	mux.HandleFunc("GET /api/v1/agent-packages/{name}", s.requireAuth(s.handleDownloadAgentPackage))
	mux.HandleFunc("POST /api/v1/agent-packages/rotate", s.requireAuth(s.handleRotateAgentPackages))
}

func (s *Server) handleListAgentPackages(w http.ResponseWriter, _ *http.Request) {
	items := s.AgentPackages
	if items == nil {
		items = []agentpkg.Package{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "serverUrl": s.Cfg.AgentURL})
}

// handleDownloadAgentPackage liefert ein Paket; in Agent-Pakete werden
// Serveradresse, CA und Registrierungsschlüssel eingebaut.
func (s *Server) handleDownloadAgentPackage(w http.ResponseWriter, r *http.Request) {
	// Nur beim Start erfasste Dateien: Der Name aus der Anfrage wird nie als Pfad benutzt.
	for _, p := range s.AgentPackages {
		if p.Name != r.PathValue("name") {
			continue
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
		w.Header().Set("Cache-Control", "no-store")
		if !p.Personalizable() {
			f, err := p.Open()
			if err != nil {
				s.internalError(w, r, err)
				return
			}
			defer f.Close()
			attachment(w, p.Name)
			http.ServeContent(w, r, "", time.Time{}, f)
			return
		}
		token, err := s.Devices.PackageToken(r.Context(), actor(r), s.Cfg.MasterKey)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		boot, _ := json.Marshal(map[string]string{"serverUrl": s.Cfg.AgentURL, "ca": s.Devices.CA().CertPEM})
		b, err := p.Personalize(base64.StdEncoding.EncodeToString(boot), token)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		attachment(w, p.Name)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
		return
	}
	writeError(w, r, http.StatusNotFound, "not_found", "Paket nicht gefunden")
}

func attachment(w http.ResponseWriter, name string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
}

// handleRotateAgentPackages sperrt alle bisher heruntergeladenen Pakete.
func (s *Server) handleRotateAgentPackages(w http.ResponseWriter, r *http.Request) {
	if err := s.Devices.RotatePackageToken(r.Context(), actor(r)); err != nil {
		s.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
