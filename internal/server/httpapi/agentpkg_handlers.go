package httpapi

import (
	"net/http"
	"time"

	"github.com/Melone155/EDGAR/internal/server/agentpkg"
)

func (s *Server) registerAgentPackageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-packages", s.requireAuth(s.handleListAgentPackages))
	// Ohne Anmeldung: Das Installationsskript lädt das Paket auf dem Zielgerät.
	// Die Pakete enthalten keine Geheimnisse; das Skript prüft die SHA-256-Summe.
	mux.HandleFunc("GET /api/v1/agent-packages/{name}", s.handleDownloadAgentPackage)
}

func (s *Server) handleListAgentPackages(w http.ResponseWriter, _ *http.Request) {
	items := s.AgentPackages
	if items == nil {
		items = []agentpkg.Package{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "baseUrl": s.Cfg.PublicURL.String()})
}

func (s *Server) handleDownloadAgentPackage(w http.ResponseWriter, r *http.Request) {
	// Nur beim Start erfasste Dateien: Der Name aus der Anfrage wird nie als Pfad benutzt.
	for _, p := range s.AgentPackages {
		if p.Name != r.PathValue("name") {
			continue
		}
		f, err := p.Open()
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		defer f.Close()
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+p.Name+`"`)
		http.ServeContent(w, r, "", time.Time{}, f)
		return
	}
	writeError(w, r, http.StatusNotFound, "not_found", "Paket nicht gefunden")
}
