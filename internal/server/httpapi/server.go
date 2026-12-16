package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/agentpkg"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/releases"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/server/vuln"
	"github.com/Melone155/EDGAR/internal/version"
)

// Server bündelt die Abhängigkeiten der HTTP-Schicht.
type Server struct {
	Cfg   *config.Config
	Pool  *pgxpool.Pool
	Audit *audit.Log
	Auth  *auth.Service
	OIDC  *auth.OIDC // nil = kein SSO konfiguriert
	// Devices/Hub: Geräteverwaltung (nil = ohne Agent-Funktionen, z. B. in Tests)
	Devices *devices.Service
	Hub     AgentHub
	// Releases: Agent-Versionen; OnUpdatesChanged benachrichtigt verbundene Agenten.
	Releases         *releases.Service
	OnUpdatesChanged func()
	// AgentPackages: Installationspakete zum Herunterladen (leer = nicht im Image enthalten)
	AgentPackages []agentpkg.Package
	// Aufgaben, Repository, Aufträge
	Tasks             *taskstore.Service
	Repo              *repo.Service
	Jobs              *jobs.Service
	Kiosk             *kiosk.Service
	Patches           *patches.Service
	OnUpdateScan      func(deviceID string) bool // Gerät um Update-Suche bitten
	Vuln              *vuln.Service
	Security          *security.Service
	OSD               *osd.Service
	Agentless         *agentless.Service         // agentlose Linux-Geräte (SSH)
	OnSecurityRefresh func(deviceID string) bool // Gerät um Sicherheitsstatus bitten
	OnJobsCreated     func(deviceIDs []string)
	OnCancelRunning   func(deviceID, execID string) bool
	Log               *slog.Logger
	// Web liefert die Admin-Oberfläche (statische Dateien).
	Web http.Handler
	// Extra registriert weitere Routen (z. B. Anmeldung), damit Pakete
	// ohne Import-Zyklen eigene Handler beisteuern können.
	Extra []func(mux *http.ServeMux)

	desktop desktopStore // Einmalcodes der Desktop-Anmeldung (SSO im Admin-Client)
}

// Handler liefert den vollständigen HTTP-Handler inkl. Middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": version.Version, "commit": version.Commit})
	})
	s.registerAuthRoutes(mux)
	s.registerAdminRoutes(mux)
	s.registerOIDCRoutes(mux)
	s.registerDeviceRoutes(mux)
	s.registerReleaseRoutes(mux)
	s.registerAgentPackageRoutes(mux)
	s.registerTaskRoutes(mux)
	s.registerKioskRoutes(mux)
	s.registerPatchRoutes(mux)
	s.registerVulnRoutes(mux)
	s.registerSecurityRoutes(mux)
	s.registerOSDRoutes(mux)
	s.registerAgentlessRoutes(mux)
	for _, f := range s.Extra {
		f(mux)
	}
	if s.Web != nil {
		// Lesezeichen auf die frühere Übergangsoberfläche (/alt/) führen zur Oberfläche.
		mux.Handle("GET /alt/", http.RedirectHandler("/", http.StatusMovedPermanently))
		mux.Handle("GET /alt", http.RedirectHandler("/", http.StatusMovedPermanently))
		// "/" statt "GET /": sonst überschneidet sich das Muster mit "/api/".
		mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			s.Web.ServeHTTP(w, r)
		}))
	}
	// Unbekannte API-Pfade liefern JSON statt HTML.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "unbekannter API-Pfad")
	})

	return withBasics(withSecurityHeaders(s.withOriginCheck(mux), s.Cfg.SecureCookies()), s.Cfg.TrustedProxies, s.Log)
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Pool.Ping(ctx); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "db_unavailable", "Datenbank nicht erreichbar")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// ListenAndServe startet den Server und beendet ihn geordnet, wenn ctx endet.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.Cfg.HTTPAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	s.Log.Info("HTTP-Server gestartet", "adresse", s.Cfg.HTTPAddr, "public_url", s.Cfg.PublicURL.String())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		s.Log.Info("HTTP-Server wird beendet")
		return srv.Shutdown(shCtx)
	}
}
