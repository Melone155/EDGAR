// edgar-server ist das Server-Programm von EDGAR (Endpoint Deployment,
// Governance And Reporting).
//
//	edgar-server serve [--role=api|worker|all]   Server starten
//	edgar-server migrate                         nur Datenbank migrieren
//	edgar-server healthcheck                     für Docker HEALTHCHECK
//	edgar-server gen-master-key                  neuen Master-Key ausgeben
//	edgar-server restore-check [--quick]         Wiederherstellung prüfen (nur lesend)
//	edgar-server admin-recover <benutzer>        Notfallzugang (Einmal-Passwort)
//	edgar-server version
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Melone155/EDGAR/internal/server/agentapi"
	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/agentpkg"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/config"
	"github.com/Melone155/EDGAR/internal/server/db"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/httpapi"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/server/releases"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/restorecheck"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/version"
	webapp "github.com/Melone155/EDGAR/web/app"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "migrate":
		err = migrate()
	case "healthcheck":
		err = healthcheck()
	case "gen-master-key":
		err = genMasterKey()
	case "restore-check":
		err = restoreCheck(os.Args[2:])
	case "admin-recover":
		err = adminRecover(os.Args[2:])
	case "version":
		fmt.Printf("%s (%s)\n", version.Version, version.Commit)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		slog.Error("Abbruch", "fehler", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: edgar-server serve|migrate|healthcheck|gen-master-key|restore-check [--quick]|admin-recover <benutzer>|version")
}

// adminRecover ist der Notfallzugang (docs/notfallhandbuch.md): Einmal-Passwort
// für ein lokales Konto bzw. neues Notfallkonto. Das Passwort erscheint nur
// hier im Terminal; Vorgang steht im Audit-Log.
func adminRecover(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("Aufruf: edgar-server admin-recover <benutzername>")
	}
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL, 30*time.Second)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	svc, err := auth.NewService(pool, audit.New(pool, cfg.MasterKey), cfg.MasterKey, cfg.SessionTTL, cfg.IdleTimeout)
	if err != nil {
		return err
	}
	pw, created, err := svc.Recover(ctx, args[0])
	if err != nil {
		return err
	}
	what := "Konto zurückgesetzt (zweiter Faktor gelöscht, entsperrt, alle Sitzungen beendet)"
	if created {
		what = "neues lokales Notfallkonto angelegt"
	}
	fmt.Printf("%s: %s\n\nEinmal-Passwort: %s\n\nBeim ersten Login muss das Passwort geändert und die Authenticator-App neu eingerichtet werden.\nDer Vorgang steht im Audit-Log. Terminalverlauf danach löschen.\n", args[0], what, pw)
	return nil
}

// restoreCheck prüft nach einer Wiederherstellung Schema, Master-Key,
// Audit-Kette und Dateien. Ändert nichts (auch keine Migrationen).
// Exit-Code 1, wenn etwas nicht in Ordnung ist.
func restoreCheck(args []string) error {
	fs := flag.NewFlagSet("restore-check", flag.ExitOnError)
	quick := fs.Bool("quick", false, "Dateien nur auf Vorhandensein und Größe prüfen (ohne Prüfsumme)")
	_ = fs.Parse(args)
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := db.Open(ctx, cfg.DatabaseURL, 30*time.Second)
	if err != nil {
		return err
	}
	defer pool.Close()
	fmt.Printf("Wiederherstellungsprüfung – Programmversion %s (%s)\n\n", version.Version, version.Commit)
	rep, err := restorecheck.Run(ctx, pool, cfg.MasterKey, restorecheck.Options{DataDir: cfg.DataDir, Quick: *quick})
	if err != nil {
		return err
	}
	rep.Write(os.Stdout)
	if rep.Failed() {
		os.Exit(1)
	}
	return nil
}

func setup() (*config.Config, *slog.Logger, error) {
	cfg, err := config.Load(nil)
	if err != nil {
		return nil, nil, err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log)
	return cfg, log, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	role := fs.String("role", "all", "api | worker | all | osd")
	_ = fs.Parse(args)
	if *role != "api" && *role != "worker" && *role != "all" && *role != "osd" {
		return fmt.Errorf("unbekannte Rolle %q", *role)
	}

	cfg, log, err := setup()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("Start", "version", version.Version, "commit", version.Commit, "rolle", *role)
	pool, err := db.Open(ctx, cfg.DatabaseURL, 2*time.Minute)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	auditLog := audit.New(pool, cfg.MasterKey)
	if *role == "osd" {
		// OS-Deployment: eigener Prozess im Host-Netz (PXE-VLAN), siehe docs/installation.md
		return runOSD(ctx, cfg, log, pool, auditLog)
	}
	authSvc, err := auth.NewService(pool, auditLog, cfg.MasterKey, cfg.SessionTTL, cfg.IdleTimeout)
	if err != nil {
		return err
	}

	g, ctx := errgroup.WithContext(ctx)
	if *role == "api" || *role == "all" {
		// Solange kein Administrator existiert: einmaligen Einrichtungscode
		// ins Log schreiben (docker compose logs api). Er verfällt, sobald
		// der erste Administrator angelegt ist.
		if code, err := authSvc.PrepareSetupCode(ctx); err != nil {
			return err
		} else if code != "" {
			log.Warn("ERST-EINRICHTUNG: Noch kein Administrator vorhanden. Einrichtung im Browser mit diesem Code abschließen.",
				"einrichtungscode", code, "adresse", cfg.PublicURL.String()+"/setup")
		}
		ca, err := pki.LoadOrCreate(ctx, pool, cfg.MasterKey)
		if err != nil {
			return err
		}
		devSvc := devices.NewService(pool, auditLog, ca)
		hub := agentapi.NewHub()
		agentlessSvc, err := agentless.New(pool, auditLog, cfg.MasterKey)
		if err != nil {
			return err
		}
		agentlessSvc.Log = log
		devSvc.OnRevoke = func(id string) {
			hub.Disconnect(id)
			// agentlose Geräte: SSH-Schlüssel sofort löschen (Worker wiederholt das)
			if err := agentlessSvc.Wipe(context.Background(), id); err != nil {
				log.Warn("SSH-Schlüssel des gesperrten Geräts nicht gelöscht", "geraet", id, "fehler", err)
			}
		}
		relSvc, err := releases.New(pool, auditLog, filepath.Join(cfg.DataDir, "releases"), cfg.UpdateKeys)
		if err != nil {
			return err
		}
		if !relSvc.KeysConfigured() {
			log.Warn("Keine Update-Schlüssel konfiguriert (EDGAR_UPDATE_PUBLIC_KEYS): Agent-Updates können nicht hochgeladen werden")
		}
		repoSvc, err := repo.New(pool, auditLog, filepath.Join(cfg.DataDir, "repo"))
		if err != nil {
			return err
		}
		jobSvc, err := jobs.New(ctx, pool, auditLog, cfg.MasterKey)
		if err != nil {
			return err
		}
		taskSvc := taskstore.New(pool, auditLog)
		kioskSvc := kiosk.New(pool, auditLog)
		patchSvc := patches.New(pool, auditLog)
		vulnSvc := newVuln(cfg, pool, auditLog, log)
		secSvc, err := security.New(pool, auditLog, cfg.MasterKey)
		if err != nil {
			return err
		}
		osdSvc, err := osd.New(pool, auditLog, cfg.MasterKey, osdMediaDir(cfg))
		if err != nil {
			return err
		}
		agentSrv := &agentapi.Server{Devices: devSvc, Hub: hub, Log: log, Addr: cfg.AgentAddr, Hosts: cfg.AgentHosts, Releases: relSvc, Jobs: jobSvc, Repo: repoSvc, Kiosk: kioskSvc, Patches: patchSvc, Security: secSvc}
		kioskSvc.OnChange = agentSrv.NotifyKiosk
		patchSvc.OnChange = agentSrv.NotifyPatches
		g.Go(func() error { return agentSrv.ListenAndServe(ctx) })

		pkgs, err := agentpkg.Scan(cfg.AgentPackagesDir)
		if err != nil {
			log.Warn("Agent-Pakete nicht lesbar, Download in der Oberfläche nicht verfügbar", "verzeichnis", cfg.AgentPackagesDir, "fehler", err)
		}
		srv := &httpapi.Server{AgentPackages: pkgs, Cfg: cfg, Pool: pool, Audit: auditLog, Auth: authSvc, Log: log, Web: webapp.Handler(), Devices: devSvc, Hub: hub, Kiosk: kioskSvc, Patches: patchSvc, OnUpdateScan: agentSrv.RequestUpdateScan, Vuln: vulnSvc, Security: secSvc, OnSecurityRefresh: agentSrv.RequestSecurityRefresh, OSD: osdSvc, Agentless: agentlessSvc,
			Releases: relSvc, OnUpdatesChanged: func() { agentSrv.NotifyUpdates(context.Background()) },
			Tasks: taskSvc, Repo: repoSvc, Jobs: jobSvc,
			OnJobsCreated:   func(ids []string) { agentSrv.PushJobs(context.Background(), ids) },
			OnCancelRunning: agentSrv.CancelRunning}
		if len(cfg.OIDCProviders) > 0 {
			o, err := auth.NewOIDC(authSvc, cfg.MasterKey, cfg.PublicURL.String(), cfg.OIDCProviders)
			if err != nil {
				return err
			}
			srv.OIDC = o
			log.Info("SSO aktiv", "anbieter", len(cfg.OIDCProviders))
		}
		g.Go(func() error { return srv.ListenAndServe(ctx) })
	}
	if *role == "worker" || *role == "all" {
		g.Go(func() error {
			wosd, err := osd.New(pool, auditLog, cfg.MasterKey, osdMediaDir(cfg))
			if err != nil {
				return err
			}
			return runWorker(ctx, log, pool, patches.New(pool, auditLog), newVuln(cfg, pool, auditLog, log), wosd)
		})
		g.Go(func() error {
			// Agentlose Linux-Geräte (SSH): Inventar, Updates, Aufträge
			svc, err := newAgentlessWorker(ctx, cfg, log, pool, auditLog)
			if err != nil {
				return err
			}
			return svc.Run(ctx)
		})
	}
	err = g.Wait()
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, context.Canceled) {
		err = nil
	}
	log.Info("beendet")
	return err
}

func migrate() error {
	cfg, _, err := setup()
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL, 2*time.Minute)
	if err != nil {
		return err
	}
	defer pool.Close()
	return db.Migrate(ctx, pool)
}

// healthcheck fragt den eigenen /healthz ab (das Container-Image enthält
// kein curl).
func healthcheck() error {
	addr := os.Getenv("EDGAR_HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}

func genMasterKey() error {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(k))
	return nil
}
