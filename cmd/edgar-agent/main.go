// edgar-agent ist der Agent für verwaltete Geräte.
//
//	edgar-agent enroll --bootstrap bootstrap.json --token pt_...   registrieren
//	edgar-agent service install | uninstall                        Dienst einrichten/entfernen
//	edgar-agent run                                                im Vordergrund (Fehlersuche)
//	edgar-agent daemon                                             als Dienst (systemd; Protokoll ins Journal)
//	edgar-agent status                                             Zustand anzeigen
//	edgar-agent version
//
// Alle Befehle außer "version" brauchen Administrator- bzw. root-Rechte.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/client"
	"github.com/Melone155/EDGAR/internal/agent/config"
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/agent/inventory"
	"github.com/Melone155/EDGAR/internal/agent/update"
	"github.com/Melone155/EDGAR/internal/version"
)

const serviceName = "EdgarAgent"

func main() {
	// Vom Dienst-Manager gestartet? Dann ohne Befehlszeilenauswertung.
	if isService() {
		if err := runAsService(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun()
	case "daemon":
		err = cmdDaemon()
	case "service":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		err = cmdService(os.Args[2])
	case "status":
		err = cmdStatus()
	case "version":
		fmt.Printf("edgar-agent %s (%s)\n", version.Version, version.Commit)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  edgar-agent enroll --bootstrap <datei>|--bootstrap-b64 <base64> --token <token>
  edgar-agent service install|uninstall
  edgar-agent run
  edgar-agent daemon
  edgar-agent status
  edgar-agent version`)
}

func store() *config.Store { return &config.Store{Dir: dataDir()} }

func newClient(log *slog.Logger) *client.Client {
	c := &client.Client{Store: store(), Log: log, Info: deviceInfo, Inventory: inventory.Collect,
		Updater: &update.Updater{Dir: filepath.Join(dataDir(), "updates"), CurrentVersion: version.Version, Log: log}}
	c.Runner = &agentexec.Runner{Dir: filepath.Join(dataDir(), "jobs"), Log: log,
		DeviceID: c.DeviceID, JobKey: c.JobKey, Download: c.DownloadRepoFile, Send: c.Send}
	return c
}
func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	bootPath := fs.String("bootstrap", "", "Bootstrap-Datei (Server-Adresse + CA) aus der Oberfläche")
	bootB64 := fs.String("bootstrap-b64", "", "Bootstrap als Base64 (wie in der Oberfläche angezeigt) statt Datei")
	token := fs.String("token", "", "Registrierungstoken")
	_ = fs.Parse(args)
	if (*bootPath == "" && *bootB64 == "") || *token == "" {
		return fmt.Errorf("--bootstrap (oder --bootstrap-b64) und --token sind Pflicht")
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	st := store()
	if err := st.Init(); err != nil {
		return fmt.Errorf("Datenverzeichnis %s: %w", st.Dir, err)
	}
	var boot config.Bootstrap
	if *bootB64 != "" {
		b, err := decodeBootstrap(*bootB64)
		if err != nil {
			return err
		}
		boot = *b
	} else {
		b, err := os.ReadFile(*bootPath)
		if err != nil {
			return err
		}
		if err := jsonUnmarshal(b, &boot); err != nil {
			return fmt.Errorf("Bootstrap-Datei: %w", err)
		}
	}
	if err := st.SaveBootstrap(&boot); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	id, err := newClient(slog.New(slog.NewTextHandler(io.Discard, nil))).Enroll(ctx, *token)
	if err != nil {
		return err
	}
	fmt.Printf("Registriert. Geräte-ID: %s\nServer: %s\n", id, boot.ServerURL)
	afterEnroll()
	return nil
}

// cmdRun startet den Agenten im Vordergrund (Strg+C beendet).
func cmdRun() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgent(ctx, log)
}

// cmdDaemon: Start durch systemd (Protokoll auf stdout -> Journal, ohne Debug).
func cmdDaemon() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		err := runAgent(ctx, log)
		if ctx.Err() != nil {
			return nil
		}
		// z. B. noch nicht registriert: nicht beenden (systemd würde ständig neu starten), sondern warten
		log.Warn("Agent wartet und versucht es erneut", "fehler", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Minute):
		}
	}
}

// runAgent ist die gemeinsame Hauptschleife für Vordergrund und Dienst.
func runAgent(ctx context.Context, log *slog.Logger) error {
	log.Info("Agent startet", "version", version.Version, "daten", dataDir())
	if err := ensureEnrolled(ctx, log); err != nil {
		if errors.Is(err, errNoPending) {
			return errors.New("nicht registriert und keine Registrierungsdaten vom Installationspaket (BOOTSTRAP/ENROLLTOKEN)")
		}
		return err
	}
	c := newClient(log)
	ks := startKiosk(ctx, log, c)
	startPatches(ctx, log, c)
	startSecurity(ctx, log, c, ks)
	if err := c.Runner.Start(ctx); err != nil {
		return fmt.Errorf("Auftragswarteschlange: %w", err)
	}
	// Inventar zusätzlich täglich, auch ohne Neuverbindung.
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.RequestInventory()
			}
		}
	}()
	err := c.Run(ctx)
	log.Info("Agent beendet", "fehler", err)
	return err
}

func cmdStatus() error {
	st := store()
	state, err := st.LoadState()
	if err != nil {
		return err
	}
	boot, err := st.LoadBootstrap()
	if err != nil {
		return err
	}
	_, cert, err := st.Identity()
	if err != nil {
		return err
	}
	fmt.Printf("Geräte-ID:      %s\nServer:         %s\nRegistriert:    %s\nZertifikat bis: %s\nDienst:         %s\n",
		state.DeviceID, boot.ServerURL, state.EnrolledAt.Local().Format("02.01.2006 15:04"),
		cert.NotAfter.Local().Format("02.01.2006 15:04"), serviceStatus())
	return nil
}
