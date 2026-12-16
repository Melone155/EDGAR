//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "EDGAR", "Agent")
}

func isService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("bitte in einer Eingabeaufforderung/PowerShell „Als Administrator ausführen“")
	}
	return nil
}

type handler struct {
	secure func() ([]string, error) // nil = Datenverzeichnis des Agenten (nur für Tests ersetzt)
}

// Execute wird vom Dienst-Manager aufgerufen.
func (h handler) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	// Vor dem ersten Lesen und Schreiben: In C:\ProgramData kann jeder Benutzer Ordner anlegen.
	if h.secure == nil {
		h.secure = store().Secure
	}
	foreign, err := h.secure()
	if err != nil {
		if el, eerr := eventlog.Open(serviceName); eerr == nil {
			_ = el.Error(1, "Datenverzeichnis "+dataDir()+" lässt sich nicht absichern: "+err.Error())
			el.Close()
		}
		return false, 1
	}
	w, err := openLog(filepath.Join(dataDir(), "logs"))
	if err != nil {
		return false, 1
	}
	defer w.Close()
	log := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(foreign) > 0 {
		log.Warn("Im Datenverzeichnis lagen Ordner oder Dateien, die nicht vom Agenten stammen; sie werden nicht verwendet", "eintraege", foreign)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go protectCachedMSI(ctx, log)
	go func() {
		defer close(done)
		for {
			err := runAgent(ctx, log)
			if !errors.Is(err, errNotEnrolled) {
				if err != nil {
					log.Error("Agent beendet mit Fehler", "fehler", err)
				}
				return
			}
			// Noch nicht registriert: warten statt beenden. Sonst meldet Windows Installer
			// einen Startfehler und macht die Installation rückgängig.
			log.Warn("Agent wartet auf die Registrierung", "fehler", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		case <-done:
			// Agent hat sich selbst beendet (unerwarteter Fehler):
			// Fehlercode, damit die Wiederherstellungsaktion greift.
			cancel()
			return false, 1
		}
	}
}

func runAsService() error { return svc.Run(serviceName, handler{}) }

func cmdService(action string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	switch action {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exe, _ = filepath.Abs(exe)
		if pf := os.Getenv("ProgramFiles"); pf != "" && !strings.HasPrefix(strings.ToLower(exe), strings.ToLower(pf)) {
			fmt.Fprintf(os.Stderr, "Warnung: %s liegt nicht unter %s. Ein Dienst sollte nur aus einem für Benutzer nicht beschreibbaren Ordner laufen.\n", exe, pf)
		}
		if err := store().Init(); err != nil {
			return err
		}
		if _, err := store().LoadState(); err != nil {
			return fmt.Errorf("zuerst registrieren (edgar-agent enroll): %w", err)
		}
		s, err := m.CreateService(serviceName, exe, mgr.Config{
			DisplayName:      "EDGAR Agent",
			Description:      "Verwaltung, Inventar und Softwareverteilung (EDGAR)",
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
			ServiceStartName: "LocalSystem",
		})
		if err != nil {
			return err
		}
		defer s.Close()
		// Nach Absturz: 3x neu starten (nach 30 s, 60 s, 5 min), Zähler täglich zurücksetzen.
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
		}, 86400)
		if err := s.Start(); err != nil {
			return fmt.Errorf("Dienst eingerichtet, Start fehlgeschlagen: %w", err)
		}
		fmt.Println("Dienst eingerichtet und gestartet:", serviceName)
	case "uninstall":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return fmt.Errorf("Dienst nicht gefunden: %w", err)
		}
		defer s.Close()
		if st, err := s.Control(svc.Stop); err == nil {
			for i := 0; i < 40 && st.State != svc.Stopped; i++ {
				time.Sleep(500 * time.Millisecond)
				st, _ = s.Query()
			}
		}
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Println("Dienst entfernt:", serviceName, "(Daten bleiben in", dataDir()+")")
	default:
		return fmt.Errorf("unbekannte Aktion %q (install|uninstall)", action)
	}
	return nil
}

func serviceStatus() string {
	m, err := mgr.Connect()
	if err != nil {
		return "unbekannt"
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return "nicht eingerichtet"
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "unbekannt"
	}
	switch st.State {
	case svc.Running:
		return "läuft"
	case svc.Stopped:
		return "gestoppt"
	default:
		return fmt.Sprintf("Zustand %d", st.State)
	}
}

// afterEnroll: unter Windows richtet "service install" den Dienst ein.
func afterEnroll() {}
