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
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/version"
)

const kioskExe = "edgar-kiosk.exe"

// kioskDelay: Wurde die alte Kiosk-App eben erst beendet, hält WebView2 seine
// Dateien noch einige Sekunden; ein sofortiger Neustart würde abstürzen.
const kioskDelay = 30 * time.Second

// showKioskAfterUpdate startet die Kiosk-App einmal je Agent-Version für den
// angemeldeten Benutzer. Windows Installer kann sie beim Update beenden; ohne
// diesen Start wäre das Symbol bis zur nächsten Anmeldung weg. Nur einmal je
// Version, damit ein vom Benutzer beendeter Kiosk nicht ständig wiederkommt.
func showKioskAfterUpdate(ctx context.Context, log *slog.Logger, delay time.Duration, marker string) {
	if b, err := os.ReadFile(marker); err == nil && string(b) == version.Version {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(delay):
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		log.Warn("Kiosk-App: Version nicht gespeichert", "fehler", err)
		return
	}
	if err := os.WriteFile(marker, []byte(version.Version), 0o600); err != nil {
		log.Warn("Kiosk-App: Version nicht gespeichert", "fehler", err)
		return
	}
	started, err := startKioskApp()
	switch {
	case errors.Is(err, agentexec.ErrNoUser): // startet bei der Anmeldung von selbst
	case err != nil:
		log.Warn("Kiosk-App nicht gestartet, sie startet bei der nächsten Anmeldung", "fehler", err)
	case started:
		log.Info("Kiosk-App für den angemeldeten Benutzer gestartet")
	}
}

func startKioskApp() (bool, error) {
	self, err := os.Executable()
	if err != nil {
		return false, err
	}
	exe := filepath.Join(filepath.Dir(self), kioskExe)
	if _, err := os.Stat(exe); err != nil || !kioskAutostart() {
		return false, nil // ohne Kiosk installiert oder Autostart abgeschaltet
	}
	session, err := agentexec.ActiveSession()
	if err != nil {
		return false, err
	}
	if running, err := runsInSession(kioskExe, session); err != nil || running {
		return false, err
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(session, &tok); err != nil {
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			return false, agentexec.ErrNoUser
		}
		return false, fmt.Errorf("Benutzer-Token: %w", err)
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return false, fmt.Errorf("Benutzerumgebung: %w", err)
	}
	defer windows.DestroyEnvironmentBlock(env)

	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return false, err
	}
	cmd, err := windows.UTF16PtrFromString(`"` + exe + `" --tray`)
	if err != nil {
		return false, err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return false, err
	}
	// Ohne Angabe erbt der Prozess den unsichtbaren Desktop des Dienstes.
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Desktop: desktop}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT, env, dir, &si, &pi); err != nil {
		return false, err
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return true, nil
}

// kioskAutostart: Ist der vom MSI angelegte Autostart noch vorhanden?
func kioskAutostart() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue("EdgarKiosk")
	return err == nil
}

// runsInSession: Läuft ein Programm dieses Namens in der Sitzung?
func runsInSession(name string, session uint32) (bool, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		var s uint32
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), name) &&
			windows.ProcessIdToSessionId(e.ProcessID, &s) == nil && s == session {
			return true, nil
		}
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return false, nil
	}
	return false, err
}
