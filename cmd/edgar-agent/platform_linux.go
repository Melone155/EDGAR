//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"runtime"
	"strings"
	"syscall"

	"github.com/Melone155/EDGAR/internal/agent/config"
	"github.com/Melone155/EDGAR/internal/agent/inventory"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/version"
)

const (
	systemdUnit    = "edgar-agent.service"
	unitPathPkg    = "/lib/systemd/system/" + systemdUnit // vom .deb-Paket
	unitPathManual = "/etc/systemd/system/" + systemdUnit // "service install" ohne Paket
	// pendingFile: vorbereitete Registrierung (Gegenstück zu den MSI-Eigenschaften
	// BOOTSTRAP/ENROLLTOKEN). Nur root darf sie lesen.
	pendingFile = "/etc/edgar-agent/enroll.json"
)

func dataDir() string { return "/var/lib/edgar-agent" }

func isService() bool     { return false } // systemd startet "edgar-agent daemon"
func runAsService() error { return nil }

func requireAdmin() error {
	if os.Geteuid() != 0 {
		return errors.New("bitte als root ausführen (sudo)")
	}
	return nil
}

func serviceStatus() string {
	out, err := osexec.Command("systemctl", "is-active", systemdUnit).Output()
	s := strings.TrimSpace(string(out))
	switch {
	case s == "active":
		return "läuft"
	case s != "":
		return s
	case err != nil:
		return "unbekannt (" + err.Error() + ")"
	}
	return "unbekannt"
}

// unitFile ist die systemd-Unit (identisch mit der im .deb-Paket).
func unitFile(exe string) string {
	return `[Unit]
Description=EDGAR Agent (Verwaltung, Inventar, Softwareverteilung)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=` + exe + ` daemon
Restart=always
RestartSec=30
# Selbstupdate ersetzt die Datei und startet den Dienst neu
KillMode=process
TimeoutStopSec=60
Nice=5

[Install]
WantedBy=multi-user.target
`
}

func cmdService(action string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	switch action {
	case "install":
		if _, err := os.Stat(unitPathPkg); err != nil { // Paket bringt die Unit sonst selbst mit
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if err := os.WriteFile(unitPathManual, []byte(unitFile(exe)), 0o644); err != nil {
				return err
			}
		}
		if err := systemctl("daemon-reload"); err != nil {
			return err
		}
		if err := systemctl("enable", "--now", systemdUnit); err != nil {
			return err
		}
		fmt.Println("Dienst eingerichtet und gestartet:", systemdUnit)
	case "uninstall":
		_ = systemctl("disable", "--now", systemdUnit)
		_ = os.Remove(unitPathManual)
		_ = systemctl("daemon-reload")
		fmt.Println("Dienst entfernt")
	default:
		return fmt.Errorf("unbekannte Aktion %q (install|uninstall)", action)
	}
	return nil
}

func systemctl(args ...string) error {
	out, err := osexec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func deviceInfo() agentproto.DeviceInfo {
	host, _ := os.Hostname()
	d := agentproto.DeviceInfo{Hostname: host, OSFamily: "linux", OSName: "Linux", Arch: runtime.GOARCH, AgentVersion: version.Version}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		r := inventory.ParseOSRelease(string(b))
		if r["PRETTY_NAME"] != "" {
			d.OSName = r["PRETTY_NAME"]
		}
		d.OSVersion = r["VERSION_ID"]
	}
	if b, err := os.ReadFile("/etc/machine-id"); err == nil {
		s := sha256.Sum256([]byte("edgar-machine:" + strings.TrimSpace(string(b))))
		d.MachineID = hex.EncodeToString(s[:])
	}
	return d
}

type pendingData struct {
	Bootstrap string `json:"bootstrap"` // Base64 der bootstrap.json (wie BOOTSTRAP beim MSI)
	Token     string `json:"token"`
}

// pendingEnrollment liest die vorbereitete Registrierung. Die Datei muss
// root gehören und darf für niemand anderen lesbar sein (Token!).
func pendingEnrollment() (*config.Bootstrap, string, error) {
	fi, err := os.Stat(pendingFile)
	if err != nil {
		return nil, "", errNoPending
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || fi.Mode().Perm()&0o077 != 0 {
		return nil, "", fmt.Errorf("%s muss root gehören und die Rechte 0600 haben", pendingFile)
	}
	b, err := os.ReadFile(pendingFile)
	if err != nil {
		return nil, "", errNoPending
	}
	var p pendingData
	if err := json.Unmarshal(b, &p); err != nil || strings.TrimSpace(p.Bootstrap) == "" || strings.TrimSpace(p.Token) == "" {
		return nil, "", errNoPending
	}
	boot, err := decodeBootstrap(p.Bootstrap)
	if err != nil {
		return nil, "", err
	}
	return boot, strings.TrimSpace(p.Token), nil
}

// clearPendingToken entfernt die Datei nach erfolgreicher Registrierung.
func clearPendingToken() { _ = os.Remove(pendingFile) }

// afterEnroll startet den Dienst neu, falls das Paket ihn schon eingerichtet hat
// (er wartet sonst bis zu 5 Minuten auf den nächsten Versuch).
func afterEnroll() {
	if _, err := os.Stat(unitPathPkg); err == nil {
		if err := systemctl("restart", systemdUnit); err == nil {
			fmt.Println("Dienst neu gestartet.")
		}
	}
}
