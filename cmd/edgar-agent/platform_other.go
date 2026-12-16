//go:build darwin

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"strings"

	"github.com/Melone155/EDGAR/internal/agent/config"
	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/version"
)

// macOS: zurückgestellt (ohne Apple Developer ID keine signierten Pakete).
// Der Agent ist lauffähig, Dienst (launchd) und Inventar folgen später.

func dataDir() string { return "/Library/Application Support/EDGAR/Agent" }

func isService() bool       { return false }
func runAsService() error   { return nil }
func serviceStatus() string { return "unbekannt" }

func requireAdmin() error {
	if os.Geteuid() != 0 {
		return errors.New("bitte als root ausführen (sudo)")
	}
	return nil
}

func cmdService(string) error {
	return errors.New("Dienst-Einrichtung für " + runtime.GOOS + " wird noch nicht unterstützt (launchd)")
}

func deviceInfo() agentproto.DeviceInfo {
	host, _ := os.Hostname()
	d := agentproto.DeviceInfo{Hostname: host, OSFamily: runtime.GOOS, OSName: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: version.Version}
	if b, err := os.ReadFile("/etc/machine-id"); err == nil {
		s := sha256.Sum256([]byte("edgar-machine:" + strings.TrimSpace(string(b))))
		d.MachineID = hex.EncodeToString(s[:])
	}
	return d
}

func pendingEnrollment() (*config.Bootstrap, string, error) { return nil, "", errNoPending }
func clearPendingToken()                                    {}

func afterEnroll() {}
