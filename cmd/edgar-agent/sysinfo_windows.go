//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/version"
)

// deviceInfo liefert die Grunddaten für Registrierung und Verbindung.
func deviceInfo() agentproto.DeviceInfo {
	host, _ := os.Hostname()
	d := agentproto.DeviceInfo{Hostname: host, OSFamily: "windows", Arch: runtime.GOARCH, AgentVersion: version.Version}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		name, _, _ := k.GetStringValue("ProductName")
		build, _, _ := k.GetStringValue("CurrentBuildNumber")
		ubr, _, _ := k.GetIntegerValue("UBR")
		disp, _, _ := k.GetStringValue("DisplayVersion")
		k.Close()
		// Windows 11 meldet in ProductName weiterhin "Windows 10" – an der Build-Nummer erkennen.
		if strings.HasPrefix(name, "Windows 10") && build >= "22000" && len(build) == 5 {
			name = strings.Replace(name, "Windows 10", "Windows 11", 1)
		}
		d.OSName = strings.TrimSpace(name + " " + disp)
		d.OSVersion = fmt.Sprintf("10.0.%s.%d", build, ubr)
	}
	// MachineGuid: stabil pro Windows-Installation; nur als Hash übertragen.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if g, _, err := k.GetStringValue("MachineGuid"); err == nil && g != "" {
			s := sha256.Sum256([]byte("edgar-machine:" + strings.ToLower(g)))
			d.MachineID = hex.EncodeToString(s[:])
		}
		k.Close()
	}
	return d
}
