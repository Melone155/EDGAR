package main

import (
	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/kioskipc"
)

// inActiveSession: Läuft die Kiosk-App in der Sitzung, die gerade am Bildschirm
// (sonst: per Remotedesktop) aktiv ist?
func inActiveSession(p kioskipc.Peer) bool {
	id, err := agentexec.ActiveSession()
	return err == nil && p.Session == int(id)
}
