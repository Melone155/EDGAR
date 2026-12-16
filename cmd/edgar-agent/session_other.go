//go:build !windows

package main

import "github.com/Melone155/EDGAR/internal/kioskipc"

// PIN-Anfragen (BitLocker) gibt es nur unter Windows.
func inActiveSession(kioskipc.Peer) bool { return true }
