//go:build !windows && !linux

package inventory

import (
	"context"
	"os"
	"runtime"
)

// collect: macOS-Inventar ist zurückgestellt. Bis dahin nur Grunddaten,
// damit der Agent dort lauffähig ist.
func collect(ctx context.Context, inv *Inventory) {
	inv.Computer.Hostname, _ = os.Hostname()
	inv.OS.Name = runtime.GOOS
	inv.OS.Architecture = runtime.GOARCH
	inv.Errors = append(inv.Errors, "vollständiges Inventar für "+runtime.GOOS+" folgt später")
}
