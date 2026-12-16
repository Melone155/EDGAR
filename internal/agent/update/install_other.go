//go:build darwin

package update

import (
	"errors"
	"runtime"

	"github.com/Melone155/EDGAR/internal/release"
)

// installPlatform: macOS-Pakete sind zurückgestellt (ohne Apple Developer ID).
func installPlatform(path string, m *release.Manifest) error {
	return errors.New("Selbstupdate für " + runtime.GOOS + " ist zurückgestellt")
}
