//go:build darwin

package exec

import (
	"errors"
	osexec "os/exec"
	"runtime"
)

// macOS ist zurückgestellt (ohne Apple Developer ID keine signierten Pakete).

func osName() string                            { return "darwin" }
func archName() string                          { return runtime.GOARCH }
func prepareCmd(*osexec.Cmd)                    {}
func setRawCmdLine(*osexec.Cmd, string, string) {}
func decodeOutput(b []byte) string              { return string(b) }

func (ru *run) apt(string, params) stepResult { return failedf("apt gibt es nur unter Linux") }
func (ru *run) debInstall(params) stepResult  { return failedf(".deb-Pakete gibt es nur unter Linux") }
func (ru *run) serviceControl(params) stepResult {
	return failedf("Dienststeuerung für macOS ist zurückgestellt")
}

func softwareInstalled(string) (bool, error) {
	return false, errors.New("Software-Abfrage für macOS ist zurückgestellt")
}
