//go:build windows

package update

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/Melone155/EDGAR/internal/release"
)

// installPlatform startet msiexec abgekoppelt. Das MSI stoppt den Dienst
// (und damit diesen Prozess), ersetzt die Dateien und startet den Dienst
// neu. Die Installation läuft im Windows-Installer-Dienst weiter, auch
// wenn dieser Prozess beendet wird; schlägt sie fehl, rollt Windows
// Installer selbst zurück.
func installPlatform(path string, m *release.Manifest) error {
	if m.Format != "msi" || !strings.EqualFold(filepath.Ext(path), ".msi") {
		return errors.New("unter Windows werden nur MSI-Pakete installiert")
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	logPath := filepath.Join(filepath.Dir(path), "update-"+m.Version+".log")
	cmd := exec.Command(filepath.Join(sysDir, "msiexec.exe"), "/i", path, "/qn", "/norestart", "/l*v", logPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
