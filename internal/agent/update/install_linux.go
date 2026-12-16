//go:build linux

package update

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Melone155/EDGAR/internal/release"
)

// installPlatform installiert das .deb abgekoppelt vom Agenten: über
// systemd-run in einer eigenen, kurzlebigen Unit. Das Paket ersetzt die
// Datei und startet den Dienst neu (postinst) – das darf den laufenden
// Installer nicht mitbeenden. Ohne systemd-run (z. B. Container) wird ein
// eigener Prozess in neuer Sitzung gestartet.
func installPlatform(path string, m *release.Manifest) error {
	if m.Format != "deb" || !strings.EqualFold(filepath.Ext(path), ".deb") {
		return errors.New("unter Linux werden nur .deb-Pakete installiert")
	}
	// apt liest die Datei als Benutzer _apt
	_ = os.Chmod(filepath.Dir(path), 0o755)
	_ = os.Chmod(path, 0o644)
	logPath := filepath.Join(filepath.Dir(path), "update-"+m.Version+".log")
	sh := "DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=600 " +
		shellQuote(path) + " >" + shellQuote(logPath) + " 2>&1"
	if p, err := exec.LookPath("systemd-run"); err == nil {
		cmd := exec.Command(p, "--unit=edgar-agent-update-"+sanitize(m.Version), "--collect", "--quiet", "/bin/sh", "-c", sh)
		if out, err := cmd.CombinedOutput(); err != nil {
			return errors.New("systemd-run: " + strings.TrimSpace(string(out)))
		}
		return nil
	}
	cmd := exec.Command("/bin/sh", "-c", sh)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func sanitize(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
