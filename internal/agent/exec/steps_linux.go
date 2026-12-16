//go:build linux

package exec

import (
	"context"
	"fmt"
	"os"
	osexec "os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func osName() string   { return "linux" }
func archName() string { return runtime.GOARCH }

// prepareCmd: eigene Prozessgruppe, damit bei Zeitüberschreitung oder Abbruch
// auch Kindprozesse beendet werden.
func prepareCmd(cmd *osexec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func setRawCmdLine(*osexec.Cmd, string, string) {}
func decodeOutput(b []byte) string              { return string(b) }

// Paket- und Dienstnamen werden als einzelne Argumente übergeben (keine
// Shell). Die Prüfung verhindert zusätzlich, dass ein Name als Option
// ("-o …", "--…") gelesen wird.
var (
	pkgRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]*(:[a-z0-9]+)?(=[A-Za-z0-9.+~:\-]+)?$`)
	serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@\-]*$`)
)

// aptEnv: nicht interaktiv, Konfigurationsdateien bleiben bei Konflikten erhalten.
func (ru *run) aptEnv() []string {
	return append(ru.env(), "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=a", "LC_ALL=C")
}

var aptOpts = []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=600"}

func (ru *run) apt(kind string, p params) stepResult {
	pkgs := p.list("packages")
	if len(pkgs) == 0 {
		return failedf("keine Pakete angegeben")
	}
	for _, pk := range pkgs {
		if !pkgRE.MatchString(pk) {
			return failedf("ungültiger Paketname %q", pk)
		}
	}
	to := timeout(p, 3600)
	if kind == "apt.install" && p.boolean("update") {
		res, err := ru.runProc("apt-get", []string{"update", "-q", "-o", "DPkg::Lock::Timeout=600"}, "", 10*time.Minute, ru.aptEnv(), nil)
		if err != nil || res.ExitCode != 0 {
			ru.logOutput(res)
			return failedf("apt-get update fehlgeschlagen (%v)", errOrCode(err, res))
		}
	}
	args := append([]string{}, aptOpts...)
	switch {
	case kind == "apt.install":
		args = append([]string{"install", "--no-install-recommends"}, args...)
	case p.boolean("purge"):
		args = append([]string{"purge"}, args...)
	default:
		args = append([]string{"remove"}, args...)
	}
	args = append(args, "--")
	args = append(args, pkgs...)
	res, err := ru.runProc("apt-get", args, "", to, ru.aptEnv(), nil)
	ru.logOutput(res)
	if err != nil {
		return failed(err)
	}
	if res.ExitCode != 0 {
		return stepResult{Status: "failed", Message: fmt.Sprintf("apt-get Exit-Code %d", res.ExitCode), Data: map[string]any{"exitCode": res.ExitCode}}
	}
	verb := "installiert"
	if kind == "apt.remove" {
		verb = "entfernt"
	}
	return ok(fmt.Sprintf("%s: %s", verb, strings.Join(pkgs, ", ")))
}

// debInstall installiert eine .deb-Datei aus dem Repository; apt löst
// Abhängigkeiten aus den konfigurierten Quellen auf.
func (ru *run) debInstall(p params) stepResult {
	src, ref, err := ru.cached(p.str("file"))
	if err != nil {
		return failed(err)
	}
	if !strings.HasSuffix(strings.ToLower(ref.Name), ".deb") {
		return failedf("%s ist keine .deb-Datei", ref.Name)
	}
	// apt liest die Datei als Benutzer _apt -> Kopie in einem für alle lesbaren Ordner
	dir, err := os.MkdirTemp("", "edgar-deb-")
	if err != nil {
		return failed(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o755)
	path := dir + "/paket.deb"
	if err := copyFile(src, path); err != nil {
		return failed(err)
	}
	_ = os.Chmod(path, 0o644)
	args := append([]string{"install"}, aptOpts...)
	args = append(args, path)
	res, err := ru.runProc("apt-get", args, "", timeout(p, 3600), ru.aptEnv(), nil)
	ru.logOutput(res)
	if err != nil {
		return failed(err)
	}
	if res.ExitCode != 0 {
		return stepResult{Status: "failed", Message: fmt.Sprintf("apt-get Exit-Code %d", res.ExitCode), Data: map[string]any{"exitCode": res.ExitCode}}
	}
	return ok(ref.Name + " installiert")
}

func (ru *run) logOutput(res *procResult) {
	if res != nil && strings.TrimSpace(res.Output) != "" {
		ru.log(logEntry("output", res.Output))
	}
}

func errOrCode(err error, res *procResult) string {
	if err != nil {
		return err.Error()
	}
	if res != nil {
		return fmt.Sprintf("Exit-Code %d", res.ExitCode)
	}
	return "unbekannt"
}

func (ru *run) serviceControl(p params) stepResult {
	name := ru.expand(p.str("name"))
	if !serviceRE.MatchString(name) {
		return failedf("ungültiger Dienstname %q", name)
	}
	if !strings.Contains(name, ".") {
		name += ".service"
	}
	sc := func(args ...string) error {
		res, err := ru.runProc("systemctl", append(args, "--", name), "", 5*time.Minute, ru.env(), nil)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("systemctl %s: %s", args[0], strings.TrimSpace(res.Output))
		}
		return nil
	}
	var done []string
	switch p.str("startType") {
	case "auto":
		if err := sc("enable"); err != nil {
			return failed(err)
		}
		done = append(done, "Starttyp automatisch")
	case "manual":
		if err := sc("disable"); err != nil {
			return failed(err)
		}
		done = append(done, "Starttyp manuell")
	case "disabled":
		_ = sc("disable")
		if err := sc("mask"); err != nil {
			return failed(err)
		}
		done = append(done, "deaktiviert (maskiert)")
	}
	if a := p.str("action"); a == "start" || a == "stop" || a == "restart" {
		if err := sc(a); err != nil {
			return failed(err)
		}
		done = append(done, map[string]string{"start": "gestartet", "stop": "beendet", "restart": "neu gestartet"}[a])
	}
	if len(done) == 0 {
		return ok("keine Änderung")
	}
	return ok(name + ": " + strings.Join(done, ", "))
}

// softwareInstalled prüft über dpkg, ob ein Paket installiert ist.
func softwareInstalled(name string) (bool, error) {
	name = strings.TrimSpace(name)
	if !pkgRE.MatchString(name) {
		return false, fmt.Errorf("ungültiger Paketname %q", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := osexec.CommandContext(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}", "--", name).Output()
	if err != nil {
		return false, nil // dpkg-query meldet Fehler, wenn das Paket unbekannt ist
	}
	return strings.HasPrefix(strings.TrimSpace(string(out)), "ii"), nil
}
