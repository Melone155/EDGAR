//go:build !windows

package exec

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Linux/macOS gemeinsam: Shell, Programme, Dateien, Neustart. Paketverwaltung,
// Dienste und Software-Abfrage stehen in steps_linux.go bzw. steps_darwin.go.

func (ru *run) script(kind string, p params) stepResult {
	if kind != "script.shell" {
		return failedf("%s ist auf %s nicht verfügbar", kind, runtime.GOOS)
	}
	user, err := ru.userFor(p)
	if err != nil {
		return failed(err)
	}
	defer user.Close()
	path, err := ru.writeScript("step.sh", []byte(p.str("script")), user)
	if err != nil {
		return failed(err)
	}
	interp := p.str("interpreter")
	if interp == "" {
		interp = "/bin/sh"
	}
	res, err := ru.runProc(interp, []string{path}, "", timeout(p, 600), ru.envFor(user), user)
	return ru.finishProc(p, res, err)
}

func (ru *run) msi(string, params) stepResult { return failedf("MSI gibt es nur unter Windows") }

func (ru *run) exeRun(p params) stepResult {
	user, err := ru.userFor(p)
	if err != nil {
		return failed(err)
	}
	defer user.Close()
	path := ru.expand(p.str("path"))
	if sha := p.str("file"); sha != "" {
		src, ref, err := ru.cached(sha)
		if err != nil {
			return failed(err)
		}
		dir := ru.tmp
		if user != nil {
			dir = user.dir
		}
		path = filepath.Join(dir, filepath.Base(ref.Name))
		if err := copyFile(src, path); err != nil {
			return failed(err)
		}
		_ = unix.Chmod(path, 0o700)
		if err := ownFile(path, user); err != nil {
			return failed(err)
		}
	}
	// Parameter: einfache Trennung an Leerzeichen (für komplexe Fälle Shell-Schritt nutzen)
	args := splitArgs(ru.expand(p.str("args")))
	res, err := ru.runProc(path, args, "", timeout(p, 3600), ru.envFor(user), user)
	return ru.finishProc(p, res, err)
}

func splitArgs(s string) []string {
	var out []string
	cur, quote := "", rune(0)
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote = r
		case quote == 0 && r == ' ':
			if cur != "" {
				out, cur = append(out, cur), ""
			}
		default:
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func (ru *run) registrySet(params) stepResult { return failedf("Registry gibt es nur unter Windows") }
func (ru *run) registryDelete(params) stepResult {
	return failedf("Registry gibt es nur unter Windows")
}

func (ru *run) reboot(p params) stepResult {
	min := (p.num("delaySec", 300) + 59) / 60
	res, err := ru.runProc("/sbin/shutdown", []string{"-r", "+" + strconv.Itoa(min), p.str("message")}, "", time.Minute, ru.env(), nil)
	if err != nil {
		return failed(err)
	}
	if res.ExitCode != 0 {
		return failedf("shutdown: Exit-Code %d", res.ExitCode)
	}
	return ok(fmt.Sprintf("Neustart in %d Minute(n) geplant", min))
}

func registryExists(string) (bool, error) {
	return false, errors.New("Registry gibt es nur unter Windows")
}

func freeSystemGB() (float64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err != nil {
		return 0, err
	}
	return float64(st.Bavail) * float64(st.Bsize) / 1e9, nil
}
