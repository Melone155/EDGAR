package exec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// params erleichtert den Zugriff auf (bereits vom Server validierte) Parameter.
type params map[string]any

func (p params) str(k string) string {
	s, _ := p[k].(string)
	return s
}
func (p params) boolean(k string) bool { b, _ := p[k].(bool); return b }

// list liefert eine Liste von Texten (Feldart "list").
func (p params) list(k string) []string {
	var out []string
	if l, ok := p[k].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}
func (p params) num(k string, def int) int {
	if f, ok := p[k].(float64); ok {
		return int(f)
	}
	return def
}
func (p params) codes(k string) []int {
	var out []int
	if arr, ok := p[k].([]any); ok {
		for _, x := range arr {
			if s, ok := x.(string); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
					out = append(out, n)
				}
			}
		}
	}
	if len(out) == 0 {
		out = []int{0}
	}
	return out
}

func (ru *run) dispatch(s tasks.Step) stepResult {
	var p params
	if err := json.Unmarshal(s.Params, &p); err != nil {
		return failed(err)
	}
	switch s.Type {
	case "file.download":
		return ru.fileDownload(p)
	case "file.delete":
		return ru.fileDelete(p)
	case "file.copy":
		return ru.fileCopy(p)
	case "var.set":
		ru.setVar(p.str("name"), ru.expand(p.str("value")))
		return ok("")
	case "script.powershell", "script.cmd", "script.shell":
		return ru.script(s.Type, p)
	case "msi.install", "msi.uninstall":
		return ru.msi(s.Type, p)
	case "exe.run":
		return ru.exeRun(p)
	case "apt.install", "apt.remove":
		return ru.apt(s.Type, p)
	case "deb.install":
		return ru.debInstall(p)
	case "updates.scan", "updates.install":
		return ru.updates(s.Type, p)
	case "security.report", "defender.update", "defender.scan", "defender.settings", "bitlocker.enable", "bitlocker.rotate", "bitlocker.suspend", "bitlocker.resume":
		return ru.security(s.Type, p)
	case "registry.set":
		return ru.registrySet(p)
	case "registry.delete":
		return ru.registryDelete(p)
	case "service.control":
		return ru.serviceControl(p)
	case "reboot.request":
		return ru.reboot(p)
	}
	return failedf("Schritttyp %s wird von diesem Agenten nicht unterstützt", s.Type)
}

// ---- Dateien --------------------------------------------------------------------------

// cached stellt eine Repository-Datei im lokalen Zwischenspeicher bereit
// (geprüft gegen SHA-256 und Größe aus dem signierten Manifest).
func (ru *run) cached(sha string) (string, *tasks.FileRef, error) {
	ref, err := ru.fileRef(sha)
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Join(ru.r.Dir, "cache")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	final := filepath.Join(dir, sha)
	if okFile(final, ref) {
		_ = os.Chtimes(final, time.Now(), time.Now())
		return final, ref, nil
	}
	part := final + ".part"
	for attempt := 1; attempt <= 3; attempt++ {
		f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return "", nil, err
		}
		off, _ := f.Seek(0, io.SeekEnd)
		if off > ref.Size {
			f.Close()
			os.Remove(part)
			continue
		}
		err = ru.r.Download(ru.ctx, sha, off, &capWriter{w: f, left: ref.Size - off})
		f.Close()
		if err == nil {
			break
		}
		if ru.ctx.Err() != nil || attempt == 3 {
			return "", nil, fmt.Errorf("Download: %w", err)
		}
		time.Sleep(time.Duration(attempt) * 3 * time.Second)
	}
	if !okFile(part, ref) {
		os.Remove(part)
		return "", nil, errors.New("Prüfsumme oder Größe der geladenen Datei stimmt nicht")
	}
	if err := os.Rename(part, final); err != nil {
		return "", nil, err
	}
	return final, ref, nil
}

func okFile(path string, ref *tasks.FileRef) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return err == nil && n == ref.Size && hex.EncodeToString(h.Sum(nil)) == ref.SHA256
}

type capWriter struct {
	w    io.Writer
	left int64
}

func (c *capWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		return 0, errors.New("Server liefert mehr Daten als angekündigt")
	}
	n, err := c.w.Write(p)
	c.left -= int64(n)
	return n, err
}

func (ru *run) fileDownload(p params) stepResult {
	src, ref, err := ru.cached(p.str("file"))
	if err != nil {
		return failed(err)
	}
	dir := ru.expand(p.str("target"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return failed(err)
	}
	dst := filepath.Join(dir, filepath.Base(ref.Name))
	if _, err := os.Stat(dst); err == nil && !p.boolean("overwrite") {
		return ok("Datei existiert bereits, nicht überschrieben: " + dst)
	}
	if err := copyFile(src, dst); err != nil {
		return failed(err)
	}
	return stepResult{Status: "ok", Message: fmt.Sprintf("%s geladen (%d Bytes, Prüfsumme geprüft)", dst, ref.Size), Data: map[string]any{"pfad": dst}}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".edgar-tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Remove(dst)
	return os.Rename(tmp, dst)
}

func (ru *run) fileDelete(p params) stepResult {
	path := ru.expand(p.str("path"))
	if isDangerousPath(path) {
		return failedf("Löschen von %q verweigert (Systempfad)", path)
	}
	matches := []string{path}
	if strings.ContainsAny(filepath.Base(path), "*?") {
		var err error
		if matches, err = filepath.Glob(path); err != nil {
			return failed(err)
		}
	}
	n := 0
	for _, m := range matches {
		st, err := os.Stat(m)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return failed(err)
		}
		if st.IsDir() {
			if !p.boolean("recursive") {
				return failedf("%s ist ein Ordner (\"Ordner mit Inhalt löschen\" nicht gesetzt)", m)
			}
			err = os.RemoveAll(m)
		} else {
			err = os.Remove(m)
		}
		if err != nil {
			return failed(err)
		}
		n++
	}
	if n == 0 {
		return ok("nichts zu löschen (nicht vorhanden)")
	}
	return ok(fmt.Sprintf("%d Element(e) gelöscht", n))
}

// isDangerousPath verhindert offensichtliche Katastrophen durch Tippfehler
// oder leere Variablen (z. B. "${ORDNER}\*" mit leerem ORDNER).
func isDangerousPath(p string) bool {
	// Einheitlich mit "/" vergleichen (Windows und Unix).
	c := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	c = strings.TrimSuffix(path.Clean(c), "/")
	if c == "" || c == "." || len(c) <= 3 { // "c:/", "/", "c:"
		return true
	}
	for _, bad := range []string{"c:/windows", "c:/program files", "c:/program files (x86)", "c:/users", "c:/programdata",
		"/bin", "/boot", "/etc", "/usr", "/var", "/home", "/system", "/library"} {
		if c == bad || c == bad+"/*" {
			return true
		}
	}
	return false
}
func (ru *run) fileCopy(p params) stepResult {
	src, dst := ru.expand(p.str("source")), ru.expand(p.str("target"))
	if st, err := os.Stat(dst); err == nil && st.IsDir() {
		dst = filepath.Join(dst, filepath.Base(src))
	}
	if _, err := os.Stat(dst); err == nil && !p.boolean("overwrite") {
		return ok("Ziel existiert, nicht überschrieben: " + dst)
	}
	if err := copyFile(src, dst); err != nil {
		return failed(err)
	}
	return ok(src + " → " + dst)
}

// ---- Prozesse -------------------------------------------------------------------------

const maxOutput = 256 << 10

// tailBuffer behält die letzten maxOutput Bytes der Ausgabe.
type tailBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf.Write(p)
	if t.buf.Len() > maxOutput {
		b := t.buf.Bytes()
		keep := append([]byte(nil), b[len(b)-maxOutput:]...)
		t.buf.Reset()
		t.buf.Write(keep)
		t.truncated = true
	}
	return len(p), nil
}

type procResult struct {
	ExitCode int
	Output   string
	TimedOut bool
}

// runProc startet ein Programm mit Zeitlimit und sammelt die Ausgabe.
// rawArgs (nur Windows): unveränderte Befehlszeile hinter dem Programm.
func (ru *run) runProc(path string, args []string, rawArgs string, timeout time.Duration, env []string, user *userCtx) (*procResult, error) {
	ctx, cancel := context.WithTimeout(ru.ctx, timeout)
	defer cancel()
	cmd := osexec.CommandContext(ctx, path, args...)
	if rawArgs != "" {
		setRawCmdLine(cmd, path, rawArgs)
	}
	cmd.Dir = ru.tmp
	cmd.Env = env
	if user != nil {
		applyUser(cmd, user)
	}
	out := &tailBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	prepareCmd(cmd)
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	res := &procResult{Output: decodeOutput(out.buf.Bytes())}
	if out.truncated {
		res.Output = "[… Anfang der Ausgabe gekürzt …]\n" + res.Output
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		return res, fmt.Errorf("Zeitlimit von %v überschritten", timeout)
	}
	if ru.ctx.Err() != nil {
		return res, errCanceled
	}
	var ee *osexec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// finishProc wertet Exit-Code und Ausgabe aus und setzt ggf. Variablen.
func (ru *run) finishProc(p params, res *procResult, err error) stepResult {
	if res != nil && res.Output != "" {
		ru.log(agentproto.JobLogEntry{Kind: "output", Message: res.Output})
	}
	if err != nil {
		return failed(err)
	}
	ru.setVar(p.str("exitCodeVar"), strconv.Itoa(res.ExitCode))
	ru.setVar(p.str("outputVar"), strings.TrimSpace(res.Output))
	data := map[string]any{"exitCode": res.ExitCode}
	for _, c := range p.codes("successCodes") {
		if c == res.ExitCode {
			return stepResult{Status: "ok", Message: fmt.Sprintf("Exit-Code %d", res.ExitCode), Data: data}
		}
	}
	return stepResult{Status: "failed", Message: fmt.Sprintf("Exit-Code %d (erwartet: %v)", res.ExitCode, p.codes("successCodes")), Data: data}
}

func timeout(p params, def int) time.Duration {
	n := p.num("timeoutSec", def)
	if n <= 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

// writeScript legt ein Skript im Arbeitsordner ab (bei Benutzerkontext in
// dessen Ordner, den der Benutzer lesen, aber nicht ändern kann).
func (ru *run) writeScript(name string, content []byte, user *userCtx) (string, error) {
	dir := ru.tmp
	if user != nil {
		dir = user.dir
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return path, err
	}
	return path, ownFile(path, user) // Benutzer muss sein Skript lesen können
}

// userFor liefert den Benutzerkontext, wenn der Schritt "als Benutzer" läuft.
func (ru *run) userFor(p params) (*userCtx, error) {
	if p.str("runAs") != "user" {
		return nil, nil
	}
	u, err := ru.newUserCtx()
	if err == nil {
		ru.log(agentproto.JobLogEntry{Kind: "info", Message: "Ausführung als angemeldeter Benutzer " + u.name})
	}
	return u, err
}

// envFor: Umgebung des Systems bzw. des Benutzers, jeweils mit EDGAR_VAR_*.
func (ru *run) envFor(user *userCtx) []string {
	if user == nil {
		return ru.env()
	}
	env := append([]string(nil), user.env...)
	for k, v := range ru.vars {
		env = append(env, "EDGAR_VAR_"+k+"="+v)
	}
	return env
}
