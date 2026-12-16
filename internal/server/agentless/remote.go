package agentless

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Root-Modus auf dem Zielsystem (siehe inventory.RemoteScript).
const (
	rootDirect = "root" // angemeldet als root
	rootSudo   = "sudo" // sudo -n (NOPASSWD)
	rootNone   = "none" // Stufe "Nur Inventar": keine Root-Rechte
)

// q setzt einen Text für die POSIX-Shell in einfache Anführungszeichen.
func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// remote bündelt die Befehle auf einem Zielsystem.
type remote struct {
	r    Runner
	mode string
}

var errNoRoot = errors.New("Stufe „Nur Inventar“: keine Root-Rechte auf dem Zielsystem")

// asRoot führt cmd (Shell-Text) mit Root-Rechten aus.
func (m *remote) asRoot(cmd string) (string, error) {
	switch m.mode {
	case rootDirect:
		return "sh -c " + q(cmd), nil
	case rootSudo:
		return "sudo -n -- sh -c " + q(cmd), nil
	}
	return "", errNoRoot
}

// timed begrenzt die Laufzeit auf dem Zielsystem (coreutils "timeout"),
// damit nach Abbruch oder Zeitüberschreitung nichts weiterläuft.
func timed(d time.Duration, cmd string) string {
	sec := int(d / time.Second)
	if sec < 1 {
		sec = 1
	}
	return "timeout -k 10 " + strconv.Itoa(sec) + " sh -c " + q(cmd)
}

// envPrefix: "env A='x' B='y' " mit sortierten Namen (gültige Namen vorausgesetzt).
func envPrefix(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("env")
	for _, k := range keys {
		b.WriteString(" " + k + "=" + q(env[k]))
	}
	return b.String() + " "
}

const maxOutput = 256 << 10

// tail behält die letzten n Bytes.
type tail struct {
	buf       bytes.Buffer
	n         int
	truncated bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf.Write(p)
	if t.buf.Len() > t.n {
		b := t.buf.Bytes()
		keep := append([]byte(nil), b[len(b)-t.n:]...)
		t.buf.Reset()
		t.buf.Write(keep)
		t.truncated = true
	}
	return len(p), nil
}

func (t *tail) String() string {
	if t.truncated {
		return "[… Anfang der Ausgabe gekürzt …]\n" + t.buf.String()
	}
	return t.buf.String()
}

// run führt cmd aus und liefert Ausgabe (gekürzt auf limit) und Exit-Code.
func (m *remote) run(ctx context.Context, cmd string, stdin io.Reader, limit int) (string, int, error) {
	if limit <= 0 {
		limit = maxOutput
	}
	out := &tail{n: limit}
	code, err := m.r.Run(ctx, cmd, stdin, out)
	return out.String(), code, err
}

// root führt cmd mit Root-Rechten und Zeitlimit aus.
func (m *remote) root(ctx context.Context, cmd string, timeout time.Duration) (string, int, error) {
	full, err := m.asRoot(timed(timeout, cmd))
	if err != nil {
		return "", -1, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()
	return m.run(cctx, full, nil, 0)
}

// upload schreibt r nach path (als Anmeldebenutzer) und prüft die Prüfsumme.
func (m *remote) upload(ctx context.Context, path string, r io.Reader, sha string) error {
	out, code, err := m.run(ctx, "umask 077 && cat > "+q(path)+" && sha256sum "+q(path), r, 4096)
	if err != nil {
		return fmt.Errorf("Übertragung: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("Übertragung nach %s fehlgeschlagen: %s", path, strings.TrimSpace(out))
	}
	if f := strings.Fields(out); len(f) == 0 || f[0] != sha {
		return errors.New("Prüfsumme der übertragenen Datei stimmt nicht")
	}
	return nil
}

// uploadBytes schreibt kleine Inhalte (z. B. Skripte) nach path.
func (m *remote) uploadBytes(ctx context.Context, path string, b []byte) error {
	sum := sha256.Sum256(b)
	return m.upload(ctx, path, bytes.NewReader(b), hex.EncodeToString(sum[:]))
}

// workDir legt einen Arbeitsordner an (nur für den Anmeldebenutzer lesbar).
func (m *remote) workDir(ctx context.Context) (string, error) {
	out, code, err := m.run(ctx, "mktemp -d /tmp/edgar.XXXXXXXX", nil, 4096)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(out)
	if code != 0 || !strings.HasPrefix(dir, "/tmp/edgar.") || strings.ContainsAny(dir, " '\"\n") {
		return "", fmt.Errorf("Arbeitsordner nicht anlegbar: %s", dir)
	}
	return dir, nil
}

// removeDir entfernt den Arbeitsordner (mit Root, falls Root-Schritte darin Dateien angelegt haben).
func (m *remote) removeDir(dir string) {
	if !strings.HasPrefix(dir, "/tmp/edgar.") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := "rm -rf -- " + q(dir)
	if full, err := m.asRoot(cmd); err == nil {
		cmd = full
	}
	_, _, _ = m.run(ctx, cmd, nil, 4096)
}
