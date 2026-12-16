package agentless

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// localRunner führt die Befehle mit der lokalen Shell aus, so wie sshd sie
// an die Login-Shell des Zielbenutzers übergibt. Damit prüfen die Tests die
// erzeugten Shell-Befehle (Anführungszeichen, Zeitlimit, Schritte) echt.
type localRunner struct{}

func (localRunner) Run(ctx context.Context, cmd string, stdin io.Reader, out io.Writer) (int, error) {
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.Stdin, c.Stdout, c.Stderr = stdin, out, out
	err := c.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

func needShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("braucht eine POSIX-Shell (läuft in der CI unter Linux)")
	}
	for _, p := range []string{"sh", "timeout", "find", "mktemp", "sha256sum"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(p + " fehlt")
		}
	}
}

func TestShellQuotingRoundTrip(t *testing.T) {
	needShell(t)
	m := &remote{r: localRunner{}, mode: rootDirect}
	for _, s := range []string{"einfach", "mit leer zeichen", `it's "quoted" \ $HOME $(id) ; rm -rf /`, "zeile1\nzeile2", "ümlaut ß"} {
		out, code, err := m.root(context.Background(), "printf '%s' "+q(s), time.Minute)
		if err != nil || code != 0 || out != s {
			t.Errorf("%q -> %q (%d, %v)", s, out, code, err)
		}
	}
	out, code, _ := m.root(context.Background(), "env | grep '^EDGAR_VAR_X='; "+envPrefix(map[string]string{"EDGAR_VAR_X": "a 'b' c"})+"sh -c 'printf %s \"$EDGAR_VAR_X\"'", time.Minute)
	if code != 0 || out != "a 'b' c" {
		t.Errorf("env: %q", out)
	}
	// Zeitlimit auf dem Zielsystem
	start := time.Now()
	_, code, _ = m.root(context.Background(), "sleep 30", 1*time.Second)
	if code != 124 || time.Since(start) > 15*time.Second {
		t.Errorf("Zeitlimit: Exit-Code %d nach %v", code, time.Since(start))
	}
}

func TestExecutorLocalShell(t *testing.T) {
	needShell(t)
	e := setup(t)
	ctx := e.ctx
	e.svc.dial = func(context.Context, Endpoint, ssh.Signer, ssh.PublicKey, *ssh.PublicKey) (Runner, func(), error) {
		return localRunner{}, func() {}, nil
	}
	tg, err := e.svc.Create(ctx, e.admin, Input{Name: "lokal", Address: "127.0.0.1", Username: "root", Level: "manage"})
	if err != nil {
		t.Fatal(err)
	}
	hk := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e.server.hostKey.PublicKey())))
	if _, err := e.svc.pool.Exec(ctx, "UPDATE ssh_target SET host_key=$2, inventory_at=now(), scan_at=now(), inventory_requested=false, scan_requested=false WHERE device_id::text=$1", tg.DeviceID, hk); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	for _, n := range []string{"a.log", "b.log", "c.txt"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644)
	}
	f, err := e.repo.Upload(ctx, e.admin, "werkzeug mit leerzeichen.txt", "Linux", "", strings.NewReader("inhalt\n"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "ziel")
	steps := []tasks.Step{
		{ID: "s1", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "printf 'Hallo %s' \"$EDGAR_VAR_GRUSS\"", "outputVar": "AUSGABE"})},
		{ID: "s2", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "var.equals", "arg": "AUSGABE=Hallo Moin 'x'"}),
			Then: []tasks.Step{{ID: "s2a", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "OK", "value": "ja"})}},
			Else: []tasks.Step{{ID: "s2b", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "echo falscher Zweig; exit 3"})}}},
		{ID: "s3", Type: "file.download", Enabled: true, Params: pj(map[string]any{"file": f.SHA256, "target": target, "overwrite": true})},
		{ID: "s4", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "file.exists", "arg": filepath.Join(target, "werkzeug mit leerzeichen.txt")}),
			Else: []tasks.Step{{ID: "s4b", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "exit 4"})}}},
		{ID: "s5", Type: "file.copy", Enabled: true, Params: pj(map[string]any{"source": filepath.Join(dir, "c.txt"), "target": target, "overwrite": false})},
		{ID: "s6", Type: "file.delete", Enabled: true, Params: pj(map[string]any{"path": filepath.Join(dir, "*.log")})},
		{ID: "s7", Type: "exe.run", Enabled: true, Params: pj(map[string]any{"path": "/bin/echo", "args": `eins "zwei drei" ${GRUSS}`, "exitCodeVar": "RC"})},
		{ID: "s8", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "freespace.gte", "arg": "0"}),
			Else: []tasks.Step{{ID: "s8b", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "exit 8"})}}},
		{ID: "s9", Type: "script.shell", Enabled: true, IgnoreError: true, Params: pj(map[string]any{"script": "sleep 30", "timeoutSec": 1})},
	}
	task, err := e.tasks.Create(ctx, e.admin, taskstore.Meta{Name: "Lokal", Platforms: []tasks.Platform{tasks.Linux}}, steps)
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := e.tasks.Versions(ctx, task.ID)
	_ = e.tasks.ToTest(ctx, e.admin, vs[0].ID)
	if err := e.tasks.Release(ctx, e.admin, vs[0].ID); err != nil {
		t.Fatal(err)
	}
	res, err := e.jobs.Create(ctx, e.admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: []string{tg.DeviceID}, Params: map[string]string{"GRUSS": "Moin 'x'"}})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Tick(ctx)
	info, logs, _, _ := e.jobs.Execution(ctx, res.Executions[0])
	var all []string
	for _, l := range logs {
		all = append(all, l.Kind+":"+l.Status+":"+l.Message)
	}
	joined := strings.Join(all, "\n")
	if info.Status != "succeeded" {
		t.Fatalf("Status %s: %s\n%s", info.Status, info.Message, joined)
	}
	for _, want := range []string{"OK gesetzt", "eins zwei drei Moin x", "RC gesetzt", "2 Element(e) gelöscht", "ignored:Exit-Code 124"} {
		if !strings.Contains(joined, want) {
			t.Errorf("Protokoll ohne %q:\n%s", want, joined)
		}
	}
	if b, err := os.ReadFile(filepath.Join(target, "werkzeug mit leerzeichen.txt")); err != nil || string(b) != "inhalt\n" {
		t.Errorf("Datei: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(target, "c.txt")); err != nil {
		t.Errorf("Kopie fehlt: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.log")); len(m) != 0 {
		t.Errorf("nicht gelöscht: %v", m)
	}
	if m, _ := filepath.Glob("/tmp/edgar.*"); len(m) > 0 {
		for _, d := range m {
			if fi, err := os.Stat(d); err == nil && time.Since(fi.ModTime()) < time.Minute {
				t.Errorf("Arbeitsordner nicht entfernt: %s", d)
			}
		}
	}
}
