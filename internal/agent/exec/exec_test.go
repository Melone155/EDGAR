package exec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/tasks"
)

type harness struct {
	r     *Runner
	priv  ed25519.PrivateKey
	files map[string][]byte
	mu    sync.Mutex
	sent  []agentproto.Envelope
}

func newHarness(t *testing.T) *harness {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &harness{priv: priv, files: map[string][]byte{}}
	h.r = &Runner{
		Dir:      t.TempDir(),
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		DeviceID: func() string { return "dev-1" },
		JobKey:   func() ed25519.PublicKey { return pub },
		Download: func(ctx context.Context, sha string, off int64, w interface{ Write([]byte) (int, error) }) error {
			h.mu.Lock()
			b := h.files[sha]
			h.mu.Unlock()
			_, err := w.Write(b[off:])
			return err
		},
		Send: func(e agentproto.Envelope) bool { h.mu.Lock(); h.sent = append(h.sent, e); h.mu.Unlock(); return true },
	}
	return h
}

func (h *harness) addFile(name string, content []byte) tasks.FileRef {
	s := sha256.Sum256(content)
	sha := hex.EncodeToString(s[:])
	h.files[sha] = content
	return tasks.FileRef{SHA256: sha, Name: name, Size: int64(len(content))}
}

func pj(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }

func (h *harness) offer(t *testing.T, id, device string, steps []tasks.Step, files []tasks.FileRef, expires time.Time) agentproto.JobOffer {
	m := &tasks.Manifest{ExecutionID: id, DeviceID: device, TaskName: "Test", Version: 1, Stage: "released", Steps: steps, Files: files,
		Params: map[string]string{"START": "1"}, Created: time.Now(), Expires: expires}
	s, err := tasks.SignManifest(m, h.priv)
	if err != nil {
		t.Fatal(err)
	}
	return agentproto.JobOffer{ExecutionID: id, Payload: s.Payload, Signature: s.Signature}
}

// collect wertet die gesendeten Nachrichten aus.
func (h *harness) result(id string) (done *agentproto.JobDone, logs []agentproto.JobLogEntry, acks []agentproto.JobAck) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.sent {
		switch e.Type {
		case agentproto.TypeJobDone:
			var d agentproto.JobDone
			json.Unmarshal(e.Data, &d)
			if d.ExecutionID == id {
				done = &d
			}
		case agentproto.TypeJobLog:
			var l agentproto.JobLog
			json.Unmarshal(e.Data, &l)
			if l.ExecutionID == id {
				logs = append(logs, l.Entries...)
			}
		case agentproto.TypeJobAck:
			var a agentproto.JobAck
			json.Unmarshal(e.Data, &a)
			if a.ExecutionID == id {
				acks = append(acks, a)
			}
		}
	}
	return
}

func (h *harness) waitDone(t *testing.T, id string) (*agentproto.JobDone, []agentproto.JobLogEntry) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if d, logs, _ := h.result(id); d != nil {
			return d, logs
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Ausführung %s nicht beendet", id)
	return nil, nil
}

func findVar(logs []agentproto.JobLogEntry, name string) (string, bool) {
	val, found := "", false
	for _, l := range logs {
		if l.Kind == "var" {
			var d map[string]string
			json.Unmarshal(l.Data, &d)
			if d["name"] == name {
				val, found = d["value"], true
			}
		}
	}
	return val, found
}

func TestRealStepsOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-Schritte")
	}
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	file := h.addFile("setup.exe", bytes.Repeat([]byte("X"), 100_000))
	regKey := `HKCU\Software\EdgarTest\` + strings.ReplaceAll(t.Name(), "/", "_")
	steps := []tasks.Step{
		{ID: "v", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "NAME", "value": "Welt"})},
		{ID: "ps", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": `Write-Output "Hallo $env:EDGAR_VAR_NAME äöü"`, "outputVar": "OUT", "use64bit": true, "timeoutSec": 120, "successCodes": []any{"0"}})},
		{ID: "if", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "var.equals", "arg": "OUT=Hallo Welt äöü"}),
			Then: []tasks.Step{{ID: "t", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "R", "value": "ja"})}},
			Else: []tasks.Step{{ID: "e", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "R", "value": "nein"})}}},
		{ID: "dl", Type: "file.download", Enabled: true, Params: pj(map[string]any{"file": file.SHA256, "target": work + `\${NAME}`, "overwrite": true})},
		{ID: "cp", Type: "file.copy", Enabled: true, Params: pj(map[string]any{"source": work + `\Welt\setup.exe`, "target": work + `\kopie.exe`, "overwrite": true})},
		{ID: "cmd", Type: "script.cmd", Enabled: true, Params: pj(map[string]any{"script": "@echo Umlaute: äöü\r\n@exit /b 0", "timeoutSec": 60, "successCodes": []any{"0"}})},
		{ID: "rs", Type: "registry.set", Enabled: true, Params: pj(map[string]any{"key": regKey, "name": "Wert", "valueType": "REG_DWORD", "value": "42", "view64": true})},
		{ID: "rif", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "registry.exists", "arg": regKey + "::Wert"}),
			Then: []tasks.Step{{ID: "rt", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "REG", "value": "da"})}}},
		{ID: "rd", Type: "registry.delete", Enabled: true, Params: pj(map[string]any{"key": `HKCU\Software\EdgarTest`, "view64": true})},
		{ID: "ign", Type: "script.powershell", Enabled: true, IgnoreError: true, Params: pj(map[string]any{"script": "exit 3", "use64bit": true, "timeoutSec": 60, "successCodes": []any{"0"}, "exitCodeVar": "RC"})},
		{ID: "del", Type: "file.delete", Enabled: true, Params: pj(map[string]any{"path": work + `\Welt\*.exe`})},
		{ID: "off", Type: "script.powershell", Enabled: false, Params: pj(map[string]any{"script": "exit 1"})},
	}
	h.r.Accept(h.offer(t, "ex-1", "dev-1", steps, []tasks.FileRef{file}, time.Now().Add(time.Hour)))
	d, logs := h.waitDone(t, "ex-1")
	if d.Status != "succeeded" {
		for _, l := range logs {
			t.Log(l.StepID, l.Kind, l.Status, l.Message)
		}
		t.Fatalf("Status %s: %s", d.Status, d.Message)
	}
	checks := map[string]string{"OUT": "Hallo Welt äöü", "R": "ja", "REG": "da", "RC": "3"}
	for k, want := range checks {
		if got, _ := findVar(logs, k); got != want {
			t.Errorf("Variable %s = %q, erwartet %q", k, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(work, "kopie.exe")); err != nil {
		t.Error("Kopie fehlt")
	}
	if m, _ := filepath.Glob(filepath.Join(work, "Welt", "*.exe")); len(m) != 0 {
		t.Error("Datei nicht gelöscht")
	}
	statuses := map[string]string{}
	for _, l := range logs {
		if l.Kind == "step.end" {
			statuses[l.StepID] = l.Status
		}
		if l.StepID == "" && l.Kind == "output" && strings.Contains(l.Message, "Umlaute") && !strings.Contains(l.Message, "äöü") {
			t.Errorf("CMD-Umlaute falsch dekodiert: %q", l.Message)
		}
	}
	if statuses["ign"] != "ignored" || statuses["off"] != "skipped" || statuses["ps"] != "ok" {
		t.Errorf("Schrittstatus: %v", statuses)
	}
	if ok, _ := registryExists(regKey); ok {
		t.Error("Registry-Testschlüssel nicht aufgeräumt")
	}
}

func TestFailureStopsAndSecurityChecks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip()
	}
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.r.Start(ctx)
	steps := []tasks.Step{
		{ID: "a", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": "exit 5", "use64bit": true, "timeoutSec": 60, "successCodes": []any{"0"}})},
		{ID: "b", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "NIE", "value": "x"})},
	}
	h.r.Accept(h.offer(t, "ex-f", "dev-1", steps, nil, time.Now().Add(time.Hour)))
	d, logs := h.waitDone(t, "ex-f")
	if d.Status != "failed" || !strings.Contains(d.Message, "Exit-Code 5") {
		t.Fatalf("Fehler nicht erkannt: %+v", d)
	}
	if _, found := findVar(logs, "NIE"); found {
		t.Fatal("Schritt nach Fehler ausgeführt")
	}

	// Wiederholung desselben Auftrags wird nicht erneut ausgeführt.
	before := len(logs)
	h.r.DoneAcked("ex-f")
	h.r.Accept(h.offer(t, "ex-f", "dev-1", steps, nil, time.Now().Add(time.Hour)))
	time.Sleep(500 * time.Millisecond)
	_, logs2, acks := h.result("ex-f")
	if len(logs2) != before || len(acks) < 2 || acks[len(acks)-1].Accepted {
		t.Fatalf("Wiederholung ausgeführt oder nicht abgelehnt: logs %d→%d acks %+v", before, len(logs2), acks)
	}

	// Falsches Gerät, abgelaufen, manipulierte Signatur -> abgelehnt
	o := h.offer(t, "ex-x", "anderes-geraet", steps, nil, time.Now().Add(time.Hour))
	h.r.Accept(o)
	exp := h.offer(t, "ex-y", "dev-1", steps, nil, time.Now().Add(-time.Minute))
	h.r.Accept(exp)
	bad := h.offer(t, "ex-z", "dev-1", steps, nil, time.Now().Add(time.Hour))
	bad.Signature = bad.Signature[:10] + "AAAA" + bad.Signature[14:]
	h.r.Accept(bad)
	for _, id := range []string{"ex-x", "ex-y", "ex-z"} {
		_, _, a := h.result(id)
		if len(a) != 1 || a[0].Accepted {
			t.Errorf("%s: nicht abgelehnt: %+v", id, a)
		}
	}
}

func TestCancelRunning(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip()
	}
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.r.Start(ctx)
	steps := []tasks.Step{{ID: "s", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": "Start-Sleep -Seconds 60", "use64bit": true, "timeoutSec": 120, "successCodes": []any{"0"}})}}
	h.r.Accept(h.offer(t, "ex-c", "dev-1", steps, nil, time.Now().Add(time.Hour)))
	time.Sleep(2 * time.Second)
	start := time.Now()
	h.r.Cancel("ex-c")
	d, _ := h.waitDone(t, "ex-c")
	if d.Status != "canceled" || time.Since(start) > 20*time.Second {
		t.Fatalf("Abbruch: %+v nach %v", d, time.Since(start))
	}
}

func TestRestartDuringRunMarksFailed(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(h.r.spoolDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	steps := []tasks.Step{{ID: "s", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "A"})}}
	o := h.offer(t, "ex-r", "dev-1", steps, nil, time.Now().Add(time.Hour))
	e := &spoolEntry{Offer: o, Received: time.Now(), State: "running", Logs: []agentproto.JobLogEntry{}}
	if err := h.r.save(e); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.r.Start(ctx)
	h.r.ResendAll()
	d, _ := h.waitDone(t, "ex-r")
	if d.Status != "failed" || !strings.Contains(d.Message, "Neustart") {
		t.Fatalf("%+v", d)
	}
}

func TestDangerousPaths(t *testing.T) {
	for _, p := range []string{"", `C:\`, "/", `C:\Windows`, `c:\windows\*`, `C:\Users`, "/etc", `C:\Program Files`} {
		if !isDangerousPath(p) {
			t.Errorf("%q nicht als gefährlich erkannt", p)
		}
	}
	for _, p := range []string{`C:\temp\setup.exe`, `C:\Windows\Temp\x`, "/tmp/a"} {
		if isDangerousPath(p) {
			t.Errorf("%q fälschlich gesperrt", p)
		}
	}
}

// Als normaler Testbenutzer (nicht SYSTEM) darf "als Benutzer" nicht still
// als SYSTEM laufen, sondern muss mit klarer Meldung fehlschlagen.
func TestRunAsUserRequiresService(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip()
	}
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.r.Start(ctx)
	steps := []tasks.Step{{ID: "u", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": "whoami", "runAs": "user", "use64bit": true, "timeoutSec": 60, "successCodes": []any{"0"}})}}
	h.r.Accept(h.offer(t, "ex-u", "dev-1", steps, nil, time.Now().Add(time.Hour)))
	d, logs := h.waitDone(t, "ex-u")
	if d.Status != "failed" {
		t.Fatalf("als Benutzer ohne SYSTEM-Rechte ausgeführt: %+v", d)
	}
	msg := ""
	for _, l := range logs {
		if l.Kind == "step.end" {
			msg = l.Message
		}
	}
	if !strings.Contains(msg, "SYSTEM") && !strings.Contains(msg, "kein Benutzer") {
		t.Fatalf("unklare Meldung: %q", msg)
	}
	t.Logf("Meldung: %s", msg)
}
