package agentapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func pj(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }

func TestTaskExecutionEndToEnd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("führt PowerShell aus")
	}
	e := newEnv(t)
	ctx := context.Background()
	pool := e.dev.Pool()
	repoSvc, err := repo.New(pool, e.audit, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Jobs, e.srv.Repo = jobSvc, repoSvc
	ts := taskstore.New(pool, e.audit)

	// 1. Datei + Aufgabe (Ihr Beispiel), testen, freigeben
	f, err := repoSvc.Upload(ctx, admin, "Reader_de_install.exe", "Adobe", "", strings.NewReader(strings.Repeat("EXE", 10000)))
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	steps := []tasks.Step{
		{ID: "s1", Type: "file.download", Description: "Installer laden", Enabled: true, Params: pj(map[string]any{"file": f.SHA256, "target": target})},
		{ID: "s2", Type: "script.powershell", Description: "Installer ausführen (hier: nur prüfen)", Enabled: true,
			Params: pj(map[string]any{"script": `if (Test-Path "` + target + `\Reader_de_install.exe") { Write-Output "Installer gefunden" } else { exit 2 }`})},
		{ID: "s3", Type: "file.delete", Description: "aufräumen", Enabled: true, IgnoreError: true, Params: pj(map[string]any{"path": target + `\Reader_de_install.exe`})},
	}
	task, err := ts.Create(ctx, admin, taskstore.Meta{Name: "Adobe Reader", Platforms: []tasks.Platform{tasks.Windows}}, steps)
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := ts.Versions(ctx, task.ID)
	v := vs[0]
	if err := ts.ToTest(ctx, admin, v.ID); err != nil {
		t.Fatal(err)
	}

	// Agent registrieren (noch nicht verbunden)
	a := e.newAgent(t, e.ca.CertPEM, "m-job")
	a.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DeviceID: a.c.DeviceID, JobKey: a.c.JobKey, Download: a.c.DownloadRepoFile, Send: a.c.Send}
	id, err := a.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if a.c.JobKey() == nil {
		t.Fatal("Auftragsschlüssel bei Registrierung nicht gespeichert")
	}

	// 5. Testversion auf Nicht-Testgerät -> abgelehnt
	if _, err := jobSvc.Create(ctx, admin, jobs.CreateInput{VersionID: v.ID, DeviceIDs: []string{id}}); !errors.Is(err, jobs.ErrNoneAccepted) {
		t.Fatalf("Testversion auf Nicht-Testgerät: %v", err)
	}
	if err := ts.Release(ctx, admin, v.ID); err != nil {
		t.Fatal(err)
	}

	// 2. Auftrag anlegen, während der Agent offline ist
	res, err := jobSvc.Create(ctx, admin, jobs.CreateInput{VersionID: v.ID, DeviceIDs: []string{id}})
	if err != nil || len(res.Executions) != 1 {
		t.Fatalf("Auftrag: %+v %v", res, err)
	}
	execID := res.Executions[0]

	// 4. Fremdes (registriertes) Gerät darf die Datei nicht laden
	other := e.newAgent(t, e.ca.CertPEM, "m-other")
	if _, err := other.c.Enroll(ctx, e.token(t, 1)); err != nil {
		t.Fatal(err)
	}
	cert, _, _ := other.c.Store.Identity()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool(), Certificates: []tls.Certificate{*cert}}}}
	resp, err := hc.Get(e.ts.URL + "/agent/v1/files/" + f.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("fremdes Gerät konnte Datei laden: %d", resp.StatusCode)
	}

	// Agent startet -> holt Auftrag ab und führt aus
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	if err := a.c.Runner.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	go a.c.Run(runCtx)

	var info *jobs.ExecutionInfo
	var logs []jobs.LogEntry
	waitFor(t, "Ausführung abgeschlossen", func() bool {
		info, logs, _, _ = jobSvc.Execution(ctx, execID)
		return info != nil && (info.Status == "succeeded" || info.Status == "failed")
	})
	if info.Status != "succeeded" {
		for _, l := range logs {
			t.Log(l.StepID, l.Kind, l.Status, l.Message)
		}
		t.Fatalf("Status %s: %s", info.Status, info.Message)
	}
	found := false
	for _, l := range logs {
		if l.Kind == "output" && strings.Contains(l.Message, "Installer gefunden") {
			found = true
		}
	}
	if !found || info.StartedAt == nil || info.DeliveredAt == nil {
		t.Fatalf("Protokoll unvollständig (gefunden=%v): %+v", found, info)
	}
	if _, err := os.Stat(filepath.Join(target, "Reader_de_install.exe")); err == nil {
		t.Fatal("Datei nicht aufgeräumt")
	}
	// Nach Abschluss darf auch das eigene Gerät die Datei nicht mehr laden.
	if ok, _ := jobSvc.FileAllowed(ctx, id, f.SHA256); ok {
		t.Fatal("Dateizugriff nach Abschluss noch erlaubt")
	}
	// Ergebnis wurde bestätigt -> Agent-Warteschlange leer
	waitFor(t, "Warteschlange geleert", func() bool {
		entries, _ := os.ReadDir(filepath.Join(a.c.Runner.Dir, "queue"))
		return len(entries) == 0
	})
	if r, _ := e.audit.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
	_ = time.Second
}
