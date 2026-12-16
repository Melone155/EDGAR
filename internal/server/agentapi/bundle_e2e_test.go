package agentapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"testing"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func TestBundleEndToEnd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("führt PowerShell aus")
	}
	e := newEnv(t)
	ctx := context.Background()
	pool := e.dev.Pool()
	repoSvc, _ := repo.New(pool, e.audit, t.TempDir())
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Jobs, e.srv.Repo = jobSvc, repoSvc
	ts := taskstore.New(pool, e.audit)
	win := []tasks.Platform{tasks.Windows}

	mk := func(name, script string, release bool) string {
		task, err := ts.Create(ctx, admin, taskstore.Meta{Name: name, Platforms: win}, []tasks.Step{
			{ID: "s1", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": script})}})
		if err != nil {
			t.Fatal(err)
		}
		if release {
			vs, _ := ts.Versions(ctx, task.ID)
			if err := ts.ToTest(ctx, admin, vs[0].ID); err != nil {
				t.Fatal(err)
			}
			if err := ts.Release(ctx, admin, vs[0].ID); err != nil {
				t.Fatal(err)
			}
		}
		return task.ID
	}
	a := mk("A", `Write-Output "A sagt $env:EDGAR_VAR_GRUSS"`, true)
	b := mk("B", "exit 7", true)
	c := mk("C", `Write-Output "C lief"`, true)
	unreleased := mk("D", `Write-Output "D"`, false)

	bundle, err := ts.CreateBundle(ctx, admin, taskstore.BundleInput{Name: "Windows 11 Update", Items: []taskstore.BundleItem{
		{TaskID: a, Params: map[string]string{"GRUSS": "Hallo"}},
		{TaskID: b, ContinueOnError: true},
		{TaskID: c},
	}})
	if err != nil {
		t.Fatal(err)
	}
	broken, _ := ts.CreateBundle(ctx, admin, taskstore.BundleInput{Name: "kaputt", Items: []taskstore.BundleItem{{TaskID: a}, {TaskID: unreleased}}})

	ag := e.newAgent(t, e.ca.CertPEM, "m-bundle")
	ag.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DeviceID: ag.c.DeviceID, JobKey: ag.c.JobKey, Download: ag.c.DownloadRepoFile, Send: ag.c.Send}
	id, err := ag.c.Enroll(ctx, e.token(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jobSvc.CreateBundle(ctx, admin, broken.ID, jobs.CreateInput{DeviceIDs: []string{id}}); !errors.Is(err, jobs.ErrBundleIncomplete) {
		t.Fatalf("Paket mit nicht freigegebener Aufgabe: %v", err)
	}
	res, err := jobSvc.CreateBundle(ctx, admin, bundle.ID, jobs.CreateInput{DeviceIDs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	ag.c.Runner.Start(runCtx)
	go ag.c.Run(runCtx)

	var info *jobs.ExecutionInfo
	var logs []jobs.LogEntry
	waitFor(t, "Paket abgeschlossen", func() bool {
		info, logs, _, _ = jobSvc.Execution(ctx, res.Executions[0])
		return info != nil && (info.Status == "succeeded" || info.Status == "failed")
	})
	out := ""
	status := map[string]string{}
	for _, l := range logs {
		if l.Kind == "output" {
			out += l.Message
		}
		if l.Kind == "step.end" {
			status[l.StepID] = l.Status
		}
	}
	if info.Status != "succeeded" || info.TaskName != "Windows 11 Update" || info.Label != "Paket" {
		t.Fatalf("Ergebnis: %+v (%v)", info, status)
	}
	if !strings.Contains(out, "A sagt Hallo") || !strings.Contains(out, "C lief") {
		t.Fatalf("Ausgabe/Parameter fehlen: %q", out)
	}
	if status["g1"] != "ok" || status["g2"] != "ignored" || status["g3"] != "ok" || status["g2_s1"] != "failed" {
		t.Fatalf("Abschnittsstatus: %v", status)
	}
	jl, _ := jobSvc.ListJobs(ctx, 10)
	if len(jl) == 0 || jl[0].Kind != "bundle" || jl[0].Name != "Windows 11 Update" {
		t.Fatalf("Auftragsliste: %+v", jl)
	}
}
