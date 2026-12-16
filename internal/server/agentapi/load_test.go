package agentapi_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentexec "github.com/Melone155/EDGAR/internal/agent/exec"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

// TestLoad: viele vollwertige Agenten (eigenes Zertifikat, eigene
// Verbindung, echte Ausführungs-Engine) und ein Auftrag an alle.
// Nur mit EDGAR_LOADTEST=<Anzahl> (z. B. 500), da er Minuten dauert.
func TestLoad(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("EDGAR_LOADTEST"))
	if n <= 0 {
		t.Skip("nur mit EDGAR_LOADTEST=<Anzahl>")
	}
	e := newEnv(t)
	e.srv.EnrollPerMinute, e.srv.EnrollPerIP = 100000, 100000
	ctx := context.Background()
	pool := e.dev.Pool()
	jobSvc, err := jobs.New(ctx, pool, e.audit, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Jobs = jobSvc
	ts := taskstore.New(pool, e.audit)
	task, err := ts.Create(ctx, admin, taskstore.Meta{Name: "Last", Platforms: []tasks.Platform{tasks.Windows}}, []tasks.Step{
		{ID: "a", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "X", "value": "1"})},
		{ID: "b", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "Y", "value": "${X}2"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := ts.Versions(ctx, task.ID)
	ts.ToTest(ctx, admin, vs[0].ID)
	ts.Release(ctx, admin, vs[0].ID)
	tok := e.token(t, n)

	// 1. Registrieren (parallel, 20 gleichzeitig)
	start := time.Now()
	ids := make([]string, n)
	agents := make([]*agent, n)
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			a := e.newAgent(t, e.ca.CertPEM, fmt.Sprintf("m-%d", i))
			a.c.Runner = &agentexec.Runner{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				DeviceID: a.c.DeviceID, JobKey: a.c.JobKey, Download: a.c.DownloadRepoFile, Send: a.c.Send}
			id, err := a.c.Enroll(ctx, tok)
			if err != nil {
				failed.Add(1)
				return
			}
			ids[i], agents[i] = id, a
		}(i)
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.Fatalf("%d Registrierungen fehlgeschlagen", failed.Load())
	}
	t.Logf("Registrierung von %d Agenten: %v", n, time.Since(start).Round(time.Millisecond))

	// 2. Verbinden
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	start = time.Now()
	for _, a := range agents {
		a.c.Runner.Start(runCtx)
		go a.c.Run(runCtx)
	}
	waitForLong(t, "alle online", 2*time.Minute, func() bool { return e.hub.OnlineCount() == n })
	t.Logf("Verbindungsaufbau aller Agenten: %v", time.Since(start).Round(time.Millisecond))

	// 3. Ein Auftrag an alle
	start = time.Now()
	res, err := jobSvc.Create(ctx, admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: ids})
	if err != nil || len(res.Executions) != n {
		t.Fatalf("Auftrag: %v (%d)", err, len(res.Executions))
	}
	t.Logf("Auftrag mit %d signierten Manifesten angelegt: %v", n, time.Since(start).Round(time.Millisecond))
	e.srv.PushJobs(ctx, ids)
	waitForLong(t, "alle Ausführungen abgeschlossen", 5*time.Minute, func() bool {
		var done int
		pool.QueryRow(ctx, "SELECT count(*) FROM execution WHERE job_id::text = $1 AND status = 'succeeded'", res.JobID).Scan(&done)
		return done == n
	})
	var logs int
	pool.QueryRow(ctx, "SELECT count(*) FROM execution_log l JOIN execution e ON e.id = l.execution_id WHERE e.job_id::text = $1", res.JobID).Scan(&logs)
	t.Logf("%d Ausführungen abgeschlossen in %v (%d Protokolleinträge)", n, time.Since(start).Round(time.Millisecond), logs)
}

func waitForLong(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("Zeitüberschreitung: %s", what)
}
