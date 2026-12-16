package taskstore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

func pj(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }

type env struct {
	ts   *taskstore.Service
	repo *repo.Service
	log  *audit.Log
}

func newEnv(t *testing.T) *env {
	pool := pgtest.New(t)
	a := audit.New(pool, bytes.Repeat([]byte{1}, 32))
	r, err := repo.New(pool, a, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &env{ts: taskstore.New(pool, a), repo: r, log: a}
}

func steps(sha string) []tasks.Step {
	return []tasks.Step{
		{ID: "s1", Type: "file.download", Enabled: true, Params: pj(map[string]any{"file": sha, "target": `C:\temp`})},
		{ID: "s2", Type: "script.powershell", Enabled: true, Params: pj(map[string]any{"script": "Write-Output hallo"})},
	}
}

var win = []tasks.Platform{tasks.Windows}

func TestWorkflow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	f, err := e.repo.Upload(ctx, anna, "setup.exe", "Adobe", "", strings.NewReader("INHALT"))
	if err != nil {
		t.Fatal(err)
	}
	// Datei nicht im Repository -> abgelehnt
	if _, err := e.ts.Create(ctx, anna, taskstore.Meta{Name: "Reader", Platforms: win}, steps(strings.Repeat("0", 64))); !errors.Is(err, taskstore.ErrMissingFile) {
		t.Fatalf("fehlende Datei: %v", err)
	}
	task, err := e.ts.Create(ctx, anna, taskstore.Meta{Name: "Reader", Folder: "Patch", Platforms: win}, steps(f.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ts.Create(ctx, anna, taskstore.Meta{Name: "reader", Platforms: win}, steps(f.SHA256)); !errors.Is(err, taskstore.ErrNameTaken) {
		t.Fatalf("doppelter Name: %v", err)
	}
	vs, _ := e.ts.Versions(ctx, task.ID)
	v1 := vs[0]
	// Ohne Test keine Freigabe
	if err := e.ts.Release(ctx, anna, v1.ID); !errors.Is(err, taskstore.ErrWrongStatus) {
		t.Fatalf("Freigabe aus Entwurf: %v", err)
	}
	if err := e.ts.ToTest(ctx, anna, v1.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.Release(ctx, anna, v1.ID); err != nil {
		t.Fatal(err)
	}
	// Datei wird verwendet -> nicht löschbar
	if err := e.repo.Delete(ctx, anna, f.SHA256); !errors.Is(err, repo.ErrInUse) {
		t.Fatalf("verwendete Datei gelöscht: %v", err)
	}
	// Bearbeiten erzeugt Version 2 als Entwurf; v1 bleibt freigegeben
	v2, err := e.ts.SaveDraft(ctx, anna, task.ID, taskstore.Meta{Name: "Reader", Folder: "Patch", Platforms: win}, steps(f.SHA256)[:1], "nur Download")
	if err != nil || v2.Version != 2 || v2.Status != "draft" {
		t.Fatalf("Entwurf v2: %+v %v", v2, err)
	}
	got, _ := e.ts.Get(ctx, task.ID)
	if got.Draft != 2 || got.Released != 1 {
		t.Fatalf("Status: %+v", got)
	}
	// Erneutes Speichern ändert denselben Entwurf
	v2b, _ := e.ts.SaveDraft(ctx, anna, task.ID, taskstore.Meta{Name: "Reader", Folder: "Patch", Platforms: win}, steps(f.SHA256), "")
	if v2b.ID != v2.ID {
		t.Fatal("zweiter Entwurf angelegt")
	}
	// v2 testen, ablehnen -> wieder Entwurf; erneut testen, freigeben -> v1 archiviert
	if err := e.ts.ToTest(ctx, anna, v2.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.Reject(ctx, anna, v2.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.ToTest(ctx, anna, v2.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.Release(ctx, anna, v2.ID); err != nil {
		t.Fatal(err)
	}
	old, _ := e.ts.Version(ctx, v1.ID)
	if old.Status != "archived" {
		t.Fatalf("v1 Status %s", old.Status)
	}
	if r, _ := e.log.Verify(ctx); !r.OK || r.Entries < 8 {
		t.Fatalf("Audit: %+v", r)
	}
}

func TestRepoDedupAndNames(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.repo.Upload(ctx, anna, "a.msi", "", "", strings.NewReader("gleich"))
	b, _ := e.repo.Upload(ctx, anna, "b.msi", "", "", strings.NewReader("gleich"))
	if a.SHA256 != b.SHA256 || b.Name != "a.msi" {
		t.Fatalf("keine Deduplizierung: %+v %+v", a, b)
	}
	c, err := e.repo.Upload(ctx, anna, `..\..\windows\evil.exe`, "", "", strings.NewReader("x"))
	if err != nil || c.Name != "evil.exe" {
		t.Fatalf("Pfadbestandteile nicht entfernt: %+v %v", c, err)
	}
	if _, err := e.repo.Path("../../etc/passwd"); err == nil {
		t.Fatal("ungültiger Pfad akzeptiert")
	}
}
