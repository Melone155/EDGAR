package kiosk_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

func pj(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }

type fixture struct {
	k       *kiosk.Service
	ts      *taskstore.Service
	changes atomic.Int32
	log     *audit.Log
}

func setup(t *testing.T) *fixture {
	pool := pgtest.New(t)
	a := audit.New(pool, bytes.Repeat([]byte{3}, 32))
	f := &fixture{k: kiosk.New(pool, a), ts: taskstore.New(pool, a), log: a}
	f.k.OnChange = func() { f.changes.Add(1) }
	return f
}

func (f *fixture) task(t *testing.T, name string, plats []tasks.Platform, release bool) string {
	t.Helper()
	step := tasks.Step{ID: "s1", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "X", "value": "1"})}
	tk, err := f.ts.Create(context.Background(), anna, taskstore.Meta{Name: name, Platforms: plats}, []tasks.Step{step})
	if err != nil {
		t.Fatal(err)
	}
	if release {
		vs, _ := f.ts.Versions(context.Background(), tk.ID)
		_ = f.ts.ToTest(context.Background(), anna, vs[0].ID)
		if err := f.ts.Release(context.Background(), anna, vs[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	return tk.ID
}

func TestCatalogFiltering(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	win := []tasks.Platform{tasks.Windows}
	both := []tasks.Platform{tasks.Windows, tasks.Linux}

	cat, err := f.k.SaveCategory(ctx, anna, kiosk.Category{NameDE: "Büro", NameEN: "Office", Sort: 2})
	if err != nil {
		t.Fatal(err)
	}
	cat2, _ := f.k.SaveCategory(ctx, anna, kiosk.Category{NameDE: "Drucker", Sort: 1})
	empty, _ := f.k.SaveCategory(ctx, anna, kiosk.Category{NameDE: "Leer"})

	add := func(name, cat, task string, enabled bool) *kiosk.Item {
		it, err := f.k.SaveItem(ctx, anna, kiosk.Item{NameDE: name, CategoryID: cat, TaskID: task, Enabled: enabled, Icon: "printer", Params: map[string]string{"DRUCKER": "OG2"}})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	ok := add("7-Zip", cat.ID, f.task(t, "7zip", both, true), true)
	add("Nur Windows", cat2.ID, f.task(t, "winonly", win, true), true)
	add("Aus", cat.ID, f.task(t, "aus", both, true), false)
	notReleased := add("Entwurf", cat.ID, f.task(t, "entwurf", both, false), true)
	if notReleased.ReleasedVersion != 0 || ok.ReleasedVersion != 1 || ok.TaskName != "7zip" || ok.Params["DRUCKER"] != "OG2" {
		t.Fatalf("Eintragsdaten: %+v / %+v", notReleased, ok)
	}

	w, err := f.k.Catalog(ctx, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Categories) != 2 || w.Categories[0].Name.DE != "Drucker" || len(w.Categories[1].Entries) != 1 || w.Categories[1].Entries[0].ID != ok.ID {
		t.Fatalf("Windows-Katalog: %+v", w)
	}
	for _, c := range w.Categories {
		if c.ID == empty.ID {
			t.Fatal("leere Kategorie im Katalog")
		}
	}
	l, _ := f.k.Catalog(ctx, "linux")
	if len(l.Categories) != 1 || len(l.Categories[0].Entries) != 1 {
		t.Fatalf("Linux-Katalog: %+v", l)
	}
	d, _ := f.k.Catalog(ctx, "darwin")
	if len(d.Categories) != 0 {
		t.Fatalf("macOS-Katalog sollte leer sein: %+v", d)
	}
	// Version ändert sich mit dem Inhalt, Branding wirkt
	v1 := w.Version
	if _, err := f.k.SaveBranding(ctx, anna, kiosk.Branding{Title: kiosk.DefaultBranding().Title, AccentColor: "#0b6e4f", LogoText: "FA"}); err != nil {
		t.Fatal(err)
	}
	w2, _ := f.k.Catalog(ctx, "windows")
	if w2.Version == v1 || w2.Branding.AccentColor != "#0b6e4f" || w2.Branding.LogoText != "FA" {
		t.Fatalf("Branding/Version: %+v", w2.Branding)
	}
	// Kategorie mit Einträgen lässt sich nicht löschen, leere schon
	if err := f.k.DeleteCategory(ctx, anna, cat.ID); !errors.Is(err, kiosk.ErrInUse) {
		t.Fatalf("Löschen mit Einträgen: %v", err)
	}
	if err := f.k.DeleteCategory(ctx, anna, empty.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if f.changes.Load() < 5 {
		t.Fatalf("Änderungsmeldungen: %d", f.changes.Load())
	}
	if r, _ := f.log.Verify(ctx); !r.OK {
		t.Fatalf("Audit: %+v", r)
	}
}

func TestValidation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cat, _ := f.k.SaveCategory(ctx, anna, kiosk.Category{NameDE: "A"})
	task := f.task(t, "t", []tasks.Platform{tasks.Windows}, true)
	bad := []kiosk.Item{
		{NameDE: "", CategoryID: cat.ID, TaskID: task},
		{NameDE: "x", CategoryID: cat.ID, TaskID: task, Icon: "unbekannt"},
		{NameDE: "x", CategoryID: cat.ID, TaskID: task, Icon: "data:text/html;base64,PHNjcmlwdD4="},
		{NameDE: "x", CategoryID: cat.ID, TaskID: task, Icon: "data:image/png;base64," + strings.Repeat("A", 200_000)},
		{NameDE: "x", CategoryID: cat.ID, TaskID: task, Params: map[string]string{"bad name": "1"}},
		{NameDE: "x", CategoryID: cat.ID, TaskID: "00000000-0000-0000-0000-000000000000"},
	}
	for i, it := range bad {
		if _, err := f.k.SaveItem(ctx, anna, it); !errors.Is(err, kiosk.ErrBadInput) {
			t.Errorf("Fall %d: %v", i, err)
		}
	}
	if _, err := f.k.SaveItem(ctx, anna, kiosk.Item{NameDE: "Logo", CategoryID: cat.ID, TaskID: task, Icon: "data:image/png;base64,iVBORw0KGgo="}); err != nil {
		t.Fatalf("PNG-Symbol: %v", err)
	}
	for _, b := range []kiosk.Branding{
		{Title: kiosk.DefaultBranding().Title, AccentColor: "rot"},
		{AccentColor: "#000000"},
		{Title: kiosk.DefaultBranding().Title, AccentColor: "#000000", LogoText: "VIEL"},
		{Title: kiosk.DefaultBranding().Title, AccentColor: "#000000", Logo: "javascript:alert(1)"},
	} {
		if _, err := f.k.SaveBranding(ctx, anna, b); !errors.Is(err, kiosk.ErrBadInput) {
			t.Errorf("Branding %+v: %v", b, err)
		}
	}
}
