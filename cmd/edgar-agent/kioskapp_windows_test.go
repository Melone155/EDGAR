package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/Melone155/EDGAR/internal/version"
)

func TestRunsInSession(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		session uint32
		want    bool
	}{
		{filepath.Base(exe), session, true},
		{filepath.Base(exe), session + 1000, false},
		{"gibt-es-nicht.exe", session, false},
	} {
		if got, err := runsInSession(c.name, c.session); err != nil || got != c.want {
			t.Errorf("%s in %d: %v, %v", c.name, c.session, got, err)
		}
	}
}

func TestShowKioskAfterUpdateMarksVersion(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "kiosk", "app-version")
	showKioskAfterUpdate(t.Context(), slog.New(slog.NewTextHandler(io.Discard, nil)), 0, marker)
	if b, err := os.ReadFile(marker); err != nil || string(b) != version.Version {
		t.Fatalf("Merker: %q, %v", b, err)
	}
}
