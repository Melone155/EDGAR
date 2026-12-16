package safedir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// setup: Der Testbenutzer spielt den Agenten (agent=true) oder einen fremden
// Benutzer, dessen Ordner nicht übernommen werden dürfen.
func setup(t *testing.T, agent bool) string {
	t.Helper()
	dir := t.TempDir()
	h, err := open(dir, windows.READ_CONTROL)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	own, _, _ := sd.Owner()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	oo, oa, os_, ot := owner, privateACL, sharedACL, trusted
	t.Cleanup(func() { owner, privateACL, sharedACL, trusted = oo, oa, os_, ot })
	owner = ""
	privateACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + tu.User.Sid.String() + ")"
	sharedACL = privateACL + "(A;;0x1200a9;;;AU)"
	trusted = []string{"S-1-5-18"}
	if agent {
		trusted = append(trusted, own.String())
	}
	return dir
}

func dacl(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func write(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
}

// Ein von einem Benutzer vorab angelegter Datenordner mit state.json darf nicht übernommen werden.
func TestForeignFolderIsNotAdopted(t *testing.T) {
	top := filepath.Join(setup(t, false), "EDGAR")
	agent := filepath.Join(top, "Agent")
	write(t, filepath.Join(agent, "state.json"))
	moved, err := Private(top)
	if err != nil || len(moved) != 1 {
		t.Fatalf("%v %v", moved, err)
	}
	if e, _ := os.ReadDir(top); len(e) != 0 {
		t.Fatalf("fremder Inhalt übernommen: %v", e)
	}
	if _, err := os.Stat(filepath.Join(moved[0], "Agent", "state.json")); err != nil {
		t.Errorf("beiseite geschobener Ordner: %v", err)
	}
	if s := dacl(t, top); !strings.HasPrefix(s, "D:P") {
		t.Errorf("Rechte: %s", s)
	}
}

// Bestehende Installationen behalten ihre Daten, geerbte Rechte verschwinden.
func TestOwnFolderIsKept(t *testing.T) {
	top := filepath.Join(setup(t, true), "EDGAR")
	agent := filepath.Join(top, "Agent")
	state := filepath.Join(agent, "state.json")
	write(t, state)
	for range 2 {
		moved, err := Private(top, agent)
		if err != nil || len(moved) != 0 {
			t.Fatalf("%v %v", moved, err)
		}
		removed, err := Clean(agent)
		if err != nil || len(removed) != 0 {
			t.Fatalf("%v %v", removed, err)
		}
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal(err)
	}
	if s := dacl(t, agent); !strings.HasPrefix(s, "D:P") || strings.Contains(s, ";;;BU)") || strings.Contains(s, ";;;AU)") {
		t.Errorf("Rechte: %s", s)
	}
}

func TestJunctionIsNotFollowed(t *testing.T) {
	dir := setup(t, true)
	target := filepath.Join(dir, "ziel")
	write(t, filepath.Join(target, "wichtig.txt"))
	before := dacl(t, target)
	top := filepath.Join(dir, "EDGAR")
	junction(t, top, target)
	if moved, err := Private(top); err != nil || len(moved) != 1 {
		t.Fatalf("%v %v", moved, err)
	}
	if e, _ := os.ReadDir(top); len(e) != 0 {
		t.Fatal("Verknüpfung verwendet")
	}
	// Verknüpfungen und Hardlinks im Datenordner verschwinden, ihre Ziele bleiben
	junction(t, filepath.Join(top, "logs"), target)
	if err := os.Link(filepath.Join(target, "wichtig.txt"), filepath.Join(top, "agent.log")); err != nil {
		t.Fatal(err)
	}
	removed, err := Clean(top)
	if err != nil || len(removed) != 2 {
		t.Fatalf("%v %v", removed, err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "wichtig.txt")); err != nil || string(b) != "x" {
		t.Errorf("Ziel verändert: %q %v", b, err)
	}
	if after := dacl(t, target); after != before {
		t.Errorf("Rechte des Ziels geändert: %s -> %s", before, after)
	}
}

func TestCleanRemovesForeignFiles(t *testing.T) {
	dir := setup(t, false)
	write(t, filepath.Join(dir, "state.json"))
	write(t, filepath.Join(dir, "jobs", "a.json"))
	if removed, err := Clean(dir); err != nil || len(removed) != 2 {
		t.Fatalf("%v %v", removed, err)
	}
}

func TestCreateAndShared(t *testing.T) {
	base := filepath.Join(setup(t, true), "EdgarRun")
	if err := Shared(base); err != nil {
		t.Fatal(err)
	}
	if err := Shared(base); err != nil { // zweiter Lauf
		t.Fatal(err)
	}
	ro, rw := filepath.Join(base, "a"), filepath.Join(base, "a", "work")
	if err := Create(ro, "S-1-5-32-546", false); err != nil { // Gäste als Platzhalter
		t.Fatal(err)
	}
	if err := Create(rw, "S-1-5-32-546", true); err != nil {
		t.Fatal(err)
	}
	if s := dacl(t, ro); !strings.Contains(s, "(A;OICI;0x1200a9;;;BG)") || strings.Contains(s, ";;;AU)") {
		t.Errorf("nur lesen: %s", s)
	}
	if s := dacl(t, rw); !strings.Contains(s, "(A;OICI;0x1301bf;;;BG)") {
		t.Errorf("ändern: %s", s)
	}
	if err := Create(ro, "S-1-5-32-546", false); err == nil {
		t.Error("bestehender Ordner verwendet")
	}
}
