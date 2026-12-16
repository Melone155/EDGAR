package exec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Der Benutzer darf dort, wo der Agent als root Skripte und Programme ablegt,
// nichts anlegen oder austauschen, sein Skript aber ausführen.
func TestUserCannotWriteAgentDir(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("braucht root")
	}
	base, err := os.MkdirTemp("", "edgar-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	u := &userCtx{uid: 65534, gid: 65534, env: []string{"PATH=/usr/bin:/bin"}}
	if err := u.makeDirs(base); err != nil {
		t.Fatal(err)
	}
	ru := &run{ctx: context.Background(), tmp: t.TempDir()}
	path, err := ru.writeScript("step.sh", []byte(`
ln -s /etc/passwd "$(dirname "$0")/setup" 2>/dev/null && echo ANGELEGT
mv "$0" "$0.weg" 2>/dev/null && echo VERSCHOBEN
ls "$(dirname "$0")" 2>/dev/null && echo GELISTET
touch hier && pwd && id -u
`), u)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ru.runProc("/bin/sh", []string{path}, "", 20*time.Second, u.env, u)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := strings.Fields(res.Output); len(got) != 2 || got[0] != u.work || got[1] != "65534" {
		t.Fatalf("Ausgabe: %s", res.Output)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(u.dir, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		t.Errorf("Ordner: uid=%d mode=%o %v", st.Uid, st.Mode, err)
	}
	u.Close()
	if left, _ := filepath.Glob(base + "/*"); len(left) != 0 {
		t.Errorf("nicht aufgeräumt: %v", left)
	}
}
