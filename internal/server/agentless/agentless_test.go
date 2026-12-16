package agentless

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const fakeInventory = `
@@@EDGAR@@@ hostname
web01
@@@EDGAR@@@ osrelease
PRETTY_NAME="Ubuntu 24.04.1 LTS"
VERSION_ID="24.04"
@@@EDGAR@@@ arch
x86_64
@@@EDGAR@@@ tzoffset
+0000
@@@EDGAR@@@ dpkg
ii 	openssl	3.0.13-0ubuntu3.4	Ubuntu Developers <x@y>	openssl	3.0.13-0ubuntu3.4
@@@EDGAR@@@ units
ssh.service loaded active running OpenBSD Secure Shell server
@@@EDGAR@@@ end
`

// fakeHost ahmt ein Ubuntu-System nach (nur die Befehle, die der Server sendet).
type fakeHost struct {
	mu        sync.Mutex
	installed bool
	reboot    string
	unknown   []string
}

func (h *fakeHost) handle(cmd string, stdin []byte) (string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case strings.HasPrefix(cmd, "ROOTMODE=") && strings.HasSuffix(cmd, " sh -s"):
		return fakeInventory, 0
	case strings.Contains(cmd, "apt-get update"):
		return "Reading package lists...", 0
	case strings.Contains(cmd, "apt list --upgradable"):
		if h.installed {
			return "Listing...\n\n", 0
		}
		return "Listing...\nopenssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n\n", 0
	case strings.Contains(cmd, "apt-get install --only-upgrade"):
		h.installed = true
		return "Setting up openssl (3.0.13-0ubuntu3.5) ...", 0
	case strings.Contains(cmd, "dpkg-query -W -f '${Package}"):
		if h.installed {
			return "openssl\t3.0.13-0ubuntu3.5\nEDGAR_REBOOT_REQUIRED\n", 0
		}
		return "openssl\t3.0.13-0ubuntu3.4\n", 0
	case strings.Contains(cmd, "dpkg-query -W -f '${db:Status-Abbrev}'"):
		return "ii ", 0
	case strings.Contains(cmd, "90edgar-proxy"):
		return "", 0
	case strings.Contains(cmd, "shutdown -r"):
		h.reboot = cmd
		return "", 0
	case cmd == "sudo -n true":
		return "", 0
	case strings.Contains(cmd, "/etc/os-release"):
		return "OS=Ubuntu 24.04.1 LTS\n1000\n", 0
	case strings.HasPrefix(cmd, "mktemp -d"):
		return "/tmp/edgar.abcd1234\n", 0
	case strings.HasPrefix(cmd, "umask 077 && cat > "):
		sum := sha256.Sum256(stdin)
		return hex.EncodeToString(sum[:]) + "  datei\n", 0
	case strings.Contains(cmd, "rm -rf -- '\\''/tmp/edgar.abcd1234") || strings.Contains(cmd, "rm -rf -- '/tmp/edgar.abcd1234"):
		return "", 0
	case strings.Contains(cmd, "step-") && strings.Contains(cmd, "EDGAR_VAR_GRUSS"):
		if !strings.Contains(cmd, "Moin") {
			return "Parameter fehlt", 1
		}
		return "Hallo Moin", 0
	case strings.Contains(cmd, "mkdir -p -- "):
		return "", 0
	}
	h.unknown = append(h.unknown, cmd)
	return "unbekannter Befehl", 127
}

func pj(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

type env struct {
	ctx    context.Context
	svc    *Service
	jobs   *jobs.Service
	patch  *patches.Service
	tasks  *taskstore.Service
	repo   *repo.Service
	server *testServer
	host   *fakeHost
	admin  audit.Actor
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{9}, 32)
	a := audit.New(pool, key)
	js, err := jobs.New(ctx, pool, a, key)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := repo.New(pool, a, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(pool, a, key)
	if err != nil {
		t.Fatal(err)
	}
	ps := patches.New(pool, a)
	svc.Jobs, svc.Patches, svc.RepoPath = js, ps, rs.Path
	svc.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	h := &fakeHost{}
	// Kein Wartungsfenster, damit der Test nicht von der Uhrzeit abhängt
	if _, err := pool.Exec(ctx, `UPDATE patch_ring SET maint_window='{}'`); err != nil {
		t.Fatal(err)
	}
	return &env{ctx: ctx, svc: svc, jobs: js, patch: ps, tasks: taskstore.New(pool, a), repo: rs,
		server: newTestServer(t, "edgar", h.handle), host: h, admin: audit.Actor{Type: "admin", Name: "anna"}}
}

func (e *env) create(t *testing.T, level string) *Target {
	t.Helper()
	ep := e.server.endpoint()
	tg, err := e.svc.Create(e.ctx, e.admin, Input{Name: "web01", Address: ep.Address, Port: ep.Port, Username: ep.User, Level: level})
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestAgentlessLifecycle(t *testing.T) {
	e := setup(t)
	ctx := e.ctx

	if _, err := e.svc.Create(ctx, e.admin, Input{Address: "a b", Username: "x", Level: "manage"}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("ungültige Adresse angenommen: %v", err)
	}
	tg := e.create(t, "manage")
	if !strings.HasPrefix(tg.AuthorizedKey, "restrict ssh-ed25519 ") || !strings.HasSuffix(tg.AuthorizedKey, " edgar:web01") {
		t.Fatalf("authorized_keys-Zeile: %q", tg.AuthorizedKey)
	}
	var mode string
	_ = e.svc.pool.QueryRow(ctx, "SELECT mode FROM device WHERE id::text=$1", tg.DeviceID).Scan(&mode)
	if mode != "ssh" {
		t.Fatalf("mode = %q", mode)
	}
	e.server.authorize(tg.AuthorizedKey)

	// Ohne bestätigten Host-Key keine Verbindung durch den Worker
	e.svc.Tick(ctx)
	if n := len(e.server.commands()); n != 0 {
		t.Fatalf("Worker hat ohne Host-Key %d Befehle gesendet", n)
	}

	// Prüfen: Host-Key wird angezeigt, aber noch kein Befehl ausgeführt
	pr, err := e.svc.Probe(ctx, e.admin, tg.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	wantFP := ssh.FingerprintSHA256(e.server.hostKey.PublicKey())
	if !pr.Reachable || !pr.AuthOK || pr.HostKeyStatus != "new" || pr.HostKeyFP != wantFP || pr.Target.HostKeySeenFP != wantFP {
		t.Fatalf("Prüfung: %+v", pr)
	}
	if n := len(e.server.commands()); n != 0 {
		t.Fatalf("vor Bestätigung %d Befehle gesendet", n)
	}
	if _, err := e.svc.ConfirmHostKey(ctx, e.admin, tg.DeviceID, "SHA256:"+strings.Repeat("A", 43)); !errors.Is(err, ErrBadInput) {
		t.Fatalf("falscher Fingerabdruck angenommen: %v", err)
	}
	if tg, err = e.svc.ConfirmHostKey(ctx, e.admin, tg.DeviceID, wantFP); err != nil || tg.HostKeyFP != wantFP {
		t.Fatalf("Bestätigung: %v %+v", err, tg)
	}
	pr, err = e.svc.Probe(ctx, e.admin, tg.DeviceID)
	if err != nil || pr.HostKeyStatus != "confirmed" || pr.Root != "ok" || pr.OSName != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("zweite Prüfung: %v %+v", err, pr)
	}

	// Worker: Inventar und Update-Suche
	e.svc.Tick(ctx)
	var osName string
	var invCount, missing int
	_ = e.svc.pool.QueryRow(ctx, "SELECT os_name FROM device WHERE id::text=$1", tg.DeviceID).Scan(&osName)
	_ = e.svc.pool.QueryRow(ctx, "SELECT count(*) FROM device_inventory WHERE device_id::text=$1", tg.DeviceID).Scan(&invCount)
	_ = e.svc.pool.QueryRow(ctx, "SELECT count(*) FROM device_update WHERE device_id::text=$1 AND state='missing'", tg.DeviceID).Scan(&missing)
	if osName != "Ubuntu 24.04.1 LTS" || invCount != 1 || missing != 1 {
		t.Fatalf("Inventar/Updates: %q %d %d (unbekannte Befehle: %q)", osName, invCount, missing, e.host.unknown)
	}
	// nichts fällig -> keine Verbindung
	before := len(e.server.commands())
	e.svc.Tick(ctx)
	if len(e.server.commands()) != before {
		t.Fatal("Verbindung ohne Anlass")
	}

	// Freigabe + Wartungsfenster (ganzer Tag, Zielsystem in UTC)
	rings, err := e.patch.Rings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ringID := ""
	for _, r := range rings {
		if r.IsDefault {
			ringID = r.ID
		}
	}
	if _, err := e.patch.SetApproval(ctx, e.admin, []string{"linux:openssl=3.0.13-0ubuntu3.5"}, ringID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.pool.Exec(ctx, `UPDATE patch_ring SET maint_window='{"days":[1,2,3,4,5,6,7],"start":"00:00","hours":24}', reboot='auto', reboot_delay_min=10 WHERE id::text=$1`, ringID); err != nil {
		t.Fatal(err)
	}
	e.svc.Tick(ctx)
	var state string
	_ = e.svc.pool.QueryRow(ctx, "SELECT state FROM device_update WHERE device_id::text=$1", tg.DeviceID).Scan(&state)
	if !e.host.installed || state != "installed" || !strings.Contains(e.host.reboot, "shutdown -r +10") {
		t.Fatalf("Installation im Wartungsfenster: installiert=%v Zustand=%q Neustart=%q unbekannt=%q", e.host.installed, state, e.host.reboot, e.host.unknown)
	}
	// Fenster nur einmal
	before = len(e.server.commands())
	e.svc.Tick(ctx)
	if len(e.server.commands()) != before {
		t.Fatal("zweite Installation im selben Fenster")
	}

	// Auftrag: Skript, Bedingung, Datei aus dem Repository, Updates
	f, err := e.repo.Upload(ctx, e.admin, "werkzeug.sh", "Linux", "", strings.NewReader("#!/bin/sh\necho werkzeug\n"))
	if err != nil {
		t.Fatal(err)
	}
	steps := []tasks.Step{
		{ID: "s1", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "echo \"Hallo $EDGAR_VAR_GRUSS\"", "interpreter": "/bin/sh", "outputVar": "AUSGABE"})},
		{ID: "s2", Type: "if", Enabled: true, Params: pj(map[string]any{"condition": "software.installed", "arg": "openssl"}),
			Then: []tasks.Step{{ID: "s2a", Type: "var.set", Enabled: true, Params: pj(map[string]any{"name": "OPENSSL", "value": "ja"})}}},
		{ID: "s3", Type: "file.download", Enabled: true, Params: pj(map[string]any{"file": f.SHA256, "target": "/opt/werkzeug", "overwrite": true})},
		{ID: "s4", Type: "updates.install", Enabled: true, Params: pj(map[string]any{"reboot": "never"})},
	}
	task, err := e.tasks.Create(ctx, e.admin, taskstore.Meta{Name: "Agentlos", Platforms: []tasks.Platform{tasks.Linux}}, steps)
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := e.tasks.Versions(ctx, task.ID)
	_ = e.tasks.ToTest(ctx, e.admin, vs[0].ID)
	if err := e.tasks.Release(ctx, e.admin, vs[0].ID); err != nil {
		t.Fatal(err)
	}
	res, err := e.jobs.Create(ctx, e.admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: []string{tg.DeviceID}, Params: map[string]string{"GRUSS": "Moin"}})
	if err != nil || len(res.Executions) != 1 {
		t.Fatalf("Auftrag: %v %+v", err, res)
	}
	e.svc.Tick(ctx)
	info, logs, _, err := e.jobs.Execution(ctx, res.Executions[0])
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, l := range logs {
		all = append(all, l.Kind+":"+l.Status+":"+l.Message)
	}
	joined := strings.Join(all, "\n")
	if info.Status != "succeeded" || !strings.Contains(joined, "Hallo Moin") || !strings.Contains(joined, "OPENSSL gesetzt") ||
		!strings.Contains(joined, "/opt/werkzeug/werkzeug.sh geladen") || !strings.Contains(joined, "keine freigegebenen Updates offen") {
		t.Fatalf("Ausführung %s: %s\n%s\nunbekannt: %q", info.Status, info.Message, joined, e.host.unknown)
	}

	// Schritte, die nur mit Agent gehen, werden schon beim Anlegen abgelehnt
	bad, _ := e.tasks.Create(ctx, e.admin, taskstore.Meta{Name: "Benutzer", Platforms: []tasks.Platform{tasks.Linux}},
		[]tasks.Step{{ID: "b1", Type: "script.shell", Enabled: true, Params: pj(map[string]any{"script": "id", "runAs": "user"})}})
	bvs, _ := e.tasks.Versions(ctx, bad.ID)
	_ = e.tasks.ToTest(ctx, e.admin, bvs[0].ID)
	_ = e.tasks.Release(ctx, e.admin, bvs[0].ID)
	if r, err := e.jobs.Create(ctx, e.admin, jobs.CreateInput{VersionID: bvs[0].ID, DeviceIDs: []string{tg.DeviceID}}); !errors.Is(err, jobs.ErrNoneAccepted) ||
		len(r.Rejected) != 1 || !strings.Contains(r.Rejected[0].Reason, "agentloses Gerät") {
		t.Fatalf("Ablehnung: %v %+v", err, r)
	}
	// Stufe "Nur Inventar": keine Aufträge
	if _, err := e.svc.Update(ctx, e.admin, tg.DeviceID, Input{Name: "web01", Address: tg.Address, Port: tg.Port, Username: tg.Username, Level: "inventory"}); err != nil {
		t.Fatal(err)
	}
	if r, err := e.jobs.Create(ctx, e.admin, jobs.CreateInput{VersionID: vs[0].ID, DeviceIDs: []string{tg.DeviceID}}); !errors.Is(err, jobs.ErrNoneAccepted) ||
		!strings.Contains(r.Rejected[0].Reason, "Nur Inventar") {
		t.Fatalf("Stufe Inventar: %v %+v", err, r)
	}

	// Schlüsselwechsel ohne Unterbrechung
	old := tg.AuthorizedKey
	tg, err = e.svc.RotateKey(ctx, e.admin, tg.DeviceID)
	if err != nil || tg.NextAuthorizedKey == "" || tg.AuthorizedKey != old {
		t.Fatalf("Wechsel: %v %+v", err, tg)
	}
	next := tg.NextAuthorizedKey
	if _, err := e.svc.Request(ctx, e.admin, tg.DeviceID, "inventory"); err != nil {
		t.Fatal(err)
	}
	e.svc.Tick(ctx) // neuer Schlüssel noch nicht eingetragen -> alter gilt
	if tg, _ = e.svc.Get(ctx, tg.DeviceID); tg.NextAuthorizedKey != next || tg.LastError != "" {
		t.Fatalf("vorzeitig gewechselt: %+v", tg)
	}
	e.server.authorize(next)
	_, _ = e.svc.Request(ctx, e.admin, tg.DeviceID, "inventory")
	e.svc.Tick(ctx)
	if tg, _ = e.svc.Get(ctx, tg.DeviceID); tg.AuthorizedKey != next || tg.NextAuthorizedKey != "" {
		t.Fatalf("neuer Schlüssel nicht übernommen: %+v", tg)
	}

	// Host-Key zurückgesetzt -> keine Verbindung bis zur neuen Bestätigung
	if _, err := e.svc.ResetHostKey(ctx, e.admin, tg.DeviceID); err != nil {
		t.Fatal(err)
	}
	_, _ = e.svc.Request(ctx, e.admin, tg.DeviceID, "scan")
	before = len(e.server.commands())
	e.svc.Tick(ctx)
	if len(e.server.commands()) != before {
		t.Fatal("Verbindung ohne bestätigten Host-Key")
	}

	// Sperren: Schlüssel werden gelöscht
	if _, err := e.svc.pool.Exec(ctx, "UPDATE device SET revoked_at=now() WHERE id::text=$1", tg.DeviceID); err != nil {
		t.Fatal(err)
	}
	e.svc.Tick(ctx)
	if tg, _ = e.svc.Get(ctx, tg.DeviceID); !tg.KeyWiped || tg.AuthorizedKey != "" {
		t.Fatalf("Schlüssel nicht gelöscht: %+v", tg)
	}
	if _, err := e.svc.Probe(ctx, e.admin, tg.DeviceID); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Prüfung trotz Sperre: %v", err)
	}
	if len(e.host.unknown) > 0 {
		t.Fatalf("unbekannte Befehle: %q", e.host.unknown)
	}

	// Audit-Kette enthält die Vorgänge
	var n int
	_ = e.svc.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'agentless.%'`).Scan(&n)
	if n < 6 {
		t.Fatalf("nur %d Audit-Einträge", n)
	}
}

func TestExpectedFingerprintAndBackoff(t *testing.T) {
	e := setup(t)
	ctx := e.ctx
	ep := e.server.endpoint()
	fp := ssh.FingerprintSHA256(e.server.hostKey.PublicKey())
	tg, err := e.svc.Create(ctx, e.admin, Input{Name: "db01", Address: ep.Address, Port: ep.Port, Username: ep.User, Level: "inventory", HostKeyFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	e.server.authorize(tg.AuthorizedKey)
	pr, err := e.svc.Probe(ctx, e.admin, tg.DeviceID)
	if err != nil || pr.HostKeyStatus != "auto_confirmed" || pr.Target.HostKeyFP != fp {
		t.Fatalf("%v %+v", err, pr)
	}
	// Stufe Inventar: Inventar-Skript ohne Root, Update-Suche ohne apt-get update
	e.svc.Tick(ctx)
	for _, c := range e.server.commands() {
		if strings.Contains(c, "sudo") || strings.Contains(c, "apt-get") {
			t.Fatalf("Root-Befehl in Stufe Inventar: %q", c)
		}
	}
	var src string
	_ = e.svc.pool.QueryRow(ctx, "SELECT source FROM device_update_scan WHERE device_id::text=$1", tg.DeviceID).Scan(&src)
	if !strings.Contains(src, "Paketlisten vom System") {
		t.Fatalf("Quelle: %q", src)
	}

	// nicht erreichbar -> Fehler und Wartezeit
	if _, err := e.svc.Update(ctx, e.admin, tg.DeviceID, Input{Name: "db01", Address: "127.0.0.1", Port: 1, Username: ep.User, Level: "inventory"}); err != nil {
		t.Fatal(err)
	}
	_, _ = e.svc.Request(ctx, e.admin, tg.DeviceID, "inventory")
	e.svc.Tick(ctx)
	tg, _ = e.svc.Get(ctx, tg.DeviceID)
	if tg.FailCount != 1 || tg.LastError == "" || tg.NextTryAt == nil || !tg.NextTryAt.After(time.Now()) {
		t.Fatalf("Backoff: %+v", tg)
	}
}
