package osd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/osd/dhcp"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

type fx struct {
	s    *Service
	rt   *Runtime
	ts   *httptest.Server
	now  time.Time
	dir  string
	agnt string
}

func write(t *testing.T, p string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) *fx {
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{3}, 32)
	dir := t.TempDir()
	// Medien wie vom Administrator abgelegt (Schreibweise bewusst gemischt)
	for _, f := range []string{"bootmgfw.efi", "BCD", "boot.sdi", "boot.wim"} {
		write(t, filepath.Join(dir, "WinPE", "win11", f), "pe:"+f)
	}
	write(t, filepath.Join(dir, "windows", "win11-24h2", "install.wim"), strings.Repeat("W", 10000))
	for _, f := range []string{"shimx64.efi", "grubx64.efi", "vmlinuz", "initrd", "ubuntu-24.04.1-live-server-amd64.iso"} {
		write(t, filepath.Join(dir, "linux", "ubuntu-24.04", f), "u:"+f)
	}
	for _, f := range []string{"shimx64.efi", "grubx64.efi", "linux", "initrd.gz"} {
		write(t, filepath.Join(dir, "linux", "debian-12", f), "d:"+f)
	}
	write(t, filepath.Join(dir, "linux", "kaputt", "shimx64.efi"), "x")
	write(t, filepath.Join(dir, "drivers", "Dell", "Latitude 5450", "net", "e1d.inf"), "[Version]")
	write(t, filepath.Join(dir, "drivers", "Dell", "Latitude 5450", "net", "e1d.sys"), "bin")
	agent := filepath.Join(t.TempDir(), "agent.msi")
	write(t, agent, "MSI")

	s, err := New(pool, audit.New(pool, key), key, dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{s: s, now: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC), dir: dir, agnt: agent}
	s.Now = func() time.Time { return f.now }
	f.rt = &Runtime{S: s, IP: net.ParseIP("192.168.50.10"),
		Bootstrap:    func(context.Context) (string, error) { return "Qk9PVFNUUkFQ", nil },
		AgentPackage: func(_ context.Context, osName, format string) (string, error) { return agent, nil },
		AptProxy:     func(context.Context) string { return "" },
		Enroll: func(ctx context.Context, desc string) (string, string, error) {
			var id string
			err := pool.QueryRow(ctx, `INSERT INTO enrollment_token (token_hash, description, created_by, expires_at, max_uses) VALUES ($1,$2,'osd',now()+interval '2 days',1) RETURNING id::text`,
				[]byte(desc+time.Now().String()), desc).Scan(&id)
			return "pt_einmal_" + id[:8], id, err
		}}
	f.ts = httptest.NewServer(f.rt.Handler())
	t.Cleanup(f.ts.Close)
	f.rt.Base = f.ts.URL
	return f
}

func pxe(t *testing.T, mac string, mt byte, arch uint16, vc string) *dhcp.Packet {
	hw, _ := net.ParseMAC(mac)
	p := &dhcp.Packet{Op: 1, HType: 1, HLen: 6, XID: 42, CHAddr: hw, Options: map[byte][]byte{dhcp.OptMessageType: {mt},
		dhcp.OptVendorClass: []byte(vc), dhcp.OptClientArch: {byte(arch >> 8), byte(arch)}}}
	b, _ := p.Marshal()
	back, err := dhcp.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return back
}

func get(t *testing.T, u string, hdr ...string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func TestTemplatesAndMedia(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	ms, err := f.s.MediaList()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Medium{}
	for _, m := range ms {
		by[m.Path] = m
	}
	if m := by["winpe/win11"]; !m.OK || m.Kind != "winpe" {
		t.Errorf("WinPE: %+v", m)
	}
	if m := by["linux/ubuntu-24.04"]; !m.OK || m.Distro != "ubuntu" || m.ISO == "" || m.Kernel != "vmlinuz" {
		t.Errorf("Ubuntu: %+v", m)
	}
	if m := by["linux/debian-12"]; !m.OK || m.Distro != "debian" || m.Kernel != "linux" || m.Initrd != "initrd.gz" {
		t.Errorf("Debian: %+v", m)
	}
	if m := by["linux/kaputt"]; m.OK || len(m.Problems) < 3 {
		t.Errorf("unvollständig: %+v", m)
	}
	if m := by["windows/win11-24h2"]; !m.OK || m.Image != "install.wim" {
		t.Errorf("Windows: %+v", m)
	}
	if m := by["drivers/Dell/Latitude 5450"]; !m.OK {
		t.Errorf("Treiber: %+v", m)
	}
	if d := f.s.driverDir("Dell Inc.", "Latitude 5450 (Intel vPro)"); d != "drivers/Dell/Latitude 5450" {
		t.Errorf("Treiberzuordnung: %q", d)
	}
	for _, bad := range []Template{
		{Name: "", OS: "windows"},
		{Name: "x", OS: "windows", BootMedia: "linux/ubuntu-24.04", ImageMedia: "windows/a", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "admin"},
		{Name: "x", OS: "windows", BootMedia: "winpe/win11", ImageMedia: "windows/a", Locale: "de-DE", Keyboard: "de", Timezone: "Mars/X", AdminUser: "admin"},
		{Name: "x", OS: "debian", BootMedia: "linux/debian-12", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "root"},
		{Name: "x", OS: "debian", BootMedia: "linux/../etc", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "admin"},
	} {
		if _, err := f.s.SaveTemplate(ctx, anna, bad); !errors.Is(err, ErrBadInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	tp, err := f.s.SaveTemplate(ctx, anna, Template{Name: "Debian 12 Server", OS: "debian", BootMedia: "linux/debian-12", ImageMedia: "windows/x", ProductKey: "X", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"})
	if err != nil || tp.ImageMedia != "" || tp.ProductKey != "" {
		t.Fatalf("%+v %v", tp, err)
	}
	if _, err := f.s.SaveTemplate(ctx, anna, Template{Name: "Debian 12 Server", OS: "debian", BootMedia: "linux/debian-12", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"}); !errors.Is(err, ErrConflict) {
		t.Errorf("doppelter Name: %v", err)
	}
	if _, err := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "00:11:22:33:44:55", Hostname: "srv", TemplateID: tp.ID}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DeleteTemplate(ctx, anna, tp.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("benutzte Vorlage gelöscht: %v", err)
	}
	// Pfadschutz
	if _, err := f.s.Resolve("windows/win11-24h2/install.wim", "winpe", "linux"); err == nil {
		t.Error("Image über Bootpfad erreichbar")
	}
	if _, err := f.s.Resolve("winpe/../windows/win11-24h2/install.wim", "winpe"); err == nil {
		t.Error("Pfad außerhalb")
	}
}

func TestWindowsDeployment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tp, err := f.s.SaveTemplate(ctx, anna, Template{Name: "Windows 11", OS: "windows", BootMedia: "winpe/win11", ImageMedia: "windows/win11-24h2", ImageIndex: 3,
		Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin", InstallDrivers: true})
	if err != nil {
		t.Fatal(err)
	}
	// ungültige Zuweisungen
	for _, bad := range []NewAssignment{{Hostname: "PC1", TemplateID: tp.ID}, {MAC: "xx", Hostname: "PC1", TemplateID: tp.ID},
		{MAC: "00:15:5d:0a:0b:0c", Hostname: "VIEL-ZU-LANGER-NAME", TemplateID: tp.ID}, {MAC: "00:15:5d:0a:0b:0c", Hostname: "PC1", TemplateID: tp.ID, ODJ: "kein base64 !!"}} {
		if _, err := f.s.CreateAssignment(ctx, anna, bad); !errors.Is(err, ErrBadInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	a, err := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "00-15-5D-0A-0B-0C", Hostname: "PC-0815", TemplateID: tp.ID, ODJ: "QUJDREVGR0g="})
	if err != nil || a.MAC != "00:15:5d:0a:0b:0c" || a.State != StatePending || !a.DomainJoin {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "00:15:5d:0a:0b:0c", Hostname: "PC-2", TemplateID: tp.ID}); !errors.Is(err, ErrConflict) {
		t.Errorf("zweite offene Zuweisung: %v", err)
	}

	// PXE: unbekanntes Gerät -> keine Antwort, aber gesehen
	if b := f.rt.DHCPBoot(ctx, pxe(t, "aa:bb:cc:dd:ee:ff", dhcp.Discover, dhcp.ArchEFIx64, "PXEClient:Arch:00007")); b != nil {
		t.Fatal("unbekanntes Gerät beantwortet")
	}
	if seen, _ := f.s.SeenClients(ctx); len(seen) != 1 || seen[0].MAC != "aa:bb:cc:dd:ee:ff" || seen[0].Arch != 7 {
		t.Errorf("gesehen: %+v", seen)
	}
	// BIOS -> keine Antwort, Hinweis
	if b := f.rt.DHCPBoot(ctx, pxe(t, "00:15:5d:0a:0b:0c", dhcp.Discover, dhcp.ArchBIOS, "PXEClient:Arch:00000")); b != nil {
		t.Fatal("BIOS beantwortet")
	}
	// UEFI x64 -> Windows-bootmgr mit BCD
	b := f.rt.DHCPBoot(ctx, pxe(t, "00:15:5d:0a:0b:0c", dhcp.Discover, dhcp.ArchEFIx64, "PXEClient:Arch:00007"))
	if b == nil || b.File != "winpe/win11/bootmgfw.efi" || b.BCDPath != `\winpe\win11\BCD` || !b.ServerIP.Equal(net.ParseIP("192.168.50.10")) {
		t.Fatalf("Boot: %+v", b)
	}
	// TFTP: bootmgr fragt mit Backslashes und anderer Schreibweise
	tf, err := f.rt.TFTPOpen(&net.UDPAddr{IP: net.ParseIP("192.168.50.77")}, "WINPE/Win11/bcd")
	if err != nil || tf.Size != int64(len("pe:BCD")) {
		t.Fatalf("TFTP BCD: %v", err)
	}
	tf.Close()
	if _, err := f.rt.TFTPOpen(&net.UDPAddr{IP: net.ParseIP("192.168.50.77")}, "windows/win11-24h2/install.wim"); err == nil {
		t.Error("Image per TFTP")
	}

	// WinPE fragt den Plan an (mehrere MACs, Hersteller/Modell)
	body, _ := json.Marshal(map[string]any{"macs": []string{"11:22:33:44:55:66", "00:15:5D:0A:0B:0C"}, "uuid": "", "manufacturer": "Dell Inc.", "model": "Latitude 5450", "serial": "ABC123"})
	resp, err := http.Post(f.ts.URL+"/osd/v1/winpe/plan", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("Plan: %v %v", err, resp.Status)
	}
	var plan Plan
	_ = json.NewDecoder(resp.Body).Decode(&plan)
	resp.Body.Close()
	if plan.Hostname != "PC-0815" || plan.ImageIndex != 3 || plan.ImageFile != "install.wim" || plan.DriversPath != "drivers/Dell/Latitude 5450" || !strings.HasPrefix(plan.ImageURL, f.ts.URL+"/osd/t/") {
		t.Fatalf("Plan: %+v", plan)
	}
	if st, _, _ := get(t, f.ts.URL+"/osd/t/falsch-falsch-falsch-falsch/unattend.xml"); st != 403 {
		t.Errorf("falsches Token: %d", st)
	}
	st, ua, _ := get(t, plan.UnattendURL)
	if st != 200 || !strings.Contains(string(ua), "<ComputerName>PC-0815</ComputerName>") || !strings.Contains(string(ua), "<AccountData>QUJDREVGR0g=</AccountData>") {
		t.Fatalf("unattend: %d %s", st, ua)
	}
	// Image mit Range (Fortsetzen)
	st, part, _ := get(t, plan.ImageURL, "Range", "bytes=100-199")
	if st != 206 || len(part) != 100 {
		t.Errorf("Range: %d %d", st, len(part))
	}
	st, z, _ := get(t, plan.DriversURL)
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if st != 200 || err != nil || len(zr.File) != 2 {
		t.Fatalf("Treiber-ZIP: %d %v", st, err)
	}
	if st, _, _ := get(t, plan.ImageURL[:strings.LastIndex(plan.ImageURL, "/")]+"/drivers.zip?path="+url.QueryEscape("winpe/win11")); st != 404 {
		t.Errorf("ZIP außerhalb drivers/: %d", st)
	}
	st, sc, _ := get(t, plan.SetupURL)
	if st != 200 || !strings.Contains(string(sc), "ENROLLTOKEN=pt_einmal_") || !strings.Contains(string(sc), "BOOTSTRAP=Qk9PVFNUUkFQ") {
		t.Fatalf("SetupComplete: %d %s", st, sc)
	}
	// zweiter Abruf liefert dasselbe Registrierungstoken (kein zweites Token)
	_, sc2, _ := get(t, plan.SetupURL)
	if string(sc2) != string(sc) {
		t.Error("Registrierungstoken neu erzeugt")
	}
	if st, msi, _ := get(t, plan.AgentURL); st != 200 || string(msi) != "MSI" {
		t.Errorf("Agent: %d", st)
	}
	// Fortschritt (JSON und Formular)
	pj, _ := json.Marshal(map[string]any{"stage": "installing", "percent": 55, "message": "Image wird angewendet"})
	if r, _ := http.Post(plan.ProgressURL, "application/json", bytes.NewReader(pj)); r.StatusCode != 204 {
		t.Fatalf("Fortschritt: %s", r.Status)
	}
	if r, _ := http.PostForm(plan.ProgressURL, url.Values{"stage": {"finalizing"}, "message": {"Agent wird installiert"}}); r.StatusCode != 204 {
		t.Fatalf("Fortschritt (Formular): %s", r.Status)
	}
	got, _ := f.s.Assignment(ctx, a.ID)
	if got.State != StateFinalizing || got.Progress != 90 || got.Message != "Agent wird installiert" || got.StartedAt == nil {
		t.Fatalf("Zustand: %+v", got)
	}
	// nach dem Image kein PXE mehr (Festplatte startet)
	if b := f.rt.DHCPBoot(ctx, pxe(t, "00:15:5d:0a:0b:0c", dhcp.Discover, dhcp.ArchEFIx64, "PXEClient:Arch:00007")); b != nil {
		t.Error("PXE trotz laufender Installation beantwortet")
	}
	// Agent registriert sich mit dem Einmal-Token -> fertig
	var tid string
	_ = f.s.pool.QueryRow(ctx, "SELECT enroll_token_id::text FROM osd_assignment WHERE id::text=$1", a.ID).Scan(&tid)
	if _, err := f.s.pool.Exec(ctx, "INSERT INTO device (hostname, os_family, enrolled_token) VALUES ('PC-0815','windows',$1)", tid); err != nil {
		t.Fatal(err)
	}
	if n, err := f.s.CheckCompleted(ctx); err != nil || n != 1 {
		t.Fatalf("Abschluss: %d %v", n, err)
	}
	got, _ = f.s.Assignment(ctx, a.ID)
	if got.State != StateDone || got.Progress != 100 || got.DeviceID == nil {
		t.Fatalf("fertig: %+v", got)
	}
	if st, _, _ := get(t, plan.UnattendURL); st != 403 {
		t.Errorf("Token nach Abschluss noch gültig: %d", st)
	}
	evs, _ := f.s.Events(ctx, a.ID)
	var stages []string
	for _, e := range evs {
		stages = append(stages, e.Stage)
	}
	if j := strings.Join(stages, ","); !strings.Contains(j, "angelegt") || !strings.Contains(j, "nicht unterstützt") || !strings.Contains(j, "Netzwerkstart") || !strings.HasSuffix(j, "fertig") {
		t.Errorf("Ereignisse: %s", j)
	}
	// Kennwort abrufen (mit Grund, protokolliert)
	if _, _, err := f.s.RevealPassword(ctx, anna, a.ID, "x"); !errors.Is(err, ErrBadInput) {
		t.Errorf("ohne Grund: %v", err)
	}
	user, pw, err := f.s.RevealPassword(ctx, anna, a.ID, "Ticket 99: Erstanmeldung")
	if err != nil || user != "lokaladmin" || len(pw) != 20 {
		t.Fatalf("Kennwort: %s %v", user, err)
	}
	if strings.Contains(string(ua), pw) {
		t.Fatal("Kennwort im Klartext in der unattend.xml")
	}
	// Wiederholen: neues Token, altes ungültig
	a2, err := f.s.Retry(ctx, anna, a.ID)
	if err != nil || a2.State != StatePending {
		t.Fatalf("Wiederholen: %+v %v", a2, err)
	}
	if _, pw2, _ := f.s.RevealPassword(ctx, anna, a.ID, "Ticket 100: neu"); pw2 == pw {
		t.Error("Kennwort beim Wiederholen nicht erneuert")
	}
	if err := f.s.Cancel(ctx, anna, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Cancel(ctx, anna, a.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("zweimal abbrechen: %v", err)
	}
	if err := f.s.DeleteAssignment(ctx, anna, a.ID); err != nil {
		t.Fatal(err)
	}
}

// Antwortdateien gehen nur an die erste Adresse; andere werden abgewiesen und gemeldet.
func TestAnswersBoundToFirstAddress(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tp, _ := f.s.SaveTemplate(ctx, anna, Template{Name: "W", OS: "windows", BootMedia: "winpe/win11", ImageMedia: "windows/win11-24h2", ImageIndex: 1,
		Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"})
	a, err := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "00:15:5d:0a:0b:0c", Hostname: "PC-1", TemplateID: tp.ID})
	if err != nil {
		t.Fatal(err)
	}
	h := f.rt.Handler()
	do := func(method, ip, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	plan := func(ip string) (int, string) {
		w := do("POST", ip, "/osd/v1/winpe/plan", `{"macs":["00:15:5d:0a:0b:0c"]}`)
		var p Plan
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return w.Code, "/osd/t/" + p.Token + "/"
	}
	// Vor der ersten Antwortdatei darf sich die Adresse noch ändern (Neustart von WinPE).
	if st, _ := plan("10.0.0.5"); st != 200 {
		t.Fatal(st)
	}
	st, u := plan("10.0.0.6")
	if st != 200 || do("GET", "10.0.0.6", u+"unattend.xml", "").Code != 200 || do("GET", "10.0.0.6", u+"setupcomplete.cmd", "").Code != 200 {
		t.Fatal("rechtmäßiger Abruf abgewiesen")
	}
	for _, file := range []string{"unattend.xml", "setupcomplete.cmd"} {
		if w := do("GET", "10.0.0.66", u+file, ""); w.Code != 403 || strings.Contains(w.Body.String(), "pt_") {
			t.Errorf("%s an fremde Adresse: %d", file, w.Code)
		}
	}
	if st, _ := plan("10.0.0.66"); st != 403 {
		t.Errorf("Plan an fremde Adresse: %d", st)
	}
	if st, _ := plan("10.0.0.6"); st != 200 {
		t.Errorf("Plan an gebundene Adresse: %d", st)
	}
	evs, _ := f.s.Events(ctx, a.ID)
	n := 0
	for _, e := range evs {
		if e.Stage == "Warnung" && strings.Contains(e.Message, "10.0.0.66") && strings.Contains(e.Message, "10.0.0.6.") {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d Warnungen: %+v", n, evs)
	}
	if err := f.s.Cancel(ctx, anna, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Retry(ctx, anna, a.ID); err != nil {
		t.Fatal(err)
	}
	if st, u = plan("10.0.0.7"); st != 200 || do("GET", "10.0.0.7", u+"unattend.xml", "").Code != 200 {
		t.Error("nach Wiederholen noch gebunden")
	}
}

// Der Linux-Installer darf zwischen Antwortdatei und Abschlussskript einmal die Adresse wechseln.
func TestLinuxAddressChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tp, _ := f.s.SaveTemplate(ctx, anna, Template{Name: "U", OS: "ubuntu", BootMedia: "linux/ubuntu-24.04", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"})
	a, err := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "52:54:00:12:34:56", Hostname: "srv-01", TemplateID: tp.ID})
	if err != nil {
		t.Fatal(err)
	}
	x, err := f.rt.forBoot(ctx, "52:54:00:12:34:56", "")
	if err != nil {
		t.Fatal(err)
	}
	h := f.rt.Handler()
	for i, c := range []struct {
		ip, file string
		want     int
	}{
		{"10.0.0.5", "user-data", 200}, {"10.0.0.66", "user-data", 403}, {"10.0.0.6", "finish.sh", 200},
		{"10.0.0.6", "finish.sh", 200}, {"10.0.0.66", "finish.sh", 403}, {"10.0.0.5", "finish.sh", 403},
	} {
		req := httptest.NewRequest("GET", "/osd/t/"+x.sec.Token+"/"+c.file, nil)
		req.RemoteAddr = c.ip + ":40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%d %s von %s: %d statt %d", i, c.file, c.ip, w.Code, c.want)
		}
	}
	if cfg, _ := f.rt.virtualGrub(ctx, "10.0.0.66", "grub/edgar-52:54:00:12:34:56.cfg", ""); cfg != LocalBootGrub {
		t.Error("Bootmenü mit Token an fremde Adresse")
	}
	evs, _ := f.s.Events(ctx, a.ID)
	changed := false
	for _, e := range evs {
		changed = changed || strings.Contains(e.Message, "gewechselt: 10.0.0.5 → 10.0.0.6")
	}
	if !changed {
		t.Errorf("Wechsel nicht gemeldet: %+v", evs)
	}
}

func TestLinuxDeployment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tp, _ := f.s.SaveTemplate(ctx, anna, Template{Name: "Ubuntu 24.04", OS: "ubuntu", BootMedia: "linux/ubuntu-24.04", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"})
	a, err := f.s.CreateAssignment(ctx, anna, NewAssignment{UUID: "{11223344-5566-7788-99aa-bbccddeeff00}", MAC: "52:54:00:12:34:56", Hostname: "srv-01", TemplateID: tp.ID})
	if err != nil {
		t.Fatal(err)
	}
	// HTTP-Boot: URL der shim
	b := f.rt.DHCPBoot(ctx, pxe(t, "52:54:00:12:34:56", dhcp.Discover, dhcp.ArchEFIx64HTTP, "HTTPClient:Arch:00016"))
	if b == nil || b.File != f.ts.URL+"/osd/boot/linux/ubuntu-24.04/shimx64.efi" {
		t.Fatalf("HTTP-Boot: %+v", b)
	}
	// HTTP-Boot: GRUB lädt die gerätespezifische Konfiguration per HTTP (MAC mit Doppelpunkten)
	if st, hc, _ := get(t, f.ts.URL+"/osd/boot/grub/edgar-52:54:00:12:34:56.cfg"); st != 200 || !strings.Contains(string(hc), "linux /osd/boot/linux/ubuntu-24.04/vmlinuz") {
		t.Fatalf("grub.cfg per HTTP: %d %s", st, hc)
	}
	if st, shim, _ := get(t, b.File); st != 200 || string(shim) != "u:shimx64.efi" {
		t.Fatalf("shim: %d", st)
	}
	// PXE/TFTP: allgemeine grub.cfg und gerätespezifische (MAC)
	tf, _ := f.rt.TFTPOpen(&net.UDPAddr{IP: net.ParseIP("10.0.0.5")}, "grub/grub.cfg")
	gen, _ := io.ReadAll(io.NewSectionReader(tf.R, 0, tf.Size))
	if !strings.Contains(string(gen), "edgar-$net_default_mac.cfg") {
		t.Errorf("allgemein: %s", gen)
	}
	tf, _ = f.rt.TFTPOpen(&net.UDPAddr{IP: net.ParseIP("10.0.0.5")}, "grub/edgar-52:54:00:12:34:56.cfg")
	cfg, _ := io.ReadAll(io.NewSectionReader(tf.R, 0, tf.Size))
	if !strings.Contains(string(cfg), "linux /linux/ubuntu-24.04/vmlinuz ip=dhcp") || !strings.Contains(string(cfg), "/osd/t/") {
		t.Fatalf("GRUB: %s", cfg)
	}
	// unbekannte MAC -> lokal starten
	tf, _ = f.rt.TFTPOpen(&net.UDPAddr{IP: net.ParseIP("10.0.0.6")}, "grub/grub.cfg-01-de-ad-be-ef-00-01")
	if loc, _ := io.ReadAll(io.NewSectionReader(tf.R, 0, tf.Size)); string(loc) != LocalBootGrub {
		t.Errorf("unbekannt: %s", loc)
	}
	// Installer holt user-data/meta-data über das Token aus der grub.cfg
	i := strings.Index(string(cfg), ";s=") + 3
	seed := string(cfg)[i : i+strings.Index(string(cfg)[i:], `"`)]
	st, ud, _ := get(t, seed+"user-data")
	if st != 200 || !strings.Contains(string(ud), `hostname: "srv-01"`) {
		t.Fatalf("user-data: %d %s", st, ud)
	}
	if st, md, _ := get(t, seed+"meta-data"); st != 200 || !strings.Contains(string(md), "instance-id: edgar-"+a.ID) {
		t.Errorf("meta-data: %d", st)
	}
	if st, _, _ := get(t, seed+"unattend.xml"); st != 404 {
		t.Errorf("Windows-Datei für Linux: %d", st)
	}
	st, fin, _ := get(t, seed+"finish.sh")
	if st != 200 || !strings.Contains(string(fin), `"token":"pt_einmal_`) {
		t.Fatalf("finish.sh: %d %s", st, fin)
	}
	if st, deb, _ := get(t, seed+"agent.deb"); st != 200 || string(deb) != "MSI" {
		t.Errorf("Agent: %d", st)
	}
	got, _ := f.s.Assignment(ctx, a.ID)
	if got.State != StateFinalizing {
		t.Errorf("Zustand: %s", got.State)
	}
	// Abrufgrenze für Antwortdateien
	for i := 0; i < MaxAnswerFetches*3; i++ {
		get(t, seed+"user-data")
	}
	if st, _, _ := get(t, seed+"user-data"); st != 403 {
		t.Errorf("Abrufgrenze: %d", st)
	}
	// hängt ohne Registrierung -> nach 4 h fehlgeschlagen
	f.now = f.now.Add(5 * time.Hour)
	if _, err := f.s.CheckCompleted(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.Assignment(ctx, a.ID); got.State != StateFailed || !strings.Contains(got.Message, "4 Stunden") {
		t.Errorf("Zeitlimit: %+v", got)
	}
	// abgelaufene, nie gestartete Zuweisung
	b2, _ := f.s.CreateAssignment(ctx, anna, NewAssignment{MAC: "52:54:00:aa:bb:cc", Hostname: "srv-02", TemplateID: tp.ID, ValidDays: 1})
	f.now = f.now.Add(48 * time.Hour)
	_, _ = f.s.CheckCompleted(ctx)
	if got, _ := f.s.Assignment(ctx, b2.ID); got.State != StateCanceled {
		t.Errorf("abgelaufen: %+v", got)
	}
	if bb := f.rt.DHCPBoot(ctx, pxe(t, "52:54:00:aa:bb:cc", dhcp.Discover, dhcp.ArchEFIx64, "PXEClient:Arch:00007")); bb != nil {
		t.Error("abgelaufene Zuweisung beantwortet")
	}
}
