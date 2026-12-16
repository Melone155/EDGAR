package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// fakeOS simuliert BitLocker/Defender und protokolliert die Reihenfolge der Aufrufe.
type fakeOS struct {
	mu         sync.Mutex
	calls      []string
	tpm        bool
	encrypted  bool
	percent    int
	protectors []Protector
	next       int
	pin        string
	failEnable error
}

func (f *fakeOS) call(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }

func (f *fakeOS) Collect(context.Context) agentproto.SecurityState {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := []string{}
	for _, p := range f.protectors {
		ids = append(ids, p.ID)
	}
	return agentproto.SecurityState{TPM: &agentproto.TPMState{Present: f.tpm, Ready: f.tpm},
		Volumes: []agentproto.EncVolume{{Kind: "bitlocker", Mount: "C:", OSVolume: true, Encrypted: f.encrypted, Percent: f.percent, RecoveryIDs: ids}}}
}
func (f *fakeOS) DefenderUpdate(context.Context) error { f.call("defender.update"); return nil }
func (f *fakeOS) DefenderScan(_ context.Context, full bool) error {
	f.call(fmt.Sprintf("defender.scan full=%v", full))
	return nil
}
func (f *fakeOS) DefenderConfigure(_ context.Context, s DefenderSettings) error {
	f.call(fmt.Sprintf("defender.config %v %v %s", s.AddPaths, *s.ScheduleDay, s.ScheduleTime))
	return nil
}
func (f *fakeOS) RecoveryProtectors(context.Context, string) ([]Protector, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Protector(nil), f.protectors...), nil
}
func (f *fakeOS) AddRecoveryProtector(context.Context, string) (Protector, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	p := Protector{ID: fmt.Sprintf("0000000%d-0000-4000-8000-000000000000", f.next), Password: fmt.Sprintf("pw-%d", f.next)}
	f.protectors = append(f.protectors, p)
	f.calls = append(f.calls, "add "+p.ID)
	return p, nil
}
func (f *fakeOS) RemoveProtector(_ context.Context, _, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, p := range f.protectors {
		if p.ID == id {
			f.protectors = append(f.protectors[:i], f.protectors[i+1:]...)
		}
	}
	f.calls = append(f.calls, "remove "+id)
	return nil
}
func (f *fakeOS) EnableBitLocker(_ context.Context, mount string, o EnableOptions) error {
	if f.failEnable != nil {
		return f.failEnable
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pin = o.PIN
	f.percent = 1
	f.calls = append(f.calls, fmt.Sprintf("enable %s %s used=%v pin=%v", mount, o.Method, o.UsedSpaceOnly, o.PIN != ""))
	return nil
}
func (f *fakeOS) SuspendBitLocker(_ context.Context, m string, n int) error {
	f.call(fmt.Sprintf("suspend %s %d", m, n))
	return nil
}
func (f *fakeOS) ResumeBitLocker(_ context.Context, m string) error {
	f.call("resume " + m)
	return nil
}

// fakeServer simuliert die Hinterlegung.
type fakeServer struct {
	os      *fakeOS
	mu      sync.Mutex
	keys    map[string]string
	fail    bool
	reports int
}

func (s *fakeServer) SecurityState(_ context.Context, st agentproto.SecurityState) (*agentproto.SecurityStateAck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports++
	ack := &agentproto.SecurityStateAck{}
	for id := range s.keys {
		ack.Escrowed = append(ack.Escrowed, id)
	}
	return ack, nil
}
func (s *fakeServer) SecurityEscrow(_ context.Context, k agentproto.EscrowKey) (*agentproto.EscrowAck, error) {
	s.os.call("escrow " + k.ProtectorID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, errors.New("Server nicht erreichbar")
	}
	if s.keys == nil {
		s.keys = map[string]string{}
	}
	s.keys[k.ProtectorID] = k.RecoveryPassword
	return &agentproto.EscrowAck{Stored: true, KeyID: "k"}, nil
}

func newFx(tpm bool) (*Manager, *fakeOS, *fakeServer) {
	o := &fakeOS{tpm: tpm}
	s := &fakeServer{os: o}
	return &Manager{Backend: s, Platform: o}, o, s
}

func idx(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestEnableEscrowsBeforeEncrypting(t *testing.T) {
	m, o, s := newFx(true)
	msg, err := m.SecurityAction(context.Background(), "bitlocker.enable", map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ie, ix := idx(o.calls, "escrow "), idx(o.calls, "enable ")
	if ie < 0 || ix < 0 || ie > ix {
		t.Fatalf("Reihenfolge falsch: %v", o.calls)
	}
	if o.calls[ix] != "enable C: XtsAes256 used=true pin=false" || !strings.Contains(msg, "aktiviert") || s.keys[o.protectors[0].ID] != "pw-1" {
		t.Errorf("%v / %s / %v", o.calls, msg, s.keys)
	}
	if s.reports == 0 {
		t.Error("Status nach Aktion nicht gemeldet")
	}
}

func TestEnableNoEscrowNoEncryption(t *testing.T) {
	m, o, s := newFx(true)
	s.fail = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // keine Wartezeiten zwischen den Versuchen
	_, err := m.enable(ctx, map[string]any{}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "NICHT gestartet") {
		t.Fatalf("Fehler erwartet: %v", err)
	}
	if idx(o.calls, "enable ") >= 0 {
		t.Fatalf("trotz fehlender Hinterlegung verschlüsselt: %v", o.calls)
	}
}

func TestEnableWithoutTPM(t *testing.T) {
	m, o, _ := newFx(false)
	_, err := m.SecurityAction(context.Background(), "bitlocker.enable", map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "TPM") || idx(o.calls, "add ") >= 0 {
		t.Fatalf("ohne TPM: %v %v", err, o.calls)
	}
}

func TestEnableWithPIN(t *testing.T) {
	m, o, _ := newFx(true)
	var asked string
	m.PIN = func(_ context.Context, mount string, minLen int) (string, error) {
		asked = mount
		return "12345678", nil
	}
	if _, err := m.SecurityAction(context.Background(), "bitlocker.enable", map[string]any{"protector": "tpmpin", "method": "XtsAes128", "usedSpaceOnly": false}, nil); err != nil {
		t.Fatal(err)
	}
	if asked != "C:" || o.pin != "12345678" || idx(o.calls, "enable C: XtsAes128 used=false pin=true") < 0 {
		t.Errorf("%s %s %v", asked, o.pin, o.calls)
	}
	// PIN-Dialog abgebrochen / ungültig -> keine Verschlüsselung
	for _, pf := range []PINPrompt{
		func(context.Context, string, int) (string, error) { return "", errors.New("abgebrochen") },
		func(context.Context, string, int) (string, error) { return "12ab", nil },
	} {
		m2, o2, _ := newFx(true)
		m2.PIN = pf
		if _, err := m2.SecurityAction(context.Background(), "bitlocker.enable", map[string]any{"protector": "tpmpin"}, nil); err == nil || idx(o2.calls, "enable ") >= 0 {
			t.Errorf("PIN-Fehler nicht abgefangen: %v %v", err, o2.calls)
		}
		// Schlüssel ist trotzdem hinterlegt (vor der PIN-Abfrage)
		if idx(o2.calls, "escrow ") < 0 {
			t.Errorf("keine Hinterlegung: %v", o2.calls)
		}
	}
}

func TestAlreadyEncryptedEscrowsExisting(t *testing.T) {
	m, o, s := newFx(true)
	o.encrypted, o.percent = true, 100
	o.protectors = []Protector{{ID: "AAAAAAAA-0000-4000-8000-000000000000", Password: "alt"}}
	msg, err := m.SecurityAction(context.Background(), "bitlocker.enable", map[string]any{}, nil)
	if err != nil || !strings.Contains(msg, "bereits verschlüsselt") || s.keys["AAAAAAAA-0000-4000-8000-000000000000"] != "alt" || idx(o.calls, "enable ") >= 0 {
		t.Fatalf("%s %v %v %v", msg, err, s.keys, o.calls)
	}
}

func TestReportEscrowsMissing(t *testing.T) {
	m, o, s := newFx(true)
	o.encrypted = true
	o.protectors = []Protector{{ID: "BBBBBBBB-0000-4000-8000-000000000000", Password: "vorhanden"}}
	if err := m.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.keys["BBBBBBBB-0000-4000-8000-000000000000"] != "vorhanden" {
		t.Fatalf("nicht nachhinterlegt: %v", s.keys)
	}
	n := len(o.calls)
	_ = m.Report(context.Background())
	if len(o.calls) != n {
		t.Errorf("bereits hinterlegter Schlüssel erneut gesendet: %v", o.calls[n:])
	}
}

func TestRotate(t *testing.T) {
	m, o, s := newFx(true)
	o.encrypted = true
	o.protectors = []Protector{{ID: "OLD00000-0000-4000-8000-000000000000", Password: "alt"}}
	msg, err := m.SecurityAction(context.Background(), "bitlocker.rotate", map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ie, ir := idx(o.calls, "escrow 00000001"), idx(o.calls, "remove OLD")
	if ie < 0 || ir < 0 || ie > ir || len(o.protectors) != 1 || !strings.Contains(msg, "1 alte entfernt") || s.keys["00000001-0000-4000-8000-000000000000"] != "pw-1" {
		t.Fatalf("%v %v %s", o.calls, o.protectors, msg)
	}
	// Hinterlegung scheitert -> neuer Schlüssel wieder weg, alter bleibt
	m2, o2, s2 := newFx(true)
	o2.encrypted = true
	o2.protectors = []Protector{{ID: "OLD00000-0000-4000-8000-000000000000", Password: "alt"}}
	s2.fail = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m2.rotate(ctx, map[string]any{}, func(string) {}); err == nil {
		t.Fatal("Fehler erwartet")
	}
	if len(o2.protectors) != 1 || o2.protectors[0].ID != "OLD00000-0000-4000-8000-000000000000" {
		t.Fatalf("alter Schlüssel verloren: %v %v", o2.protectors, o2.calls)
	}
}

func TestDefenderAndSuspend(t *testing.T) {
	m, o, _ := newFx(true)
	ctx := context.Background()
	if _, err := m.SecurityAction(ctx, "defender.scan", map[string]any{"scanType": "full"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SecurityAction(ctx, "defender.settings", map[string]any{"addPaths": []any{`C:\Build`, " "}, "scheduleDay": "sat", "scheduleTime": "02:30"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]any{{"scheduleTime": "25:00"}, {"scheduleDay": "montag"}, {"addPaths": []any{"a\nb"}}} {
		if _, err := m.SecurityAction(ctx, "defender.settings", bad, nil); err == nil {
			t.Errorf("%v angenommen", bad)
		}
	}
	if _, err := m.SecurityAction(ctx, "bitlocker.suspend", map[string]any{"rebootCount": float64(2)}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SecurityAction(ctx, "bitlocker.suspend", map[string]any{"drive": "C:\\; rm"}, nil); err == nil {
		t.Error("ungültiges Laufwerk angenommen")
	}
	want := []string{"defender.scan full=true", `defender.config [C:\Build] 7 02:30`, "suspend C: 2"}
	got := []string{}
	for _, c := range o.calls {
		if !strings.HasPrefix(c, "escrow") {
			got = append(got, c)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("Aufrufe: %v", got)
	}
}
