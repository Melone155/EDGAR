package security_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

var anna = audit.Actor{Type: "admin", ID: "a1", Name: "anna"}

// recovery erzeugt ein formal gültiges Wiederherstellungskennwort (Blöcke = 11·n).
func recovery(seed int) string {
	var b []string
	for i := 0; i < 8; i++ {
		b = append(b, fmt.Sprintf("%06d", ((seed*7919+i*104729)%65536)*11))
	}
	return strings.Join(b, "-")
}

func TestCheckRecoveryPassword(t *testing.T) {
	if _, err := security.CheckRecoveryPassword(recovery(1)); err != nil {
		t.Fatalf("gültig abgelehnt: %v", err)
	}
	for _, bad := range []string{"", "123456", strings.Replace(recovery(1), "-", " ", 1),
		"000012-000011-000011-000011-000011-000011-000011-000011", // nicht durch 11 teilbar
		"720896-000011-000011-000011-000011-000011-000011-000011", // zu groß
		recovery(1) + "-000011"} {
		if _, err := security.CheckRecoveryPassword(bad); err == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	if id, ok := security.NormalizeProtectorID("{1a2b3c4d-0000-4000-8000-00000000abcd}"); !ok || id != "1A2B3C4D-0000-4000-8000-00000000ABCD" {
		t.Errorf("ID: %s %v", id, ok)
	}
}

type fx struct {
	s    *security.Service
	pool *pgxpool.Pool
	now  time.Time
}

func setup(t *testing.T) *fx {
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{7}, 32)
	s, err := security.New(pool, audit.New(pool, key), key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{s: s, pool: pool, now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	s.Now = func() time.Time { return f.now }
	return f
}

func (f *fx) device(t *testing.T, host, family string) string {
	var id string
	if err := f.pool.QueryRow(context.Background(), "INSERT INTO device (hostname, os_family) VALUES ($1,$2) RETURNING id::text", host, family).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

const pidA = "1A2B3C4D-0000-4000-8000-00000000000A"
const pidB = "9F8E7D6C-0000-4000-8000-00000000000B"

func blState(encrypted bool, percent int, ids ...string) agentproto.SecurityState {
	return agentproto.SecurityState{CollectedAt: "2026-12-10T08:59:00Z", TPM: &agentproto.TPMState{Present: true, Ready: true, Version: "2.0"},
		Volumes:  []agentproto.EncVolume{{Kind: "bitlocker", Mount: "C:", OSVolume: true, Encrypted: encrypted, Percent: percent, Protection: encrypted, Method: "XtsAes256", Protectors: []string{"Tpm", "RecoveryPassword"}, RecoveryIDs: ids}},
		Defender: &agentproto.Defender{Enabled: true, Antivirus: true, RealTime: true, SignatureUpdated: "2026-12-09T20:00:00Z", QuickScanAt: "2026-12-09T12:00:00Z"}}
}

func TestEscrowRevealRotate(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	dev := f.device(t, "PC-0815", "windows")

	// unverschlüsselt, noch keine Schutzvorrichtung
	esc, err := f.s.StoreState(ctx, dev, blState(false, 0))
	if err != nil || len(esc) != 0 {
		t.Fatalf("%v %v", esc, err)
	}
	// ungültige Hinterlegungen
	for _, k := range []agentproto.EscrowKey{
		{Mount: "C:", ProtectorID: "kaputt", RecoveryPassword: recovery(1)},
		{Mount: "C:", ProtectorID: pidA, RecoveryPassword: "000012-000011-000011-000011-000011-000011-000011-000011"},
		{Mount: "", ProtectorID: pidA, RecoveryPassword: recovery(1)},
	} {
		if _, err := f.s.Escrow(ctx, dev, k); !errors.Is(err, security.ErrBadInput) {
			t.Errorf("%+v: %v", k, err)
		}
	}
	pwA := recovery(1)
	ack, err := f.s.Escrow(ctx, dev, agentproto.EscrowKey{Mount: "c:", ProtectorID: "{" + strings.ToLower(pidA) + "}", RecoveryPassword: pwA})
	if err != nil || !ack.Stored || ack.KeyID == "" {
		t.Fatalf("Hinterlegung: %+v %v", ack, err)
	}
	// verschlüsselt gespeichert, nicht im Klartext
	var raw []byte
	_ = f.pool.QueryRow(ctx, "SELECT key_enc || dek_enc FROM bitlocker_key WHERE id=$1::uuid", ack.KeyID).Scan(&raw)
	if bytes.Contains(raw, []byte(pwA)) || bytes.Contains(raw, []byte(pwA[:20])) {
		t.Fatal("Schlüssel im Klartext gespeichert")
	}
	// auch nicht im Audit-Log
	var auditTxt string
	_ = f.pool.QueryRow(ctx, "SELECT string_agg(details::text, ' ') FROM audit_log").Scan(&auditTxt)
	if strings.Contains(auditTxt, pwA[:13]) || !strings.Contains(auditTxt, pidA) {
		t.Fatalf("Audit: %s", auditTxt)
	}

	esc, _ = f.s.StoreState(ctx, dev, blState(true, 100, pidA))
	if len(esc) != 1 || esc[0] != pidA {
		t.Fatalf("hinterlegt: %v", esc)
	}
	d, err := f.s.Device(ctx, dev)
	if err != nil || d.Encryption != "verschlüsselt" || d.Escrow != "ok" || d.Defender != "ok" || d.TPM != "ja" || len(d.Keys) != 1 {
		t.Fatalf("Gerät: %+v %v", d, err)
	}

	// Abruf nur mit Grund, protokolliert
	if _, _, err := f.s.Reveal(ctx, anna, ack.KeyID, "x"); !errors.Is(err, security.ErrBadInput) {
		t.Errorf("ohne Grund: %v", err)
	}
	pw, info, err := f.s.Reveal(ctx, anna, ack.KeyID, "Ticket 4711: Benutzer am Wiederherstellungsbildschirm")
	if err != nil || pw != pwA || info.RevealedCount != 1 || info.Hostname != "PC-0815" {
		t.Fatalf("Abruf: %q %+v %v", pw, info, err)
	}
	var n int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action='security.key_revealed' AND details->>'reason' LIKE 'Ticket 4711%' AND actor_name='anna'").Scan(&n)
	if n != 1 {
		t.Fatalf("Abruf nicht protokolliert (%d)", n)
	}
	if _, _, err := f.s.Reveal(ctx, anna, "00000000-0000-4000-8000-000000000000", "Ticket 1234"); !errors.Is(err, security.ErrNotFound) {
		t.Errorf("unbekannt: %v", err)
	}

	// Suche über die ID vom Wiederherstellungsbildschirm und den Gerätenamen
	if ks, err := f.s.SearchKeys(ctx, "1a2b3c4d"); err != nil || len(ks) != 1 {
		t.Errorf("Suche ID: %v %v", ks, err)
	}
	if ks, _ := f.s.SearchKeys(ctx, "0815"); len(ks) != 1 {
		t.Errorf("Suche Name: %v", ks)
	}
	if _, err := f.s.SearchKeys(ctx, "1a"); !errors.Is(err, security.ErrBadInput) {
		t.Errorf("zu kurz: %v", err)
	}
	if ks, _ := f.s.SearchKeys(ctx, "%%%%"); len(ks) != 0 {
		t.Errorf("Platzhalter nicht maskiert: %v", ks)
	}

	// Rotation: neuer Schlüssel B, A verschwindet -> A ersetzt, bleibt abrufbar
	f.now = f.now.Add(time.Hour)
	if _, err := f.s.Escrow(ctx, dev, agentproto.EscrowKey{Mount: "C:", ProtectorID: pidB, RecoveryPassword: recovery(2)}); err != nil {
		t.Fatal(err)
	}
	esc, _ = f.s.StoreState(ctx, dev, blState(true, 100, pidB))
	if len(esc) != 1 || esc[0] != pidB {
		t.Fatalf("nach Rotation: %v", esc)
	}
	ks, _ := f.s.DeviceKeys(ctx, dev)
	if len(ks) != 2 || ks[0].ProtectorID != pidB || ks[0].RetiredAt != nil || ks[1].RetiredAt == nil {
		t.Fatalf("Schlüssel nach Rotation: %+v", ks)
	}
	if pw, _, err := f.s.Reveal(ctx, anna, ks[1].ID, "alte Sicherung wiederherstellen"); err != nil || pw != pwA {
		t.Errorf("alter Schlüssel: %v", err)
	}

	// gemeldete, aber nicht hinterlegte Schutzvorrichtung -> Hinterlegung fehlt
	_, _ = f.s.StoreState(ctx, dev, blState(true, 100, pidB, "11111111-0000-4000-8000-000000000001"))
	d, _ = f.s.Device(ctx, dev)
	if d.Escrow != "fehlt" {
		t.Errorf("fehlende Hinterlegung nicht erkannt: %s", d.Escrow)
	}

	// verspätete, ältere Meldung überschreibt den neueren Stand nicht
	stale := blState(false, 0, pidB)
	stale.CollectedAt = "2026-12-01T00:00:00Z"
	if esc, err := f.s.StoreState(ctx, dev, stale); err != nil || len(esc) != 1 {
		t.Fatalf("ältere Meldung: %v %v", esc, err)
	}
	if d, _ = f.s.Device(ctx, dev); d.Encryption != "verschlüsselt" {
		t.Errorf("älterer Stand übernommen: %s", d.Encryption)
	}
	if ks, _ := f.s.DeviceKeys(ctx, dev); ks[0].RetiredAt != nil {
		t.Error("ältere Meldung hat Schlüssel als ersetzt markiert")
	}

	// Manipulierte Datenbank: Schlüssel in anderen Datensatz kopiert -> nicht entschlüsselbar
	dev2 := f.device(t, "PC-2", "windows")
	ack2, _ := f.s.Escrow(ctx, dev2, agentproto.EscrowKey{Mount: "C:", ProtectorID: pidA, RecoveryPassword: recovery(3)})
	if _, err := f.pool.Exec(ctx, "UPDATE bitlocker_key SET key_enc = (SELECT key_enc FROM bitlocker_key WHERE id=$1::uuid) WHERE id=$2::uuid", ks[0].ID, ack2.KeyID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Reveal(ctx, anna, ack2.KeyID, "Manipulationstest"); err == nil {
		t.Error("vertauschter Schlüssel entschlüsselt")
	}
}

func TestOverviewEvaluation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	ok := f.device(t, "ok", "windows")
	bad := f.device(t, "schlecht", "windows")
	lin := f.device(t, "linux", "linux")
	f.device(t, "ohne-status", "windows")

	_, _ = f.s.StoreState(ctx, ok, blState(true, 100))
	st := blState(false, 40)
	st.TPM.Present = false
	st.Defender.RealTime = false
	st.Defender.SignatureUpdated = "2026-12-01T00:00:00Z"
	st.Defender.Threats = []agentproto.Threat{{Name: "Trojan:Win32/Test", Active: true}, {Name: "PUA", Active: false}}
	_, _ = f.s.StoreState(ctx, bad, st)
	_, _ = f.s.StoreState(ctx, lin, agentproto.SecurityState{CollectedAt: "2026-12-10T08:00:00Z",
		Volumes: []agentproto.EncVolume{{Kind: "luks", Mount: "/", OSVolume: true, Encrypted: true, Method: "aes-xts-plain64"}, {Kind: "none", Mount: "/data", Encrypted: false}}})

	o, err := f.s.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := security.Overview{Devices: 4, WithState: 3, Windows: 3, DefenderOK: 1, DefenderProblem: 1, SignaturesOld: 1, ActiveThreats: 1, Encrypted: 2, Unencrypted: 1, EscrowMissing: 2, NoTPM: 1}
	if o != want {
		t.Fatalf("Übersicht\n %+v\nerwartet\n %+v", o, want)
	}
	rows, _ := f.s.Devices(ctx)
	by := map[string]security.DeviceRow{}
	for _, r := range rows {
		by[r.Hostname] = r
	}
	if r := by["schlecht"]; r.Defender != "echtzeit-aus" || r.Encryption != "teilweise" || r.ActiveThreats != 1 || r.Threats != 2 || *r.SignatureAge < 9 {
		t.Errorf("schlecht: %+v", r)
	}
	if r := by["linux"]; r.Encryption != "verschlüsselt" || r.EncKind != "luks" || r.Escrow != "–" || r.OtherVolumes != 1 {
		t.Errorf("linux: %+v", r)
	}
	if r := by["ohne-status"]; r.CollectedAt != nil || r.Defender != "–" {
		t.Errorf("ohne Status: %+v", r)
	}
	if _, err := f.s.Device(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, security.ErrNotFound) {
		t.Errorf("unbekannt: %v", err)
	}
}
