package restorecheck

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/auth"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/pki"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

func totpNow(secretB32 string) string {
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix())/30)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	s := m.Sum(nil)
	off := s[len(s)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[off:off+4])&0x7fffffff)%1000000)
}

func find(r *Report, check string) Item {
	for _, it := range r.Items {
		if it.Check == check {
			return it
		}
	}
	return Item{}
}

// Daten über die echten Dienste anlegen, dann wie nach einer Wiederherstellung prüfen.
func TestRestoreCheck(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{7}, 32)
	dataDir := t.TempDir()
	a := audit.New(pool, key)
	actor := audit.Actor{Type: "admin", Name: "anna"}

	// Administrator mit TOTP
	as, err := auth.NewService(pool, a, key, time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := as.PrepareSetupCode(ctx)
	if _, err := as.Setup(ctx, auth.SetupInput{Code: code, Username: "anna", Password: "ein-langes-passwort-1"}, ""); err != nil {
		t.Fatal(err)
	}
	res, err := as.Login(ctx, "anna", "ein-langes-passwort-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	enr, err := as.BeginTOTPEnrollment(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.ConfirmTOTPEnrollment(ctx, res.Token, totpNow(enr.Secret), "", ""); err != nil {
		t.Fatal(err)
	}
	// CA, Auftragsschlüssel
	if _, err := pki.LoadOrCreate(ctx, pool, key); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.New(ctx, pool, a, key); err != nil {
		t.Fatal(err)
	}
	// BitLocker-Schlüssel eines Geräts
	var dev string
	if err := pool.QueryRow(ctx, "INSERT INTO device (hostname, os_family) VALUES ('pc-01','windows') RETURNING id::text").Scan(&dev); err != nil {
		t.Fatal(err)
	}
	sec, err := security.New(pool, a, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sec.Escrow(ctx, dev, agentproto.EscrowKey{Mount: "C:", ProtectorID: "5A0C1E55-1234-4000-8000-00000000C0DE", RecoveryPassword: "123354-000011-654357-111111-222222-333333-444444-555555"}); err != nil {
		t.Fatal(err)
	}
	// OS-Deployment-Zuweisung
	os1, err := osd.New(pool, a, key, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := os1.SaveTemplate(ctx, actor, osd.Template{Name: "Debian", OS: "debian", BootMedia: "linux/debian-12", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os1.CreateAssignment(ctx, actor, osd.NewAssignment{MAC: "00:11:22:33:44:55", Hostname: "srv", TemplateID: tp.ID}); err != nil {
		t.Fatal(err)
	}
	// agentloses Gerät mit vorbereitetem Schlüsselwechsel (zwei SSH-Schlüssel)
	al, err := agentless.New(pool, a, key)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := al.Create(ctx, actor, agentless.Input{Name: "lx01", Address: "192.0.2.10", Username: "edgar", Level: "manage"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := al.RotateKey(ctx, actor, tg.DeviceID); err != nil {
		t.Fatal(err)
	}
	// Repository-Datei
	rs, err := repo.New(pool, a, filepath.Join(dataDir, "repo"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := rs.Upload(ctx, actor, "setup.msi", "", "", strings.NewReader("MSI-Inhalt"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. richtiger Master-Key: alles in Ordnung
	rep, err := Run(ctx, pool, key, Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	rep.Write(&out)
	if rep.Failed() {
		t.Fatalf("Fehler trotz korrekter Daten:\n%s", out.String())
	}
	for _, c := range []string{"CA-Schlüssel", "Auftrags-Signaturschlüssel", "TOTP-Schlüssel", "OSD-Geheimnisse", "SSH-Schlüssel (agentlos)", "BitLocker-Schlüssel", "Audit-Kette", "Repository-Dateien", "Schema", "Administratoren"} {
		if it := find(rep, c); it.Level != OK {
			t.Errorf("%s: %+v\n%s", c, it, out.String())
		}
	}
	if !strings.Contains(find(rep, "BitLocker-Schlüssel").Detail, "1 entschlüsselbar") || !strings.Contains(find(rep, "TOTP-Schlüssel").Detail, "1 entschlüsselbar") ||
		!strings.Contains(find(rep, "SSH-Schlüssel (agentlos)").Detail, "2 entschlüsselbar") {
		t.Errorf("Anzahl falsch:\n%s", out.String())
	}
	if strings.Contains(out.String(), "123354") {
		t.Fatal("Bericht enthält Geheimnis")
	}

	// 2. falscher Master-Key: alle verschlüsselten Daten und die Audit-Kette fallen auf
	rep, _ = Run(ctx, pool, bytes.Repeat([]byte{8}, 32), Options{DataDir: dataDir})
	for _, c := range []string{"CA-Schlüssel", "Auftrags-Signaturschlüssel", "TOTP-Schlüssel", "OSD-Geheimnisse", "SSH-Schlüssel (agentlos)", "BitLocker-Schlüssel", "Audit-Kette"} {
		if it := find(rep, c); it.Level != Fail {
			t.Errorf("falscher Key, %s: %+v", c, it)
		}
	}

	// 3. Datei beschädigt bzw. fehlend (Datenvolume nicht mit wiederhergestellt)
	p, _ := rs.Path(f.SHA256)
	if err := os.WriteFile(p, []byte("MSI-Inhalx"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, _ = Run(ctx, pool, key, Options{DataDir: dataDir}); !strings.Contains(find(rep, "Repository-Dateien").Detail, "1 beschädigt") {
		t.Errorf("Beschädigung nicht erkannt: %+v", find(rep, "Repository-Dateien"))
	}
	if rep, _ = Run(ctx, pool, key, Options{DataDir: dataDir, Quick: true}); find(rep, "Repository-Dateien").Level != OK {
		t.Errorf("Schnellprüfung (nur Größe) sollte gleich große Datei akzeptieren: %+v", find(rep, "Repository-Dateien"))
	}
	_ = os.Remove(p)
	if rep, _ = Run(ctx, pool, key, Options{DataDir: dataDir, Quick: true}); !strings.Contains(find(rep, "Repository-Dateien").Detail, "1 fehlen") || !rep.Failed() {
		t.Errorf("fehlende Datei nicht erkannt: %+v", find(rep, "Repository-Dateien"))
	}

	// 4. veränderter Audit-Eintrag (am Schutz-Trigger vorbei, wie bei direktem Zugriff auf die Dateien)
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_log DISABLE TRIGGER USER; UPDATE audit_log SET actor_name='mallory' WHERE seq=1"); err != nil {
		t.Fatal(err)
	}
	if rep, _ = Run(ctx, pool, key, Options{DataDir: dataDir}); find(rep, "Audit-Kette").Level != Fail {
		t.Errorf("Manipulation nicht erkannt: %+v", find(rep, "Audit-Kette"))
	}
}
