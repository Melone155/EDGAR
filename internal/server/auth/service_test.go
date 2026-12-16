package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/testutil/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

const pw = "ein-langes-passwort-1"

type fixture struct {
	svc   *Service
	audit *audit.Log
	clock time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := pgtest.New(t)
	key := bytes.Repeat([]byte{3}, 32)
	a := audit.New(pool, key)
	svc, err := NewService(pool, a, key, time.Hour, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{svc: svc, audit: a, clock: time.Unix(1_800_000_000, 0)}
	svc.now = func() time.Time { return f.clock }
	return f
}

func (f *fixture) setup(t *testing.T) *User {
	t.Helper()
	ctx := context.Background()
	code, err := f.svc.PrepareSetupCode(ctx)
	if err != nil || code == "" {
		t.Fatalf("Einrichtungscode: %q %v", code, err)
	}
	u, err := f.svc.Setup(ctx, SetupInput{Code: code, Username: "anna", DisplayName: "Anna", Password: pw}, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// loginFull führt Login + TOTP-Einrichtung durch und liefert das Secret.
func (f *fixture) loginFull(t *testing.T, user string) (*Result, []byte) {
	t.Helper()
	ctx := context.Background()
	r, err := f.svc.Login(ctx, user, pw, "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if r.State != StateTOTPEnrollRequired {
		t.Fatalf("Zustand %s", r.State)
	}
	enr, err := f.svc.BeginTOTPEnrollment(ctx, r.Token)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(enr.Secret)
	r2, err := f.svc.ConfirmTOTPEnrollment(ctx, r.Token, f.code(secret), "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return r2, secret
}

func (f *fixture) code(secret []byte) string {
	return totpAt(secret, uint64(f.clock.Unix())/30, 6)
}

func TestSetupRequiresCodeAndRunsOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	code, _ := f.svc.PrepareSetupCode(ctx)
	if _, err := f.svc.Setup(ctx, SetupInput{Code: "FALSCH", Username: "anna", Password: pw}, ""); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("falscher Code: %v", err)
	}
	if _, err := f.svc.Setup(ctx, SetupInput{Code: code, Username: "anna", Password: "kurz"}, ""); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("schwaches Passwort: %v", err)
	}
	if _, err := f.svc.Setup(ctx, SetupInput{Code: code, Username: "anna", Password: pw}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Setup(ctx, SetupInput{Code: code, Username: "bob", Password: pw}, ""); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("zweite Einrichtung: %v", err)
	}
	if c, _ := f.svc.PrepareSetupCode(ctx); c != "" {
		t.Fatal("nach Einrichtung noch ein Code")
	}
}

func TestFullLoginWithTOTP(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	r, secret := f.loginFull(t, "anna")
	if r.State != StateOK || !r.Session.MFAPassed {
		t.Fatalf("nach Einrichtung: %s mfa=%v", r.State, r.Session.MFAPassed)
	}
	ctx := context.Background()

	// Zweiter Login: Code nötig; derselbe Code wie eben wird abgelehnt.
	l, err := f.svc.Login(ctx, "ANNA", pw, "", "") // Groß-/Kleinschreibung egal
	if err != nil || l.State != StateMFARequired {
		t.Fatalf("Login: %v %v", l, err)
	}
	if _, err := f.svc.VerifyMFA(ctx, l.Token, f.code(secret), "", ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wiederverwendeter Code: %v", err)
	}
	f.clock = f.clock.Add(30 * time.Second)
	full, err := f.svc.VerifyMFA(ctx, l.Token, f.code(secret), "", "")
	if err != nil {
		t.Fatal(err)
	}
	// Halbe Sitzung ist nach dem Wechsel ungültig, neue ist voll gültig.
	if _, _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("alte Sitzung noch gültig: %v", err)
	}
	s, u, err := f.svc.Authenticate(ctx, full.Token)
	if err != nil || !s.MFAPassed || u.Username != "anna" {
		t.Fatalf("neue Sitzung: %+v %v", s, err)
	}
	if res, _ := f.audit.Verify(ctx); !res.OK || res.Entries < 4 {
		t.Fatalf("Audit: %+v", res)
	}
}

// Notfallzugang über die Server-Konsole: gesperrtes Konto mit verlorenem
// TOTP-Gerät kommt mit Einmal-Passwort wieder hinein.
func TestRecover(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	ctx := context.Background()
	_, _ = f.loginFull(t, "anna")
	old, _ := f.svc.Login(ctx, "anna", pw, "", "")
	for i := 0; i < maxFailedLogins; i++ {
		_, _ = f.svc.Login(ctx, "anna", "falsches-passwort", "", "")
	}
	if _, err := f.svc.Login(ctx, "anna", pw, "", ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("nicht gesperrt: %v", err)
	}
	tmp, created, err := f.svc.Recover(ctx, "Anna")
	if err != nil || created || len(tmp) != 24 {
		t.Fatalf("Recover: %q %v %v", tmp, created, err)
	}
	if _, _, err := f.svc.Authenticate(ctx, old.Token); err == nil {
		t.Fatal("alte Sitzung noch gültig")
	}
	if _, err := f.svc.Login(ctx, "anna", pw, "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("altes Passwort gilt noch: %v", err)
	}
	l, err := f.svc.Login(ctx, "anna", tmp, "", "")
	if err != nil || l.State != StateTOTPEnrollRequired || !l.User.MustChangePassword {
		t.Fatalf("Login mit Einmal-Passwort: %+v %v", l, err)
	}
	// unbekannter Name: neues lokales Notfallkonto
	tmp2, created, err := f.svc.Recover(ctx, "notfall")
	if err != nil || !created {
		t.Fatalf("Notfallkonto: %v %v", created, err)
	}
	if l, err := f.svc.Login(ctx, "notfall", tmp2, "", ""); err != nil || l.State != StateTOTPEnrollRequired {
		t.Fatalf("Notfallkonto Login: %v", err)
	}
	if _, _, err := f.svc.Recover(ctx, "x y"); !errors.Is(err, ErrBadUsername) {
		t.Fatalf("ungültiger Name: %v", err)
	}
	if res, _ := f.audit.Verify(ctx); !res.OK {
		t.Fatalf("Audit: %+v", res)
	}
}

func TestLockoutAfterFailures(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	ctx := context.Background()
	for i := 0; i < maxFailedLogins; i++ {
		if _, err := f.svc.Login(ctx, "anna", "falsches-passwort", "", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Versuch %d: %v", i, err)
		}
	}
	if _, err := f.svc.Login(ctx, "anna", pw, "", ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("trotz Sperre: %v", err)
	}
}

// Ein richtiges Passwort darf die Fehlversuche beim zweiten Faktor nicht zurücksetzen.
func TestPasswordDoesNotResetMFAFailures(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	_, secret := f.loginFull(t, "anna")
	ctx := context.Background()
	f.clock = f.clock.Add(time.Minute)
	wrong := func() error {
		l, err := f.svc.Login(ctx, "anna", pw, "", "")
		if err != nil {
			return err
		}
		_, err = f.svc.VerifyMFA(ctx, l.Token, "abcdef", "", "")
		return err
	}
	for i := 0; i < maxFailedLogins-1; i++ {
		if err := wrong(); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("Versuch %d: %v", i, err)
		}
	}
	l, err := f.svc.Login(ctx, "anna", pw, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong(); !errors.Is(err, ErrInvalidCode) {
		t.Fatal(err)
	}
	if _, err := f.svc.Login(ctx, "anna", pw, "", ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("nicht gesperrt: %v", err)
	}
	if _, err := f.svc.VerifyMFA(ctx, l.Token, f.code(secret), "", ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("offene Sitzung umgeht die Sperre: %v", err)
	}
	// Nach Ablauf der Sperre geht es weiter; die vollständige Anmeldung setzt den Zähler zurück.
	f.clock = f.clock.Add(lockDuration + time.Second)
	for range 2 {
		if err := wrong(); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(time.Minute)
		if l, err = f.svc.Login(ctx, "anna", pw, "", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.VerifyMFA(ctx, l.Token, f.code(secret), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	u, err := userByName(ctx, f.svc.pool, "anna")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.svc.pool.QueryRow(ctx, "SELECT failed_logins FROM admin_user WHERE id::text=$1", u.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("Fehlversuche: %d %v", n, err)
	}
}

func TestUnknownUserLooksLikeWrongPassword(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	_, err := f.svc.Login(context.Background(), "gibtsnicht", pw, "", "")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("%v", err)
	}
}

func TestHalfSessionCannotSkipMFA(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	f.loginFull(t, "anna")
	l, _ := f.svc.Login(context.Background(), "anna", pw, "", "")
	s, _, err := f.svc.Authenticate(context.Background(), l.Token)
	if err != nil || s.MFAPassed {
		t.Fatalf("halbe Sitzung gilt als voll: %+v %v", s, err)
	}
	if _, err := f.svc.BeginTOTPEnrollment(context.Background(), l.Token); !errors.Is(err, ErrWrongState) {
		t.Fatalf("TOTP-Neueinrichtung ohne zweiten Faktor möglich: %v", err)
	}
}

func TestIdleTimeout(t *testing.T) {
	f := newFixture(t)
	f.setup(t)
	r, _ := f.loginFull(t, "anna")
	ctx := context.Background()
	if _, err := f.svc.pool.Exec(ctx, "UPDATE admin_session SET last_seen_at = now() - interval '31 minutes'"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Authenticate(ctx, r.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("inaktive Sitzung noch gültig: %v", err)
	}
}

func TestUserManagement(t *testing.T) {
	f := newFixture(t)
	anna := f.setup(t)
	ctx := context.Background()
	actor := audit.Actor{Type: "admin", ID: anna.ID, Name: anna.Username}

	bob, err := f.svc.CreateLocalUser(ctx, actor, CreateUserInput{Username: "bob", InitialPassword: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateLocalUser(ctx, actor, CreateUserInput{Username: "BOB", InitialPassword: pw}); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("doppelter Name: %v", err)
	}
	if _, err := f.svc.CreateLocalUser(ctx, actor, CreateUserInput{Username: "b ob<", InitialPassword: pw}); !errors.Is(err, ErrBadUsername) {
		t.Fatalf("ungültiger Name: %v", err)
	}

	// Bob muss nach dem Login sein Passwort ändern.
	r, _ := f.loginFull(t, "bob")
	if r.State != StatePasswordChange {
		t.Fatalf("Zustand für neuen Benutzer: %s", r.State)
	}

	// Bob deaktivieren beendet seine Sitzung.
	if err := f.svc.SetActive(ctx, actor, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Authenticate(ctx, r.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Sitzung nach Deaktivierung gültig: %v", err)
	}
	if err := f.svc.SetActive(ctx, actor, anna.ID, false); !errors.Is(err, ErrSelf) {
		t.Fatalf("sich selbst deaktiviert: %v", err)
	}
	bobActor := audit.Actor{Type: "admin", ID: bob.ID}
	if err := f.svc.SetActive(ctx, bobActor, anna.ID, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("letzten aktiven Admin deaktiviert: %v", err)
	}
}

func TestChangePasswordEndsOtherSessions(t *testing.T) {
	f := newFixture(t)
	anna := f.setup(t)
	r1, secret := f.loginFull(t, "anna")
	ctx := context.Background()
	f.clock = f.clock.Add(30 * time.Second)
	l, _ := f.svc.Login(ctx, "anna", pw, "", "")
	r2, err := f.svc.VerifyMFA(ctx, l.Token, f.code(secret), "", "")
	if err != nil {
		t.Fatal(err)
	}
	actor := audit.Actor{Type: "admin", ID: anna.ID, Name: "anna"}
	if err := f.svc.ChangePassword(ctx, actor, r2.Token, pw, "ein-neues-langes-passwort"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Authenticate(ctx, r1.Token); !errors.Is(err, ErrNoSession) {
		t.Fatal("andere Sitzung nach Passwortwechsel noch gültig")
	}
	if _, _, err := f.svc.Authenticate(ctx, r2.Token); err != nil {
		t.Fatal("eigene Sitzung beendet")
	}
}
