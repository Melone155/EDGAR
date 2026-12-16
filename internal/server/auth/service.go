package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
)

// Fehler, die an die Oberfläche gehen. Absichtlich ungenau, wo genaue
// Meldungen Angreifern helfen würden (z. B. ob ein Benutzer existiert).
var (
	ErrInvalidCredentials = errors.New("Benutzername oder Passwort falsch")
	ErrLocked             = errors.New("Konto vorübergehend gesperrt, bitte später erneut versuchen")
	ErrInvalidCode        = errors.New("Code ungültig")
	ErrSetupDone          = errors.New("Einrichtung bereits abgeschlossen")
	ErrSetupCode          = errors.New("Einrichtungscode falsch")
	ErrWrongState         = errors.New("Schritt in dieser Sitzung nicht möglich")
	ErrSelf               = errors.New("eigenes Konto kann so nicht geändert werden")
	ErrLastAdmin          = errors.New("der letzte aktive Administrator kann nicht deaktiviert werden")
	ErrBadUsername        = errors.New("Benutzername: 2–64 Zeichen, nur Buchstaben, Ziffern, . _ -")
)

// Anmeldezustände nach Passwort bzw. SSO.
const (
	StateOK                 = "ok"
	StateMFARequired        = "mfa_required"
	StateTOTPEnrollRequired = "totp_enrollment_required"
	StatePasswordChange     = "password_change_required"
)

const (
	maxFailedLogins = 5
	lockDuration    = 15 * time.Minute
	totpIssuer      = "EDGAR"
)

// Service enthält die Anmelde- und Benutzerlogik.
type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	box   *crypt.Box
	ttl   time.Duration
	idle  time.Duration
	now   func() time.Time

	setupMu   sync.Mutex
	setupCode string
}

func NewService(pool *pgxpool.Pool, a *audit.Log, masterKey []byte, ttl, idle time.Duration) (*Service, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeTOTP))
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, audit: a, box: box, ttl: ttl, idle: idle, now: time.Now}, nil
}

// ---- Erst-Einrichtung --------------------------------------------------------

// SetupRequired: Es gibt noch keinen Administrator.
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	n, err := countUsers(ctx, s.pool)
	return n == 0, err
}

// PrepareSetupCode erzeugt (falls nötig) den einmaligen Einrichtungscode.
// Der Aufrufer schreibt ihn ins Server-Log; nur wer Zugriff auf den Server
// hat, kann damit den ersten Administrator anlegen.
func (s *Service) PrepareSetupCode(ctx context.Context) (string, error) {
	req, err := s.SetupRequired(ctx)
	if err != nil || !req {
		return "", err
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.setupCode == "" {
		raw := strings.ToUpper(randToken(9))
		raw = strings.NewReplacer("-", "X", "_", "Y").Replace(raw)
		s.setupCode = raw[:4] + "-" + raw[4:8] + "-" + raw[8:12]
	}
	return s.setupCode, nil
}

type SetupInput struct {
	Code        string `json:"code"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Password    string `json:"password"`
}

// Setup legt den ersten Administrator an.
func (s *Service) Setup(ctx context.Context, in SetupInput, ip string) (*User, error) {
	s.setupMu.Lock()
	code := s.setupCode
	s.setupMu.Unlock()
	if code == "" {
		return nil, ErrSetupDone
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(in.Code))), []byte(code)) != 1 {
		_ = s.audit.Write(ctx, audit.Actor{Type: "anonymous", IP: ip}, audit.ActionLoginFailed, audit.Target{Type: "setup"}, map[string]string{"grund": "falscher Einrichtungscode"})
		return nil, ErrSetupCode
	}
	if err := validUsername(in.Username); err != nil {
		return nil, err
	}
	if err := CheckPasswordPolicy(in.Password, in.Username); err != nil {
		return nil, err
	}
	hash, err := HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	var u *User
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Sperre gegen zwei gleichzeitige Einrichtungen.
		if _, err := tx.Exec(ctx, "LOCK TABLE admin_user IN EXCLUSIVE MODE"); err != nil {
			return err
		}
		if n, err := countUsers(ctx, tx); err != nil {
			return err
		} else if n > 0 {
			return ErrSetupDone
		}
		u, err = insertUser(ctx, tx, NewUser{Username: in.Username, DisplayName: strings.TrimSpace(in.DisplayName), PasswordHash: &hash})
		if err != nil {
			return err
		}
		actor := audit.Actor{Type: "anonymous", IP: ip, Name: "Erst-Einrichtung"}
		if err := s.audit.WriteTx(ctx, tx, actor, audit.ActionSetupCompleted, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"benutzer": u.Username}); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, audit.ActionUserCreated, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"benutzer": u.Username, "art": "lokal"})
	})
	if err != nil {
		return nil, err
	}
	s.setupMu.Lock()
	s.setupCode = ""
	s.setupMu.Unlock()
	return u, nil
}

// ---- Anmeldung ----------------------------------------------------------------

// Result ist das Ergebnis eines Anmeldeschritts.
type Result struct {
	Token   string // neuer Cookie-Wert (leer = Cookie unverändert)
	Session *Session
	User    *User
	State   string
}

// Login prüft Benutzername und Passwort. Bei Erfolg entsteht eine Sitzung,
// die erst nach dem zweiten Faktor voll gültig ist.
func (s *Service) Login(ctx context.Context, username, password, ip, ua string) (*Result, error) {
	actor := audit.Actor{Type: "anonymous", Name: truncate(username, 64), IP: ip}
	u, err := userByName(ctx, s.pool, username)
	if errors.Is(err, ErrNotFound) || (err == nil && (u.passwordHash == nil || !u.IsActive)) {
		BurnTime(password)
		_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user"}, map[string]string{"grund": "unbekannt oder ohne lokales Passwort"})
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	actor.ID = u.ID
	if u.lockedUntil != nil && s.now().Before(*u.lockedUntil) {
		BurnTime(password)
		_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"grund": "gesperrt"})
		return nil, ErrLocked
	}
	ok, rehash, err := VerifyPassword(password, *u.passwordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		locked, err := s.registerFailure(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		_ = s.audit.Write(ctx, actor, audit.ActionLoginFailed, audit.Target{Type: "admin_user", ID: u.ID}, map[string]any{"grund": "falsches Passwort", "gesperrt": locked})
		return nil, ErrInvalidCredentials
	}
	if rehash {
		if h, err := HashPassword(password); err == nil {
			_, _ = s.pool.Exec(ctx, "UPDATE admin_user SET password_hash = $2 WHERE id::text = $1", u.ID, h)
		}
	}
	// Die Fehlversuche setzt erst completeLogin zurück. Sonst könnte, wer das Passwort kennt,
	// den zweiten Faktor beliebig oft raten, indem er sich zwischendurch neu anmeldet.
	tok, sess, err := createSession(ctx, s.pool, u.ID, "local", false, s.ttl, ip, ua)
	if err != nil {
		return nil, err
	}
	state := StateMFARequired
	if !u.TOTPEnabled {
		state = StateTOTPEnrollRequired
	}
	return &Result{Token: tok, Session: sess, User: u, State: state}, nil
}

// registerFailure zählt Fehlversuche und sperrt nach maxFailedLogins.
func (s *Service) registerFailure(ctx context.Context, userID string) (locked bool, err error) {
	now := s.now()
	err = s.pool.QueryRow(ctx, `UPDATE admin_user SET
			failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
			locked_until  = CASE WHEN failed_logins + 1 >= $2 THEN $3 ELSE locked_until END
		WHERE id::text = $1 RETURNING locked_until IS NOT NULL AND locked_until > $4`,
		userID, maxFailedLogins, now.Add(lockDuration), now).Scan(&locked)
	return locked, err
}

// VerifyMFA prüft den TOTP-Code einer halb angemeldeten Sitzung und
// ersetzt die Sitzung durch eine neue, voll gültige (neue Sitzungs-ID
// schützt gegen untergeschobene Sitzungen).
func (s *Service) VerifyMFA(ctx context.Context, tok, code, ip, ua string) (*Result, error) {
	sess, u, err := s.halfSession(ctx, tok)
	if err != nil {
		return nil, err
	}
	if !u.TOTPEnabled {
		return nil, ErrWrongState
	}
	if u.lockedUntil != nil && s.now().Before(*u.lockedUntil) {
		return nil, ErrLocked
	}
	secret, err := s.box.Open(u.totpSecretEnc, []byte(u.ID))
	if err != nil {
		return nil, fmt.Errorf("TOTP-Schlüssel nicht lesbar (Master-Key geändert?): %w", err)
	}
	if err := s.acceptTOTP(ctx, u, secret, code, ip); err != nil {
		return nil, err
	}
	return s.completeLogin(ctx, tok, sess, u, ip, ua)
}

// acceptTOTP prüft den Code und verhindert seine Wiederverwendung.
func (s *Service) acceptTOTP(ctx context.Context, u *User, secret []byte, code, ip string) error {
	actor := audit.Actor{Type: "admin", ID: u.ID, Name: u.Username, IP: ip}
	step, ok := VerifyTOTP(secret, code, s.now())
	if ok {
		tag, err := s.pool.Exec(ctx, "UPDATE admin_user SET totp_last_step = $2 WHERE id::text = $1 AND totp_last_step < $2 AND (locked_until IS NULL OR locked_until <= $3)",
			u.ID, int64(step), s.now())
		if err != nil {
			return err
		}
		ok = tag.RowsAffected() == 1 // 0 = Code schon verwendet oder Konto inzwischen gesperrt (gleichzeitige Versuche)
	}
	if !ok {
		locked, err := s.registerFailure(ctx, u.ID)
		if err != nil {
			return err
		}
		_ = s.audit.Write(ctx, actor, audit.ActionMFAFailed, audit.Target{Type: "admin_user", ID: u.ID}, map[string]any{"gesperrt": locked})
		return ErrInvalidCode
	}
	return nil
}

func (s *Service) completeLogin(ctx context.Context, oldTok string, old *Session, u *User, ip, ua string) (*Result, error) {
	var res *Result
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := deleteSession(ctx, tx, oldTok); err != nil {
			return err
		}
		tok, sess, err := createSession(ctx, tx, u.ID, old.AuthMethod, true, s.ttl, ip, ua)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET last_login_at = now(), failed_logins = 0, locked_until = NULL WHERE id::text = $1", u.ID); err != nil {
			return err
		}
		state := StateOK
		if u.MustChangePassword {
			state = StatePasswordChange
		}
		res = &Result{Token: tok, Session: sess, User: u, State: state}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "admin", ID: u.ID, Name: u.Username, IP: ip},
			audit.ActionLoginSuccess, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"methode": old.AuthMethod})
	})
	return res, err
}

// halfSession liefert eine lokale Sitzung, deren zweiter Faktor noch fehlt.
func (s *Service) halfSession(ctx context.Context, tok string) (*Session, *User, error) {
	sess, err := lookupSession(ctx, s.pool, tok, s.idle)
	if err != nil {
		return nil, nil, err
	}
	if sess.MFAPassed || sess.AuthMethod != "local" {
		return nil, nil, ErrWrongState
	}
	u, err := userByID(ctx, s.pool, sess.UserID)
	if err != nil {
		return nil, nil, err
	}
	return sess, u, nil
}

// TOTPEnrollment enthält, was die Oberfläche zur Einrichtung anzeigt.
type TOTPEnrollment struct {
	Secret string `json:"secret"` // zum Abtippen
	URI    string `json:"uri"`    // für den QR-Code
}

// BeginTOTPEnrollment erzeugt einen neuen TOTP-Schlüssel (nur für
// Benutzer ohne eingerichteten zweiten Faktor).
func (s *Service) BeginTOTPEnrollment(ctx context.Context, tok string) (*TOTPEnrollment, error) {
	_, u, err := s.halfSession(ctx, tok)
	if err != nil {
		return nil, err
	}
	if u.TOTPEnabled {
		return nil, ErrWrongState
	}
	secret, err := NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	if _, err := s.pool.Exec(ctx, "UPDATE admin_user SET totp_pending_enc = $2 WHERE id::text = $1", u.ID, s.box.Seal(secret, []byte(u.ID))); err != nil {
		return nil, err
	}
	return &TOTPEnrollment{Secret: TOTPSecretText(secret), URI: TOTPURI(secret, totpIssuer, u.Username)}, nil
}

// ConfirmTOTPEnrollment schließt die Einrichtung mit dem ersten Code ab.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, tok, code, ip, ua string) (*Result, error) {
	sess, u, err := s.halfSession(ctx, tok)
	if err != nil {
		return nil, err
	}
	if u.TOTPEnabled || u.totpPending == nil {
		return nil, ErrWrongState
	}
	secret, err := s.box.Open(u.totpPending, []byte(u.ID))
	if err != nil {
		return nil, err
	}
	if err := s.acceptTOTP(ctx, u, secret, code, ip); err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_enabled = true, updated_at = now() WHERE id::text = $1", u.ID); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "admin", ID: u.ID, Name: u.Username, IP: ip}, audit.ActionTOTPEnabled, audit.Target{Type: "admin_user", ID: u.ID}, nil)
	})
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = true
	return s.completeLogin(ctx, tok, sess, u, ip, ua)
}

// Authenticate liefert Sitzung und Benutzer zum Cookie-Wert.
func (s *Service) Authenticate(ctx context.Context, tok string) (*Session, *User, error) {
	sess, err := lookupSession(ctx, s.pool, tok, s.idle)
	if err != nil {
		return nil, nil, err
	}
	u, err := userByID(ctx, s.pool, sess.UserID)
	if err != nil {
		return nil, nil, ErrNoSession
	}
	return sess, u, nil
}

// Logout beendet die Sitzung.
func (s *Service) Logout(ctx context.Context, tok string, actor audit.Actor) error {
	if err := deleteSession(ctx, s.pool, tok); err != nil {
		return err
	}
	if actor.ID != "" {
		return s.audit.Write(ctx, actor, audit.ActionLogout, audit.Target{Type: "admin_user", ID: actor.ID}, nil)
	}
	return nil
}

// ChangePassword ändert das eigene Passwort und beendet alle anderen Sitzungen.
func (s *Service) ChangePassword(ctx context.Context, actor audit.Actor, currentTok, oldPW, newPW string) error {
	u, err := userByID(ctx, s.pool, actor.ID)
	if err != nil {
		return err
	}
	if u.passwordHash == nil {
		return ErrWrongState
	}
	if ok, _, err := VerifyPassword(oldPW, *u.passwordHash); err != nil || !ok {
		return ErrInvalidCredentials
	}
	if oldPW == newPW {
		return ErrPasswordReuse
	}
	if err := CheckPasswordPolicy(newPW, u.Username); err != nil {
		return err
	}
	h, err := HashPassword(newPW)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id::text = $1", u.ID, h); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_session WHERE user_id::text = $1 AND id_hash <> $2", u.ID, hashToken(currentTok)); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, audit.ActionPasswordChanged, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"durch": "selbst"})
	})
}

// ---- Benutzerverwaltung -------------------------------------------------------

func (s *Service) ListUsers(ctx context.Context) ([]*User, error) { return listUsers(ctx, s.pool) }

type CreateUserInput struct {
	Username        string `json:"username"`
	DisplayName     string `json:"displayName"`
	Email           string `json:"email"`
	InitialPassword string `json:"initialPassword"`
}

// CreateLocalUser legt einen weiteren Administrator an. Er muss beim ersten
// Login sein Passwort ändern und TOTP einrichten.
func (s *Service) CreateLocalUser(ctx context.Context, actor audit.Actor, in CreateUserInput) (*User, error) {
	if err := validUsername(in.Username); err != nil {
		return nil, err
	}
	if err := CheckPasswordPolicy(in.InitialPassword, in.Username); err != nil {
		return nil, err
	}
	h, err := HashPassword(in.InitialPassword)
	if err != nil {
		return nil, err
	}
	var u *User
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = insertUser(ctx, tx, NewUser{Username: in.Username, DisplayName: strings.TrimSpace(in.DisplayName), Email: strings.TrimSpace(in.Email), PasswordHash: &h, MustChangePassword: true})
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, audit.ActionUserCreated, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"benutzer": u.Username, "art": "lokal"})
	})
	return u, err
}

// SetActive aktiviert/deaktiviert einen Administrator. Deaktivieren
// beendet sofort alle seine Sitzungen.
func (s *Service) SetActive(ctx context.Context, actor audit.Actor, id string, active bool) error {
	if id == actor.ID {
		return ErrSelf
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE admin_user IN EXCLUSIVE MODE"); err != nil {
			return err
		}
		u, err := userByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !active {
			var others int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM admin_user WHERE is_active AND id::text <> $1", id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET is_active = $2, updated_at = now() WHERE id::text = $1", id, active); err != nil {
			return err
		}
		if !active {
			if err := deleteUserSessions(ctx, tx, id); err != nil {
				return err
			}
		}
		action := audit.ActionUserUpdated
		if !active {
			action = audit.ActionUserDeactivated
		}
		return s.audit.WriteTx(ctx, tx, actor, action, audit.Target{Type: "admin_user", ID: id}, map[string]any{"benutzer": u.Username, "aktiv": active})
	})
}

// ResetMFA setzt den zweiten Faktor eines anderen Administrators zurück
// (z. B. Handy verloren). Er richtet ihn beim nächsten Login neu ein.
func (s *Service) ResetMFA(ctx context.Context, actor audit.Actor, id string) error {
	if id == actor.ID {
		return ErrSelf
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		u, err := userByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE admin_user SET totp_enabled = false, totp_secret_enc = NULL, totp_pending_enc = NULL, updated_at = now() WHERE id::text = $1", id); err != nil {
			return err
		}
		if err := deleteUserSessions(ctx, tx, id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, audit.ActionUserUpdated, audit.Target{Type: "admin_user", ID: id}, map[string]string{"benutzer": u.Username, "aenderung": "zweiter Faktor zurückgesetzt"})
	})
}

// Recover ist der Notfallzugang über die Server-Konsole (edgar-server
// admin-recover), wenn sich kein Administrator mehr anmelden kann (TOTP-Gerät
// verloren, Konto gesperrt, SSO ausgefallen). Für ein bestehendes lokales
// Konto: Einmal-Passwort, zweiter Faktor zurückgesetzt, entsperrt, aktiviert,
// alle Sitzungen beendet. Gibt es den Benutzer nicht, wird ein neues lokales
// Konto angelegt. In beiden Fällen muss beim ersten Login das Passwort
// geändert und TOTP neu eingerichtet werden. Wer die Konsole hat, hat ohnehin
// Master-Key und Datenbank; der Vorgang steht im Audit-Log.
func (s *Service) Recover(ctx context.Context, username string) (tempPassword string, created bool, err error) {
	username = strings.TrimSpace(username)
	if err := validUsername(username); err != nil {
		return "", false, err
	}
	tempPassword, err = randomPassword(username)
	if err != nil {
		return "", false, err
	}
	h, err := HashPassword(tempPassword)
	if err != nil {
		return "", false, err
	}
	actor := audit.Actor{Type: "system", Name: "Server-Konsole (admin-recover)"}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		u, err := userByName(ctx, tx, username)
		if errors.Is(err, ErrNotFound) {
			created = true
			u, err = insertUser(ctx, tx, NewUser{Username: username, PasswordHash: &h, MustChangePassword: true})
			if err != nil {
				return err
			}
			return s.audit.WriteTx(ctx, tx, actor, audit.ActionUserCreated, audit.Target{Type: "admin_user", ID: u.ID}, map[string]string{"benutzer": u.Username, "art": "lokal", "grund": "Notfallzugang"})
		}
		if err != nil {
			return err
		}
		if u.passwordHash == nil {
			return fmt.Errorf("%q ist ein SSO-Konto ohne lokales Passwort – bitte einen anderen Namen wählen (legt ein neues lokales Notfallkonto an)", u.Username)
		}
		if _, err := tx.Exec(ctx, `UPDATE admin_user SET password_hash = $2, must_change_password = true, is_active = true,
			totp_enabled = false, totp_secret_enc = NULL, totp_pending_enc = NULL, failed_logins = 0, locked_until = NULL, updated_at = now()
			WHERE id::text = $1`, u.ID, h); err != nil {
			return err
		}
		if err := deleteUserSessions(ctx, tx, u.ID); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, audit.ActionUserUpdated, audit.Target{Type: "admin_user", ID: u.ID},
			map[string]string{"benutzer": u.Username, "aenderung": "Notfallzugang: Einmal-Passwort, zweiter Faktor zurückgesetzt, entsperrt"})
	})
	if err != nil {
		return "", false, err
	}
	return tempPassword, created, nil
}

// randomPassword: 24 Zeichen ohne verwechselbare Zeichen (0/O, 1/l/I).
func randomPassword(username string) (string, error) {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	limit := 256 - 256%len(alphabet) // ohne Modulo-Verzerrung
	for {
		out := make([]byte, 0, 24)
		buf := make([]byte, 64)
		for len(out) < 24 {
			if _, err := rand.Read(buf); err != nil {
				return "", err
			}
			for _, c := range buf {
				if int(c) < limit && len(out) < 24 {
					out = append(out, alphabet[int(c)%len(alphabet)])
				}
			}
		}
		if pw := string(out); CheckPasswordPolicy(pw, username) == nil {
			return pw, nil
		}
	}
}

func validUsername(n string) error {
	n = strings.TrimSpace(n)
	if len(n) < 2 || len(n) > 64 {
		return ErrBadUsername
	}
	for _, r := range n {
		ok := r == '.' || r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !ok {
			return ErrBadUsername
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
