package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Session ist eine Anmeldesitzung im Browser bzw. Admin-Client.
type Session struct {
	idHash     []byte
	UserID     string
	MFAPassed  bool
	AuthMethod string // "local" | "oidc"
	CSRFToken  string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// ErrNoSession: kein gültiges Cookie oder Sitzung abgelaufen.
var ErrNoSession = errors.New("keine gültige Sitzung")

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// createSession legt eine Sitzung an und liefert den Cookie-Wert (nur
// dieser kennt den Klartext; gespeichert wird der SHA-256).
func createSession(ctx context.Context, q querier, userID, method string, mfa bool, ttl time.Duration, ip, ua string) (string, *Session, error) {
	tok := randToken(32)
	s := &Session{
		idHash: hashToken(tok), UserID: userID, MFAPassed: mfa, AuthMethod: method,
		CSRFToken: randToken(24), ExpiresAt: time.Now().Add(ttl),
	}
	if len(ua) > 512 {
		ua = ua[:512]
	}
	err := q.QueryRow(ctx, `INSERT INTO admin_session (id_hash, user_id, mfa_passed, auth_method, csrf_token, expires_at, client_ip, user_agent)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at, last_seen_at`,
		s.idHash, userID, mfa, method, s.CSRFToken, s.ExpiresAt, ip, ua).Scan(&s.CreatedAt, &s.LastSeenAt)
	if err != nil {
		return "", nil, err
	}
	return tok, s, nil
}

// lookupSession prüft absolute Laufzeit und Inaktivität und vermerkt die
// Aktivität (höchstens einmal pro Minute in die Datenbank geschrieben).
func lookupSession(ctx context.Context, q querier, tok string, idle time.Duration) (*Session, error) {
	if tok == "" || len(tok) > 100 {
		return nil, ErrNoSession
	}
	s := &Session{idHash: hashToken(tok)}
	err := q.QueryRow(ctx, `SELECT s.user_id::text, s.mfa_passed, s.auth_method, s.csrf_token, s.created_at, s.last_seen_at, s.expires_at
		FROM admin_session s JOIN admin_user u ON u.id = s.user_id
		WHERE s.id_hash = $1 AND u.is_active`, s.idHash).
		Scan(&s.UserID, &s.MFAPassed, &s.AuthMethod, &s.CSRFToken, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeenAt) > idle {
		_, _ = q.Exec(ctx, "DELETE FROM admin_session WHERE id_hash = $1", s.idHash)
		return nil, ErrNoSession
	}
	if now.Sub(s.LastSeenAt) > time.Minute {
		_, _ = q.Exec(ctx, "UPDATE admin_session SET last_seen_at = now() WHERE id_hash = $1", s.idHash)
		s.LastSeenAt = now
	}
	return s, nil
}

func deleteSession(ctx context.Context, q querier, tok string) error {
	_, err := q.Exec(ctx, "DELETE FROM admin_session WHERE id_hash = $1", hashToken(tok))
	return err
}

func deleteUserSessions(ctx context.Context, q querier, userID string) error {
	_, err := q.Exec(ctx, "DELETE FROM admin_session WHERE user_id::text = $1", userID)
	return err
}
