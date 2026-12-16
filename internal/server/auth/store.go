package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// User ist ein Administrator. Geheimnisse (Hashes, TOTP) verlassen dieses
// Paket nie, die JSON-Ausgabe enthält nur unkritische Felder.
type User struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"displayName"`
	Email              string     `json:"email"`
	IsActive           bool       `json:"isActive"`
	TOTPEnabled        bool       `json:"totpEnabled"`
	HasPassword        bool       `json:"hasPassword"`
	SSO                bool       `json:"sso"`
	MustChangePassword bool       `json:"mustChangePassword"`
	CreatedAt          time.Time  `json:"createdAt"`
	LastLoginAt        *time.Time `json:"lastLoginAt"`

	passwordHash  *string
	totpSecretEnc []byte
	totpPending   []byte
	totpLastStep  int64
	failedLogins  int
	lockedUntil   *time.Time
	oidcIssuer    *string
	oidcSubject   *string
}

// ErrNotFound: Benutzer existiert nicht.
var ErrNotFound = errors.New("Benutzer nicht gefunden")

// ErrUsernameTaken: Benutzername schon vergeben.
var ErrUsernameTaken = errors.New("Benutzername bereits vergeben")

// querier ist Pool oder Transaktion.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const userCols = `id::text, username, display_name, email, is_active, totp_enabled, must_change_password,
	created_at, last_login_at, password_hash, totp_secret_enc, totp_pending_enc, totp_last_step,
	failed_logins, locked_until, oidc_issuer, oidc_subject`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.IsActive, &u.TOTPEnabled, &u.MustChangePassword,
		&u.CreatedAt, &u.LastLoginAt, &u.passwordHash, &u.totpSecretEnc, &u.totpPending, &u.totpLastStep,
		&u.failedLogins, &u.lockedUntil, &u.oidcIssuer, &u.oidcSubject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.HasPassword = u.passwordHash != nil
	u.SSO = u.oidcIssuer != nil
	return &u, nil
}

func countUsers(ctx context.Context, q querier) (int, error) {
	var n int
	err := q.QueryRow(ctx, "SELECT count(*) FROM admin_user").Scan(&n)
	return n, err
}

func userByID(ctx context.Context, q querier, id string) (*User, error) {
	return scanUser(q.QueryRow(ctx, "SELECT "+userCols+" FROM admin_user WHERE id::text = $1", id))
}

func userByName(ctx context.Context, q querier, name string) (*User, error) {
	return scanUser(q.QueryRow(ctx, "SELECT "+userCols+" FROM admin_user WHERE lower(username) = lower($1)", name))
}

func userByOIDC(ctx context.Context, q querier, issuer, subject string) (*User, error) {
	return scanUser(q.QueryRow(ctx, "SELECT "+userCols+" FROM admin_user WHERE oidc_issuer = $1 AND oidc_subject = $2", issuer, subject))
}

func listUsers(ctx context.Context, q querier) ([]*User, error) {
	rows, err := q.Query(ctx, "SELECT "+userCols+" FROM admin_user ORDER BY lower(username)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// NewUser beschreibt einen anzulegenden Benutzer.
type NewUser struct {
	Username, DisplayName, Email string
	PasswordHash                 *string
	OIDCIssuer, OIDCSubject      *string
	MustChangePassword           bool
}

func insertUser(ctx context.Context, q querier, n NewUser) (*User, error) {
	n.Username = strings.TrimSpace(n.Username)
	row := q.QueryRow(ctx, `INSERT INTO admin_user (username, display_name, email, password_hash, oidc_issuer, oidc_subject, must_change_password)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+userCols,
		n.Username, n.DisplayName, n.Email, n.PasswordHash, n.OIDCIssuer, n.OIDCSubject, n.MustChangePassword)
	u, err := scanUser(row)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return nil, ErrUsernameTaken
	}
	return u, err
}
