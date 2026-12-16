// Package audit schreibt das unveränderliche Audit-Log.
//
// Jeder Eintrag enthält einen HMAC-SHA256 über seinen Inhalt und den
// Hash des Vorgängers (Hash-Kette). Der HMAC-Schlüssel wird aus dem
// Master-Key abgeleitet und liegt nicht in der Datenbank: Wer nur die
// Datenbank verändern kann, kann die Kette nicht passend neu berechnen.
package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/crypt"
)

// appendLockID serialisiert das Anhängen (Kette braucht feste Reihenfolge).
const appendLockID = 0x6175646974 // "audit"

// Aktionen (Auswahl).
const (
	ActionSetupCompleted  = "setup.completed"
	ActionLoginSuccess    = "auth.login.success"
	ActionLoginFailed     = "auth.login.failed"
	ActionMFAFailed       = "auth.mfa.failed"
	ActionLogout          = "auth.logout"
	ActionTOTPEnabled     = "auth.totp.enabled"
	ActionUserCreated     = "admin.user.created"
	ActionUserUpdated     = "admin.user.updated"
	ActionUserDeactivated = "admin.user.deactivated"
	ActionPasswordChanged = "admin.user.password_changed"
	ActionSettingChanged  = "setting.changed"
	ActionAuditExported   = "audit.exported"
	ActionAuditVerified   = "audit.verified"
)

// Actor beschreibt, wer etwas getan hat.
type Actor struct {
	Type string // "admin" | "system" | "agent"
	ID   string
	Name string
	IP   string
}

// SystemActor für Aktionen des Servers selbst.
var SystemActor = Actor{Type: "system", Name: "system"}

// Entry ist ein gespeicherter Eintrag.
type Entry struct {
	Seq        int64           `json:"seq"`
	Time       time.Time       `json:"ts"`
	ActorType  string          `json:"actorType"`
	ActorID    string          `json:"actorId"`
	ActorName  string          `json:"actorName"`
	Action     string          `json:"action"`
	TargetType string          `json:"targetType"`
	TargetID   string          `json:"targetId"`
	Details    json.RawMessage `json:"details"`
	ClientIP   string          `json:"clientIp"`
	PrevHash   []byte          `json:"prevHash"`
	Hash       []byte          `json:"hash"`
}

// Log ist der Schreib-/Lesezugriff auf das Audit-Log.
type Log struct {
	pool *pgxpool.Pool
	key  []byte
	now  func() time.Time
}

func New(pool *pgxpool.Pool, masterKey []byte) *Log {
	return &Log{pool: pool, key: crypt.Derive(masterKey, crypt.PurposeAuditChain), now: time.Now}
}

// Target ist das Objekt, auf das sich eine Aktion bezieht.
type Target struct {
	Type string
	ID   string
}

// Write hängt einen Eintrag an. details darf nil sein; es wird als JSON
// gespeichert und darf KEINE Geheimnisse enthalten.
func (l *Log) Write(ctx context.Context, a Actor, action string, t Target, details any) error {
	return pgx.BeginFunc(ctx, l.pool, func(tx pgx.Tx) error {
		return l.WriteTx(ctx, tx, a, action, t, details)
	})
}

// WriteTx hängt einen Eintrag innerhalb einer bestehenden Transaktion an.
// So ist garantiert: Die Aktion und ihr Audit-Eintrag werden gemeinsam
// gespeichert oder gar nicht.
func (l *Log) WriteTx(ctx context.Context, tx pgx.Tx, a Actor, action string, t Target, details any) error {
	if action == "" || a.Type == "" {
		return errors.New("audit: Aktion und Akteur sind Pflicht")
	}
	det, err := canonicalJSON(details)
	if err != nil {
		return fmt.Errorf("audit: Details nicht serialisierbar: %w", err)
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(appendLockID)); err != nil {
		return err
	}
	var lastSeq int64
	prev := make([]byte, 32) // Startwert der Kette: 32 Nullbytes
	err = tx.QueryRow(ctx, "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").Scan(&lastSeq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	e := Entry{
		Seq:        lastSeq + 1,
		Time:       l.now().UTC().Truncate(time.Microsecond), // Genauigkeit von timestamptz
		ActorType:  a.Type,
		ActorID:    a.ID,
		ActorName:  a.Name,
		Action:     action,
		TargetType: t.Type,
		TargetID:   t.ID,
		Details:    det,
		ClientIP:   a.IP,
		PrevHash:   prev,
	}
	e.Hash = l.mac(&e)
	_, err = tx.Exec(ctx, `INSERT INTO audit_log
		(seq, ts, actor_type, actor_id, actor_name, action, target_type, target_id, details, client_ip, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.Seq, e.Time, e.ActorType, e.ActorID, e.ActorName, e.Action, e.TargetType, e.TargetID, []byte(e.Details), e.ClientIP, e.PrevHash, e.Hash)
	return err
}

// mac berechnet den HMAC über alle Felder in fester Reihenfolge. Die Felder
// werden als JSON-Array kodiert, damit Trennzeichen eindeutig sind.
func (l *Log) mac(e *Entry) []byte {
	payload, _ := json.Marshal([]any{
		e.Seq, e.Time.UTC().Format(time.RFC3339Nano), e.ActorType, e.ActorID, e.ActorName,
		e.Action, e.TargetType, e.TargetID, json.RawMessage(e.Details), e.ClientIP, e.PrevHash,
	})
	m := hmac.New(sha256.New, l.key)
	m.Write(payload)
	return m.Sum(nil)
}

// VerifyResult ist das Ergebnis einer Kettenprüfung.
type VerifyResult struct {
	Entries  int64  `json:"entries"`
	OK       bool   `json:"ok"`
	BrokenAt int64  `json:"brokenAt,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Verify prüft die gesamte Kette. Erkennt veränderte Einträge, gelöschte
// Einträge (Lücken oder falscher Vorgänger-Hash) und Einträge, die ohne
// Master-Key eingefügt wurden.
func (l *Log) Verify(ctx context.Context) (VerifyResult, error) {
	rows, err := l.pool.Query(ctx, `SELECT seq, ts, actor_type, actor_id, actor_name, action,
		target_type, target_id, details, client_ip, prev_hash, hash FROM audit_log ORDER BY seq`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()

	res := VerifyResult{OK: true}
	prev := make([]byte, 32)
	var expectSeq int64 = 1
	for rows.Next() {
		var e Entry
		var det []byte
		if err := rows.Scan(&e.Seq, &e.Time, &e.ActorType, &e.ActorID, &e.ActorName, &e.Action,
			&e.TargetType, &e.TargetID, &det, &e.ClientIP, &e.PrevHash, &e.Hash); err != nil {
			return res, err
		}
		res.Entries++
		fail := func(reason string) (VerifyResult, error) {
			res.OK, res.BrokenAt, res.Reason = false, e.Seq, reason
			return res, nil
		}
		if e.Seq != expectSeq {
			return fail(fmt.Sprintf("Lücke: Eintrag %d erwartet, %d gefunden", expectSeq, e.Seq))
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return fail("Vorgänger-Hash passt nicht (Eintrag davor verändert oder gelöscht)")
		}
		canon, err := canonicalJSONBytes(det)
		if err != nil {
			return fail("Details nicht lesbar")
		}
		e.Details = canon
		if !hmac.Equal(l.mac(&e), e.Hash) {
			return fail("Inhalt verändert (HMAC passt nicht)")
		}
		prev = e.Hash
		expectSeq++
	}
	return res, rows.Err()
}

// List liefert Einträge absteigend ab beforeSeq (0 = neueste), höchstens limit.
func (l *Log) List(ctx context.Context, beforeSeq int64, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT seq, ts, actor_type, actor_id, actor_name, action, target_type, target_id, details, client_ip, prev_hash, hash
		FROM audit_log WHERE ($1 = 0 OR seq < $1) ORDER BY seq DESC LIMIT $2`
	rows, err := l.pool.Query(ctx, q, beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var det []byte
		if err := rows.Scan(&e.Seq, &e.Time, &e.ActorType, &e.ActorID, &e.ActorName, &e.Action,
			&e.TargetType, &e.TargetID, &det, &e.ClientIP, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.Details = det
		out = append(out, e)
	}
	return out, rows.Err()
}

// canonicalJSON bringt beliebige Details in eine eindeutige Form
// (sortierte Schlüssel, Zahlen unverändert), die auch nach dem Umweg über
// PostgreSQL-jsonb wieder identisch erzeugt werden kann.
func canonicalJSON(v any) (json.RawMessage, error) {
	if v == nil {
		return json.RawMessage("{}"), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return canonicalJSONBytes(b)
}

func canonicalJSONBytes(b []byte) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return nil, err
	}
	out, err := json.Marshal(x) // Maps werden von encoding/json sortiert
	if err != nil {
		return nil, err
	}
	return out, nil
}
