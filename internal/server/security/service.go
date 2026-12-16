package security

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
)

const (
	ActionKeyEscrowed = "security.key_escrowed"
	ActionKeyRevealed = "security.key_revealed"
	ActionAction      = "security.action"
)

var (
	ErrNotFound = errors.New("nicht gefunden")
	ErrBadInput = errors.New("ungültige Angaben")
)

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	kek   *crypt.Box
	Now   func() time.Time
}

func New(pool *pgxpool.Pool, a *audit.Log, masterKey []byte) (*Service, error) {
	kek, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeBitLockerKEK))
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, audit: a, kek: kek}, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// StoreState speichert den gemeldeten Status, markiert Schlüssel, deren
// Schutzvorrichtung das Gerät nicht mehr meldet, als ersetzt und liefert die
// bereits hinterlegten Wiederherstellungs-IDs.
func (s *Service) StoreState(ctx context.Context, deviceID string, st agentproto.SecurityState) ([]string, error) {
	collected := s.now()
	if t, err := time.Parse(time.RFC3339, st.CollectedAt); err == nil {
		collected = t
	}
	// Nur gültige IDs übernehmen; Volumes ohne BitLocker-Daten lassen Schlüssel unverändert.
	reported := map[string]bool{}
	mounts := []string{}
	for i, v := range st.Volumes {
		if v.Kind != "bitlocker" {
			continue
		}
		mounts = append(mounts, strings.ToUpper(v.Mount))
		ids := []string{}
		for _, id := range v.RecoveryIDs {
			if n, ok := NormalizeProtectorID(id); ok {
				reported[n] = true
				ids = append(ids, n)
			}
		}
		st.Volumes[i].RecoveryIDs = ids
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	if len(raw) > 4<<20 {
		return nil, fmt.Errorf("%w: Status zu groß", ErrBadInput)
	}
	var escrowed []string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		ids := make([]string, 0, len(reported))
		for id := range reported {
			ids = append(ids, id)
		}
		// Ältere Meldungen (z. B. verspätet zugestellt) überschreiben keinen neueren Stand.
		var stored *time.Time
		if err := tx.QueryRow(ctx, "SELECT collected_at FROM device_security WHERE device_id=$1 FOR UPDATE", deviceID).Scan(&stored); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if stored != nil && collected.Before(*stored) {
			return s.escrowedIDs(ctx, tx, deviceID, ids, &escrowed)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_security (device_id, collected_at, received_at, data) VALUES ($1,$2,$3,$4)
			ON CONFLICT (device_id) DO UPDATE SET collected_at=EXCLUDED.collected_at, received_at=EXCLUDED.received_at, data=EXCLUDED.data`,
			deviceID, collected, s.now(), raw); err != nil {
			return err
		}
		// Ersetzt: Laufwerk gemeldet, Schutzvorrichtung nicht mehr vorhanden. Wieder gemeldet: aktiv.
		if _, err := tx.Exec(ctx, `UPDATE bitlocker_key SET retired_at = $4
			WHERE device_id=$1 AND retired_at IS NULL AND upper(mount) = ANY($2) AND NOT (protector_id = ANY($3))`, deviceID, mounts, ids, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE bitlocker_key SET retired_at = NULL WHERE device_id=$1 AND retired_at IS NOT NULL AND protector_id = ANY($2)`, deviceID, ids); err != nil {
			return err
		}
		return s.escrowedIDs(ctx, tx, deviceID, ids, &escrowed)
	})
	if escrowed == nil {
		escrowed = []string{}
	}
	return escrowed, err
}

// escrowedIDs: welche der gemeldeten Wiederherstellungs-IDs hinterlegt sind.
func (s *Service) escrowedIDs(ctx context.Context, tx pgx.Tx, deviceID string, ids []string, out *[]string) error {
	rows, err := tx.Query(ctx, "SELECT protector_id FROM bitlocker_key WHERE device_id=$1 AND protector_id = ANY($2)", deviceID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		*out = append(*out, id)
	}
	return rows.Err()
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func keyAAD(deviceID, protectorID string) []byte { return []byte(deviceID + "|" + protectorID) }

// Escrow hinterlegt ein Wiederherstellungskennwort (Envelope-Verschlüsselung)
// und prüft es durch erneutes Entschlüsseln, bevor es bestätigt wird.
func (s *Service) Escrow(ctx context.Context, deviceID string, k agentproto.EscrowKey) (agentproto.EscrowAck, error) {
	pid, ok := NormalizeProtectorID(k.ProtectorID)
	if !ok {
		return agentproto.EscrowAck{}, fmt.Errorf("%w: Schutzvorrichtungs-ID", ErrBadInput)
	}
	pw, err := CheckRecoveryPassword(k.RecoveryPassword)
	if err != nil {
		return agentproto.EscrowAck{}, fmt.Errorf("%w: %v", ErrBadInput, err)
	}
	mount := strings.ToUpper(strings.TrimSpace(k.Mount))
	if mount == "" || len(mount) > 260 {
		return agentproto.EscrowAck{}, fmt.Errorf("%w: Laufwerk", ErrBadInput)
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return agentproto.EscrowAck{}, err
	}
	box, err := crypt.NewBox(dek)
	if err != nil {
		return agentproto.EscrowAck{}, err
	}
	id := newUUID()
	keyEnc := box.Seal([]byte(pw), keyAAD(deviceID, pid))
	dekEnc := s.kek.Seal(dek, []byte(id))
	clear(dek)
	var keyID string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO bitlocker_key (id, device_id, mount, protector_id, key_enc, dek_enc, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (device_id, protector_id) DO UPDATE SET id=EXCLUDED.id, mount=EXCLUDED.mount, key_enc=EXCLUDED.key_enc, dek_enc=EXCLUDED.dek_enc, retired_at=NULL
			RETURNING id::text`, id, deviceID, mount, pid, keyEnc, dekEnc, s.now()).Scan(&keyID)
		if err != nil {
			return err
		}
		// Nachprüfung: gespeicherten Datensatz lesen und entschlüsseln.
		got, err := s.decrypt(ctx, tx, keyID)
		if err != nil || got != pw {
			return errors.New("Nachprüfung des hinterlegten Schlüssels fehlgeschlagen")
		}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "agent", ID: deviceID, Name: "Agent"}, ActionKeyEscrowed,
			audit.Target{Type: "device", ID: deviceID}, map[string]string{"mount": mount, "protectorId": pid})
	})
	if err != nil {
		return agentproto.EscrowAck{}, err
	}
	return agentproto.EscrowAck{Stored: true, KeyID: keyID}, nil
}

func (s *Service) decrypt(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, keyID string) (string, error) {
	var deviceID, pid string
	var keyEnc, dekEnc []byte
	err := q.QueryRow(ctx, "SELECT device_id::text, protector_id, key_enc, dek_enc FROM bitlocker_key WHERE id=$1::uuid", keyID).Scan(&deviceID, &pid, &keyEnc, &dekEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	dek, err := s.kek.Open(dekEnc, []byte(keyID))
	if err != nil {
		return "", errors.New("Datenschlüssel nicht entschlüsselbar")
	}
	defer clear(dek)
	box, err := crypt.NewBox(dek)
	if err != nil {
		return "", err
	}
	pw, err := box.Open(keyEnc, keyAAD(deviceID, pid))
	if err != nil {
		return "", errors.New("Schlüssel nicht entschlüsselbar")
	}
	return string(pw), nil
}

// KeyInfo: Metadaten eines hinterlegten Schlüssels (ohne Kennwort).
type KeyInfo struct {
	ID             string     `json:"id"`
	DeviceID       string     `json:"deviceId"`
	Hostname       string     `json:"hostname"`
	Mount          string     `json:"mount"`
	ProtectorID    string     `json:"protectorId"`
	CreatedAt      time.Time  `json:"createdAt"`
	RetiredAt      *time.Time `json:"retiredAt"`
	RevealedCount  int        `json:"revealedCount"`
	LastRevealedAt *time.Time `json:"lastRevealedAt"`
}

func (s *Service) keys(ctx context.Context, where string, args ...any) ([]KeyInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT k.id::text, k.device_id::text, d.hostname, k.mount, k.protector_id, k.created_at, k.retired_at, k.revealed_count, k.last_revealed_at
		FROM bitlocker_key k JOIN device d ON d.id = k.device_id WHERE `+where+` ORDER BY d.hostname, k.retired_at NULLS FIRST, k.created_at DESC LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KeyInfo{}
	for rows.Next() {
		var k KeyInfo
		if err := rows.Scan(&k.ID, &k.DeviceID, &k.Hostname, &k.Mount, &k.ProtectorID, &k.CreatedAt, &k.RetiredAt, &k.RevealedCount, &k.LastRevealedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeviceKeys listet die Schlüssel eines Geräts.
func (s *Service) DeviceKeys(ctx context.Context, deviceID string) ([]KeyInfo, error) {
	return s.keys(ctx, "k.device_id = $1::uuid", deviceID)
}

// SearchKeys sucht nach dem Anfang der Wiederherstellungsschlüssel-ID (wie
// auf dem Wiederherstellungsbildschirm angezeigt) oder nach dem Gerätenamen.
func (s *Service) SearchKeys(ctx context.Context, q string) ([]KeyInfo, error) {
	q = strings.ToUpper(strings.Trim(strings.TrimSpace(q), "{}"))
	if len(q) < 4 || len(q) > 64 {
		return nil, fmt.Errorf("%w: mindestens 4 Zeichen", ErrBadInput)
	}
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
	return s.keys(ctx, `(k.protector_id LIKE $1 || '%' OR upper(d.hostname) LIKE '%' || $1 || '%')`, esc)
}

// Reveal entschlüsselt einen Schlüssel für einen Administrator. Grund ist
// Pflicht; ohne erfolgreichen Audit-Eintrag wird nichts herausgegeben.
func (s *Service) Reveal(ctx context.Context, actor audit.Actor, keyID, reason string) (string, *KeyInfo, error) {
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < 5 || len(reason) > 500 {
		return "", nil, fmt.Errorf("%w: bitte einen Grund angeben (mindestens 5 Zeichen)", ErrBadInput)
	}
	ks, err := s.keys(ctx, "k.id::text = $1", keyID)
	if err != nil {
		return "", nil, err
	}
	if len(ks) == 0 {
		return "", nil, ErrNotFound
	}
	k := ks[0]
	var pw string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		pw, err = s.decrypt(ctx, tx, keyID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE bitlocker_key SET revealed_count = revealed_count + 1, last_revealed_at = $2 WHERE id=$1::uuid", keyID, s.now()); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionKeyRevealed, audit.Target{Type: "device", ID: k.DeviceID},
			map[string]string{"hostname": k.Hostname, "mount": k.Mount, "protectorId": k.ProtectorID, "reason": reason})
	})
	if err != nil {
		return "", nil, err
	}
	k.RevealedCount++
	return pw, &k, nil
}

// LogAction protokolliert eine aus der Oberfläche gestartete Sicherheitsaktion.
func (s *Service) LogAction(ctx context.Context, actor audit.Actor, deviceIDs []string, action string, params map[string]string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, id := range deviceIDs {
			if err := s.audit.WriteTx(ctx, tx, actor, ActionAction, audit.Target{Type: "device", ID: id}, map[string]any{"action": action, "params": params}); err != nil {
				return err
			}
		}
		return nil
	})
}
