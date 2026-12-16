// Package devices verwaltet Geräte, Registrierungstokens, Gerätezertifikate
// und Inventar.
package devices

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/pki"
)

var (
	ErrTokenInvalid = errors.New("Registrierungstoken ungültig, abgelaufen oder aufgebraucht")
	ErrNotFound     = errors.New("Gerät nicht gefunden")
	ErrRevoked      = errors.New("Gerät oder Zertifikat widerrufen")
	ErrBadInput     = errors.New("ungültige Angaben")
	ErrBlocked      = errors.New("Gerät wurde gesperrt; ein Administrator muss es erst wieder zulassen")
)

// Audit-Aktionen dieses Pakets.
const (
	ActionTokenCreated  = "enrollment_token.created"
	ActionTokenRevoked  = "enrollment_token.revoked"
	ActionDeviceEnroll  = "device.enrolled"
	ActionDeviceReplace = "device.replaced"
	ActionDeviceRevoke  = "device.revoked"
	ActionDeviceUnblock = "device.unblocked"
	ActionCertRenewed   = "device.cert_renewed"
)

const tokenPrefix = "pt_"

// Service ist die Geräteverwaltung.
type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	ca    *pki.CA
	// OnRevoke wird nach dem Widerruf aufgerufen (Verbindung trennen).
	OnRevoke func(deviceID string)
}

func NewService(pool *pgxpool.Pool, a *audit.Log, ca *pki.CA) *Service {
	return &Service{pool: pool, audit: a, ca: ca}
}

// Pool liefert den Datenbank-Pool (für zugehörige Dienste und Tests).
func (s *Service) Pool() *pgxpool.Pool { return s.pool }

// Audit liefert das Audit-Log (für Rückmeldungen der Agenten).
func (s *Service) Audit() *audit.Log { return s.audit }

// CA liefert die Geräte-CA.
func (s *Service) CA() *pki.CA { return s.ca }

func hashToken(t string) []byte { h := sha256.Sum256([]byte(t)); return h[:] }

// ---- Registrierungstokens -------------------------------------------------------

type Token struct {
	ID          string     `json:"id"`
	Description string     `json:"description"`
	CreatedBy   string     `json:"createdBy"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	MaxUses     int        `json:"maxUses"`
	Uses        int        `json:"uses"`
	RevokedAt   *time.Time `json:"revokedAt"`
}

// CreateToken erzeugt ein Token. Der Klartext wird nur hier einmal
// zurückgegeben und nirgends gespeichert.
func (s *Service) CreateToken(ctx context.Context, actor audit.Actor, desc string, validFor time.Duration, maxUses int) (string, *Token, error) {
	if validFor <= 0 || validFor > 30*24*time.Hour || maxUses < 1 || maxUses > 10000 || len(desc) > 200 {
		return "", nil, ErrBadInput
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	plain := tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	t := &Token{Description: strings.TrimSpace(desc), CreatedBy: actor.Name, MaxUses: maxUses}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO enrollment_token (token_hash, description, created_by, expires_at, max_uses)
			VALUES ($1,$2,$3,$4,$5) RETURNING id::text, created_at, expires_at`,
			hashToken(plain), t.Description, t.CreatedBy, time.Now().Add(validFor), maxUses).Scan(&t.ID, &t.CreatedAt, &t.ExpiresAt)
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTokenCreated, audit.Target{Type: "enrollment_token", ID: t.ID},
			map[string]any{"beschreibung": t.Description, "gueltig_bis": t.ExpiresAt, "max_nutzungen": maxUses})
	})
	if err != nil {
		return "", nil, err
	}
	return plain, t, nil
}

func (s *Service) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, description, created_by, created_at, expires_at, max_uses, uses, revoked_at
		FROM enrollment_token ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Token{}
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Description, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.MaxUses, &t.Uses, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) RevokeToken(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE enrollment_token SET revoked_at = now() WHERE id::text = $1 AND revoked_at IS NULL", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTokenRevoked, audit.Target{Type: "enrollment_token", ID: id}, nil)
	})
}

// ---- Registrierung ----------------------------------------------------------------

func validInfo(d agentproto.DeviceInfo) bool {
	ok := func(s string, max int) bool { return len(s) <= max }
	return d.Hostname != "" && ok(d.Hostname, 255) && ok(d.OSName, 200) && ok(d.OSVersion, 100) &&
		ok(d.Arch, 32) && ok(d.AgentVersion, 64) && ok(d.MachineID, 128) &&
		(d.OSFamily == "windows" || d.OSFamily == "linux" || d.OSFamily == "darwin")
}

// Enroll registriert ein Gerät mit einem Token und stellt sein Zertifikat aus.
// Meldet sich ein Rechner mit bekannter MachineID neu an (z. B. nach
// Neuinstallation des Agenten), wird der alte Geräteeintrag widerrufen.
func (s *Service) Enroll(ctx context.Context, req agentproto.EnrollRequest, ip string) (*agentproto.EnrollResponse, error) {
	if req.ProtocolVersion != agentproto.Version || !validInfo(req.Device) || !strings.HasPrefix(req.Token, tokenPrefix) || len(req.Token) > 100 {
		return nil, ErrBadInput
	}
	var resp *agentproto.EnrollResponse
	var replaced []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tokenID string
		var pkg bool
		var created time.Time
		err := tx.QueryRow(ctx, `UPDATE enrollment_token SET uses = uses + 1
			WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses
			RETURNING id::text, package, created_at`, hashToken(req.Token)).Scan(&tokenID, &pkg, &created)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTokenInvalid
		}
		if err != nil {
			return err
		}
		d := req.Device
		// Die Installationspakete gelten unbegrenzt: Ein gesperrtes Gerät käme damit sofort zurück.
		// Nur ein nach der Sperre erzeugtes Token (z. B. OS-Deployment) zählt als bewusste Wiederaufnahme.
		unblocked := false
		if d.MachineID != "" {
			var blockedAt *time.Time
			if err := tx.QueryRow(ctx, "SELECT max(revoked_at) FROM device WHERE machine_id = $1 AND blocked", d.MachineID).Scan(&blockedAt); err != nil {
				return err
			}
			if blockedAt != nil && (pkg || !created.After(*blockedAt)) {
				return ErrBlocked
			}
			if blockedAt != nil {
				if _, err := tx.Exec(ctx, "UPDATE device SET blocked = false WHERE machine_id = $1", d.MachineID); err != nil {
					return err
				}
				unblocked = true
			}
		}
		var deviceID string
		details := map[string]string{"hostname": d.Hostname, "os": d.OSName + " " + d.OSVersion, "token": tokenID}
		if unblocked {
			details["sperre"] = "durch neues Token aufgehoben"
		}
		if err := tx.QueryRow(ctx, `INSERT INTO device (hostname, os_family, os_name, os_version, arch, agent_version, machine_id, enrolled_token, last_ip)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id::text`,
			d.Hostname, d.OSFamily, d.OSName, d.OSVersion, d.Arch, d.AgentVersion, d.MachineID, tokenID, ip).Scan(&deviceID); err != nil {
			return err
		}
		cert, err := s.ca.SignDevice(req.CSR, deviceID)
		if err != nil {
			return errors.Join(ErrBadInput, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO device_cert (serial, device_id, not_before, not_after) VALUES ($1,$2,$3,$4)",
			cert.Serial, deviceID, cert.NotBefore, cert.NotAfter); err != nil {
			return err
		}
		details["zertifikat"] = cert.Serial
		agentActor := audit.Actor{Type: "agent", ID: deviceID, Name: d.Hostname, IP: ip}
		if d.MachineID != "" {
			rows, err := tx.Query(ctx, `UPDATE device SET revoked_at = now() WHERE machine_id = $1 AND id::text <> $2 AND revoked_at IS NULL RETURNING id::text`, d.MachineID, deviceID)
			if err != nil {
				return err
			}
			replaced, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, old := range replaced {
				if _, err := tx.Exec(ctx, "UPDATE device_cert SET revoked_at = now() WHERE device_id::text = $1 AND revoked_at IS NULL", old); err != nil {
					return err
				}
				if err := s.audit.WriteTx(ctx, tx, agentActor, ActionDeviceReplace, audit.Target{Type: "device", ID: old}, map[string]string{"ersetzt_durch": deviceID}); err != nil {
					return err
				}
			}
		}
		if err := s.audit.WriteTx(ctx, tx, agentActor, ActionDeviceEnroll, audit.Target{Type: "device", ID: deviceID}, details); err != nil {
			return err
		}
		resp = &agentproto.EnrollResponse{DeviceID: deviceID, Certificate: cert.PEM, CA: s.ca.CertPEM}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, old := range replaced {
		if s.OnRevoke != nil {
			s.OnRevoke(old)
		}
	}
	return resp, nil
}

// Authorize prüft bei jeder Anfrage, ob Gerät und Zertifikat gültig sind.
func (s *Service) Authorize(ctx context.Context, deviceID, serial string) error {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT d.revoked_at IS NULL AND c.revoked_at IS NULL
		FROM device_cert c JOIN device d ON d.id = c.device_id
		WHERE c.serial = $1 AND d.id::text = $2`, serial, deviceID).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ok) {
		return ErrRevoked
	}
	return err
}

// Renew stellt einem gültigen Gerät ein neues Zertifikat aus.
func (s *Service) Renew(ctx context.Context, deviceID, csr, ip string) (string, error) {
	cert, err := s.ca.SignDevice(csr, deviceID)
	if err != nil {
		return "", errors.Join(ErrBadInput, err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO device_cert (serial, device_id, not_before, not_after) VALUES ($1,$2,$3,$4)",
			cert.Serial, deviceID, cert.NotBefore, cert.NotAfter); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "agent", ID: deviceID, IP: ip}, ActionCertRenewed,
			audit.Target{Type: "device", ID: deviceID}, map[string]any{"zertifikat": cert.Serial, "gueltig_bis": cert.NotAfter})
	})
	if err != nil {
		return "", err
	}
	return cert.PEM, nil
}

// Touch vermerkt Kontakt und aktualisiert die Grunddaten des Geräts.
func (s *Service) Touch(ctx context.Context, deviceID, ip string, d *agentproto.DeviceInfo) error {
	if d != nil && validInfo(*d) {
		_, err := s.pool.Exec(ctx, `UPDATE device SET last_seen_at = now(), last_ip = $2, hostname = $3, os_name = $4,
			os_version = $5, arch = $6, agent_version = $7 WHERE id::text = $1`,
			deviceID, ip, d.Hostname, d.OSName, d.OSVersion, d.Arch, d.AgentVersion)
		return err
	}
	_, err := s.pool.Exec(ctx, "UPDATE device SET last_seen_at = now(), last_ip = $2 WHERE id::text = $1", deviceID, ip)
	return err
}

// SaveInventory speichert das aktuelle Inventar eines Geräts.
func (s *Service) SaveInventory(ctx context.Context, deviceID string, collectedAt time.Time, data json.RawMessage) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO device_inventory (device_id, collected_at, data) VALUES ($1,$2,$3)
		ON CONFLICT (device_id) DO UPDATE SET collected_at = EXCLUDED.collected_at, received_at = now(), data = EXCLUDED.data`,
		deviceID, collectedAt, []byte(data))
	return err
}

// ---- Abfrage und Verwaltung ----------------------------------------------------

type Device struct {
	ID           string     `json:"id"`
	Hostname     string     `json:"hostname"`
	OSFamily     string     `json:"osFamily"`
	OSName       string     `json:"osName"`
	OSVersion    string     `json:"osVersion"`
	Arch         string     `json:"arch"`
	AgentVersion string     `json:"agentVersion"`
	EnrolledAt   time.Time  `json:"enrolledAt"`
	LastSeenAt   *time.Time `json:"lastSeenAt"`
	LastIP       string     `json:"lastIp"`
	RevokedAt    *time.Time `json:"revokedAt"`
	Blocked      bool       `json:"blocked"` // vom Administrator gesperrt; sonst bei RevokedAt: durch Neuinstallation ersetzt
	UpdateRing   string     `json:"updateRing"`
	PatchRing    string     `json:"patchRing"` // Update-Ring des Update-Managements
	Online       bool       `json:"online"`
	// Mode: agent | ssh (agentlos, siehe internal/server/agentless)
	Mode string `json:"mode"`
}

const deviceCols = `id::text, hostname, os_family, os_name, os_version, arch, agent_version, enrolled_at, last_seen_at, last_ip, revoked_at, blocked, update_ring, mode,
	coalesce((SELECT r.name FROM patch_ring r WHERE r.id = device.patch_ring_id OR (device.patch_ring_id IS NULL AND r.is_default) ORDER BY (r.id = device.patch_ring_id) DESC NULLS LAST LIMIT 1), '')`

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.Hostname, &d.OSFamily, &d.OSName, &d.OSVersion, &d.Arch, &d.AgentVersion, &d.EnrolledAt, &d.LastSeenAt, &d.LastIP, &d.RevokedAt, &d.Blocked, &d.UpdateRing, &d.Mode, &d.PatchRing)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

// List liefert alle (nicht widerrufenen, wenn includeRevoked=false) Geräte.
func (s *Service) List(ctx context.Context, includeRevoked bool) ([]*Device, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+deviceCols+" FROM device WHERE ($1 OR revoked_at IS NULL) ORDER BY lower(hostname)", includeRevoked)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Service) Get(ctx context.Context, id string) (*Device, error) {
	return scanDevice(s.pool.QueryRow(ctx, "SELECT "+deviceCols+" FROM device WHERE id::text = $1", id))
}

// Inventory liefert das zuletzt gemeldete Inventar (nil, wenn keines vorliegt).
func (s *Service) Inventory(ctx context.Context, id string) (json.RawMessage, *time.Time, error) {
	var data []byte
	var at time.Time
	err := s.pool.QueryRow(ctx, "SELECT data, collected_at FROM device_inventory WHERE device_id::text = $1", id).Scan(&data, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	return data, &at, err
}

// Revoke sperrt ein Gerät dauerhaft (Zertifikate ungültig, Verbindung getrennt).
func (s *Service) Revoke(ctx context.Context, actor audit.Actor, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var host string
		err := tx.QueryRow(ctx, "UPDATE device SET revoked_at = now(), blocked = true WHERE id::text = $1 AND revoked_at IS NULL RETURNING hostname", id).Scan(&host)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE device_cert SET revoked_at = now() WHERE device_id::text = $1 AND revoked_at IS NULL", id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionDeviceRevoke, audit.Target{Type: "device", ID: id}, map[string]string{"hostname": host})
	})
	if err == nil && s.OnRevoke != nil {
		s.OnRevoke(id)
	}
	return err
}

// Unblock lässt einen gesperrten Rechner wieder zur Registrierung zu. Der alte
// Geräteeintrag und sein Zertifikat bleiben ungültig.
func (s *Service) Unblock(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var host, machine string
		err := tx.QueryRow(ctx, "UPDATE device SET blocked = false WHERE id::text = $1 AND blocked RETURNING hostname, machine_id", id).Scan(&host, &machine)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if machine != "" {
			if _, err := tx.Exec(ctx, "UPDATE device SET blocked = false WHERE machine_id = $1", machine); err != nil {
				return err
			}
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionDeviceUnblock, audit.Target{Type: "device", ID: id}, map[string]string{"hostname": host})
	})
}

// ActionRingChanged: Update-Ring eines Geräts geändert.
const ActionRingChanged = "device.update_ring"

// SetUpdateRing ordnet ein Gerät dem Ring "test" oder "standard" zu.
func (s *Service) SetUpdateRing(ctx context.Context, actor audit.Actor, id, ring string) error {
	if ring != "test" && ring != "standard" {
		return ErrBadInput
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var host string
		err := tx.QueryRow(ctx, "UPDATE device SET update_ring = $2 WHERE id::text = $1 RETURNING hostname", id, ring).Scan(&host)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionRingChanged, audit.Target{Type: "device", ID: id}, map[string]string{"hostname": host, "ring": ring})
	})
}
