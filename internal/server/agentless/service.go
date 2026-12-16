// Package agentless verwaltet Linux-Geräte ohne Agent (Debian/Ubuntu).
//
// Der Worker verbindet sich per SSH: ein eigener Ed25519-Schlüssel je
// Gerät (verschlüsselt mit dem Master-Key), Host-Key fest nach Bestätigung
// durch einen Administrator. Inventar, Update-Suche und -Installation sowie
// Aufträge (Teilmenge der Schritte, tasks.CheckAgentless) laufen über
// dieselben Datenstrukturen wie beim Agenten.
package agentless

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
	"github.com/Melone155/EDGAR/internal/server/jobs"
)

// Audit-Aktionen.
const (
	ActionCreated          = "agentless.created"
	ActionUpdated          = "agentless.updated"
	ActionHostKeyConfirmed = "agentless.hostkey_confirmed"
	ActionHostKeyReset     = "agentless.hostkey_reset"
	ActionKeyRotated       = "agentless.key_rotated"
	ActionKeyPromoted      = "agentless.key_promoted"
	ActionRequested        = "agentless.requested"
)

var (
	ErrNotFound = errors.New("agentloses Gerät nicht gefunden")
	ErrBadInput = errors.New("ungültige Angaben")
	ErrRevoked  = errors.New("Gerät ist gesperrt")
)

// PatchStore ist das Update-Management (internal/server/patches).
type PatchStore interface {
	StoreScan(ctx context.Context, deviceID, osFamily string, scan agentproto.UpdateScan) error
	StoreResults(ctx context.Context, deviceID string, res agentproto.PatchResults) error
	Policy(ctx context.Context, deviceID string) (*agentproto.UpdatePolicy, error)
}

// Service verwaltet die agentlosen Geräte.
type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	box   *crypt.Box
	// Für den Worker (in der API-Rolle reichen pool/audit/box):
	Jobs    *jobs.Service
	Patches PatchStore
	// RepoPath liefert den Pfad einer Repository-Datei (repo.Service.Path).
	RepoPath func(sha string) (string, error)
	Log      *slog.Logger
	// Interval: Abstand für Inventar und Update-Suche (Standard 6 Stunden).
	Interval time.Duration
	// Concurrency: gleichzeitige Verbindungen (Standard 8).
	Concurrency int
	// Now für Tests.
	Now func() time.Time
	// dial ist in Tests ersetzbar (sonst SSH).
	dial func(ctx context.Context, ep Endpoint, signer ssh.Signer, hostKey ssh.PublicKey, seen *ssh.PublicKey) (Runner, func(), error)

	busyMu sync.Mutex
	busy   map[string]bool
}

func New(pool *pgxpool.Pool, a *audit.Log, masterKey []byte) (*Service, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeSSHKey))
	if err != nil {
		return nil, err
	}
	s := &Service{pool: pool, audit: a, box: box, busy: map[string]bool{}}
	s.dial = func(ctx context.Context, ep Endpoint, signer ssh.Signer, hostKey ssh.PublicKey, seen *ssh.PublicKey) (Runner, func(), error) {
		c, err := dialSSH(ctx, ep, signer, hostKey, seen)
		if err != nil {
			return nil, nil, err
		}
		return sshRunner{c: c}, func() { c.Close() }, nil
	}
	return s, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Target ist ein agentloses Gerät mit seinen SSH-Angaben.
type Target struct {
	DeviceID string `json:"deviceId"`
	Hostname string `json:"hostname"`
	OSName   string `json:"osName"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Level    string `json:"level"` // inventory | manage
	Paused   bool   `json:"paused"`
	// AuthorizedKey: Zeile für ~/.ssh/authorized_keys des Zielbenutzers.
	AuthorizedKey     string     `json:"authorizedKey"`
	NextAuthorizedKey string     `json:"nextAuthorizedKey,omitempty"`
	HostKeyType       string     `json:"hostKeyType"`
	HostKeyFP         string     `json:"hostKeyFingerprint"`     // bestätigt
	HostKeySeenFP     string     `json:"hostKeySeenFingerprint"` // zuletzt gesehen, unbestätigt
	ExpectedFP        string     `json:"expectedFingerprint"`
	InventoryAt       *time.Time `json:"inventoryAt"`
	ScanAt            *time.Time `json:"scanAt"`
	LastContactAt     *time.Time `json:"lastContactAt"`
	LastError         string     `json:"lastError"`
	FailCount         int        `json:"failCount"`
	NextTryAt         *time.Time `json:"nextTryAt"`
	CreatedBy         string     `json:"createdBy"`
	CreatedAt         time.Time  `json:"createdAt"`
	RevokedAt         *time.Time `json:"revokedAt"`
	KeyWiped          bool       `json:"keyWiped"`
}

const targetCols = `t.device_id::text, d.hostname, d.os_name, t.address, t.port, t.username, t.level, t.paused, t.public_key, t.next_public_key,
	t.host_key, t.host_key_seen, t.expected_fp, t.inventory_at, t.scan_at, t.last_contact_at, t.last_error, t.fail_count, t.next_try_at,
	t.created_by, t.created_at, d.revoked_at, t.key_enc IS NULL`

func scanTarget(row pgx.Row) (*Target, error) {
	var t Target
	var pub, next, hk, seen string
	err := row.Scan(&t.DeviceID, &t.Hostname, &t.OSName, &t.Address, &t.Port, &t.Username, &t.Level, &t.Paused, &pub, &next,
		&hk, &seen, &t.ExpectedFP, &t.InventoryAt, &t.ScanAt, &t.LastContactAt, &t.LastError, &t.FailCount, &t.NextTryAt,
		&t.CreatedBy, &t.CreatedAt, &t.RevokedAt, &t.KeyWiped)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if pub != "" && !t.KeyWiped {
		t.AuthorizedKey = authorizedLine(pub, t.Hostname)
	}
	if next != "" {
		t.NextAuthorizedKey = authorizedLine(next, t.Hostname)
	}
	if k := parseKey(hk); k != nil {
		t.HostKeyType, t.HostKeyFP = k.Type(), ssh.FingerprintSHA256(k)
	}
	if k := parseKey(seen); k != nil {
		t.HostKeySeenFP = ssh.FingerprintSHA256(k)
	}
	return &t, nil
}

// authorizedLine: "restrict" verbietet Weiterleitungen und Terminal; nur Befehle.
func authorizedLine(pub, host string) string {
	return "restrict " + strings.TrimSpace(pub) + " edgar:" + host
}

func parseKey(s string) ssh.PublicKey {
	if s == "" {
		return nil
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil
	}
	return k
}

func (s *Service) List(ctx context.Context) ([]*Target, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+targetCols+" FROM ssh_target t JOIN device d ON d.id = t.device_id ORDER BY lower(d.hostname)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) Get(ctx context.Context, id string) (*Target, error) {
	return scanTarget(s.pool.QueryRow(ctx, "SELECT "+targetCols+" FROM ssh_target t JOIN device d ON d.id = t.device_id WHERE t.device_id::text = $1", id))
}

// ---- Anlegen und Ändern ---------------------------------------------------------------

type Input struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Level    string `json:"level"`
	Paused   bool   `json:"paused"`
	// HostKeyFingerprint (optional, nur beim Anlegen): SHA256:… von
	// "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"; stimmt der erste
	// gesehene Host-Key damit überein, gilt er als bestätigt.
	HostKeyFingerprint string `json:"hostKeyFingerprint"`
}

var (
	hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$`)
	userRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	fpRE   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

func (in *Input) normalize(create bool) error {
	in.Name, in.Address, in.Username = strings.TrimSpace(in.Name), strings.TrimSpace(in.Address), strings.TrimSpace(in.Username)
	in.HostKeyFingerprint = strings.TrimSpace(in.HostKeyFingerprint)
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Name == "" {
		in.Name = in.Address
	}
	var problems []string
	if net.ParseIP(in.Address) == nil && !hostRE.MatchString(in.Address) {
		problems = append(problems, "Adresse (Hostname oder IP)")
	}
	if in.Port < 1 || in.Port > 65535 {
		problems = append(problems, "Port")
	}
	if !userRE.MatchString(in.Username) {
		problems = append(problems, "Benutzer")
	}
	if in.Level != "inventory" && in.Level != "manage" {
		problems = append(problems, "Stufe")
	}
	if len(in.Name) > 255 || strings.ContainsAny(in.Name, "\n\r\t") {
		problems = append(problems, "Name")
	}
	if create && in.HostKeyFingerprint != "" && !fpRE.MatchString(in.HostKeyFingerprint) {
		problems = append(problems, "Fingerabdruck (Format SHA256:…)")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrBadInput, strings.Join(problems, ", "))
	}
	return nil
}

// newKey erzeugt einen Ed25519-Schlüssel: verschlüsselter Seed und öffentlicher Schlüssel.
func (s *Service) newKey(deviceID string) ([]byte, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	return s.box.Seal(priv.Seed(), []byte(deviceID)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), nil
}

func (s *Service) signer(enc []byte, deviceID string) (ssh.Signer, error) {
	seed, err := s.box.Open(enc, []byte(deviceID))
	if err != nil {
		return nil, fmt.Errorf("SSH-Schlüssel nicht lesbar (Master-Key geändert?): %w", err)
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// Create legt Gerät und SSH-Ziel an. Der private Schlüssel verlässt den Server nie.
func (s *Service) Create(ctx context.Context, actor audit.Actor, in Input) (*Target, error) {
	if err := in.normalize(true); err != nil {
		return nil, err
	}
	var id string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO device (hostname, os_family, mode, last_ip) VALUES ($1,'linux','ssh',$2) RETURNING id::text`,
			in.Name, in.Address).Scan(&id); err != nil {
			return err
		}
		enc, pub, err := s.newKey(id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ssh_target (device_id, address, port, username, level, paused, key_enc, public_key, expected_fp, created_by, inventory_requested, scan_requested)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,true)`, id, in.Address, in.Port, in.Username, in.Level, in.Paused, enc, pub, in.HostKeyFingerprint, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionCreated, audit.Target{Type: "device", ID: id},
			map[string]any{"name": in.Name, "adresse": in.Address, "port": in.Port, "benutzer": in.Username, "stufe": in.Level, "schluessel": pub})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// Update ändert Adresse, Benutzer, Stufe oder Pause. Der Host-Key bleibt
// fest: zeigt die neue Adresse auf ein anderes System, schlägt die
// Verbindung fehl, bis der Host-Key zurückgesetzt und neu bestätigt ist.
func (s *Service) Update(ctx context.Context, actor audit.Actor, id string, in Input) (*Target, error) {
	if err := in.normalize(false); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE ssh_target SET address=$2, port=$3, username=$4, level=$5, paused=$6, updated_at=now(), fail_count=0, next_try_at=NULL
			WHERE device_id::text=$1`, id, in.Address, in.Port, in.Username, in.Level, in.Paused)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "UPDATE device SET hostname=$2 WHERE id::text=$1", id, in.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionUpdated, audit.Target{Type: "device", ID: id},
			map[string]any{"name": in.Name, "adresse": in.Address, "port": in.Port, "benutzer": in.Username, "stufe": in.Level, "pausiert": in.Paused})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// RotateKey erzeugt einen neuen Schlüssel. Bis er sich einmal anmelden
// konnte, gilt der bisherige weiter (Wechsel ohne Unterbrechung): neue Zeile
// in authorized_keys eintragen, nach dem nächsten Kontakt alte entfernen.
func (s *Service) RotateKey(ctx context.Context, actor audit.Actor, id string) (*Target, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var revoked bool
		if err := tx.QueryRow(ctx, "SELECT d.revoked_at IS NOT NULL FROM ssh_target t JOIN device d ON d.id=t.device_id WHERE t.device_id::text=$1 FOR UPDATE OF t", id).Scan(&revoked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if revoked {
			return ErrRevoked
		}
		enc, pub, err := s.newKey(id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE ssh_target SET next_key_enc=$2, next_public_key=$3, updated_at=now() WHERE device_id::text=$1", id, enc, pub); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionKeyRotated, audit.Target{Type: "device", ID: id}, map[string]string{"neuer_schluessel": pub})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// ConfirmHostKey bestätigt den zuletzt gesehenen Host-Key. fingerprint muss
// dem angezeigten entsprechen (Schutz gegen Wechsel zwischen Anzeigen und Klick).
func (s *Service) ConfirmHostKey(ctx context.Context, actor audit.Actor, id, fingerprint string) (*Target, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var seen string
		if err := tx.QueryRow(ctx, "SELECT host_key_seen FROM ssh_target WHERE device_id::text=$1 FOR UPDATE", id).Scan(&seen); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		k := parseKey(seen)
		if k == nil || ssh.FingerprintSHA256(k) != strings.TrimSpace(fingerprint) {
			return fmt.Errorf("%w: Fingerabdruck passt nicht zum zuletzt gesehenen Host-Key (erneut prüfen)", ErrBadInput)
		}
		return s.setHostKey(ctx, tx, actor, id, seen, "manuell bestätigt")
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

func (s *Service) setHostKey(ctx context.Context, tx pgx.Tx, actor audit.Actor, id, key, how string) error {
	if _, err := tx.Exec(ctx, "UPDATE ssh_target SET host_key=$2, host_key_seen='', fail_count=0, next_try_at=NULL, last_error='', updated_at=now() WHERE device_id::text=$1", id, key); err != nil {
		return err
	}
	k := parseKey(key)
	return s.audit.WriteTx(ctx, tx, actor, ActionHostKeyConfirmed, audit.Target{Type: "device", ID: id},
		map[string]string{"typ": k.Type(), "fingerabdruck": ssh.FingerprintSHA256(k), "art": how})
}

// ResetHostKey verwirft den bestätigten Host-Key (z. B. nach Neuinstallation
// des Zielsystems). Bis zur neuen Bestätigung verbindet sich der Worker nicht.
func (s *Service) ResetHostKey(ctx context.Context, actor audit.Actor, id string) (*Target, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var old string
		if err := tx.QueryRow(ctx, "SELECT host_key FROM ssh_target WHERE device_id::text=$1 FOR UPDATE", id).Scan(&old); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE ssh_target SET host_key='', expected_fp='', updated_at=now() WHERE device_id::text=$1", id); err != nil {
			return err
		}
		fp := ""
		if k := parseKey(old); k != nil {
			fp = ssh.FingerprintSHA256(k)
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionHostKeyReset, audit.Target{Type: "device", ID: id}, map[string]string{"bisher": fp})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// Request bittet den Worker um sofortiges Inventar ("inventory") bzw.
// eine Update-Suche ("scan"). Liefert false, wenn id kein agentloses Gerät ist.
func (s *Service) Request(ctx context.Context, actor audit.Actor, id, what string) (bool, error) {
	col := map[string]string{"inventory": "inventory_requested", "scan": "scan_requested"}[what]
	if col == "" {
		return false, ErrBadInput
	}
	var ok bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE ssh_target SET "+col+"=true, next_try_at=NULL WHERE device_id::text=$1", id)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		ok = true
		return s.audit.WriteTx(ctx, tx, actor, ActionRequested, audit.Target{Type: "device", ID: id}, map[string]string{"was": what})
	})
	return ok, err
}

// Wipe löscht die Schlüssel eines gesperrten Geräts (OnRevoke; der Worker
// wiederholt das für alle gesperrten Geräte).
func (s *Service) Wipe(ctx context.Context, deviceID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE ssh_target t SET key_enc=NULL, next_key_enc=NULL, next_public_key=''
		FROM device d WHERE d.id=t.device_id AND d.revoked_at IS NOT NULL AND (t.device_id::text=$1 OR $1='') AND (t.key_enc IS NOT NULL OR t.next_key_enc IS NOT NULL)`, deviceID)
	return err
}

// ---- Verbindung -----------------------------------------------------------------------

type conn struct {
	*remote
	close func()
	t     row
}

// row: interne Sicht auf ssh_target.
type row struct {
	id, host, address, user, level, hostKey, seen, expectedFP string
	port, tzOffset                                            int
	keyEnc, nextEnc                                           []byte
	revoked, paused                                           bool
}

func (s *Service) loadRow(ctx context.Context, id string) (*row, error) {
	var r row
	err := s.pool.QueryRow(ctx, `SELECT t.device_id::text, d.hostname, t.address, t.port, t.username, t.level, t.host_key, t.host_key_seen, t.expected_fp,
		t.tz_offset_min, t.key_enc, t.next_key_enc, d.revoked_at IS NOT NULL, t.paused
		FROM ssh_target t JOIN device d ON d.id=t.device_id WHERE t.device_id::text=$1`, id).
		Scan(&r.id, &r.host, &r.address, &r.port, &r.user, &r.level, &r.hostKey, &r.seen, &r.expectedFP, &r.tzOffset, &r.keyEnc, &r.nextEnc, &r.revoked, &r.paused)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &r, err
}

func (r *row) rootMode() string {
	switch {
	case r.level != "manage":
		return rootNone
	case r.user == "root":
		return rootDirect
	default:
		return rootSudo
	}
}

// open verbindet sich mit festem Host-Key. Ein vorbereiteter neuer Schlüssel
// wird zuerst versucht und bei Erfolg übernommen.
func (s *Service) open(ctx context.Context, r *row) (*conn, error) {
	if r.revoked {
		return nil, ErrRevoked
	}
	hk := parseKey(r.hostKey)
	if hk == nil {
		return nil, ErrNoHostKey
	}
	if r.keyEnc == nil {
		return nil, errors.New("kein SSH-Schlüssel vorhanden")
	}
	ep := Endpoint{Address: r.address, Port: r.port, User: r.user}
	if r.nextEnc != nil {
		if sg, err := s.signer(r.nextEnc, r.id); err == nil {
			if run, closeFn, err := s.dial(ctx, ep, sg, hk, nil); err == nil {
				s.promoteKey(ctx, r.id)
				return &conn{remote: &remote{r: run, mode: r.rootMode()}, close: closeFn, t: *r}, nil
			} else if !errors.Is(err, ErrAuth) {
				return nil, err
			}
		}
	}
	sg, err := s.signer(r.keyEnc, r.id)
	if err != nil {
		return nil, err
	}
	run, closeFn, err := s.dial(ctx, ep, sg, hk, nil)
	if err != nil {
		return nil, err
	}
	return &conn{remote: &remote{r: run, mode: r.rootMode()}, close: closeFn, t: *r}, nil
}

func (s *Service) promoteKey(ctx context.Context, id string) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var pub string
		err := tx.QueryRow(ctx, `UPDATE ssh_target SET key_enc=next_key_enc, public_key=next_public_key, next_key_enc=NULL, next_public_key='', updated_at=now()
			WHERE device_id::text=$1 AND next_key_enc IS NOT NULL RETURNING public_key`, id).Scan(&pub)
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, audit.Actor{Type: "system", Name: "Worker (agentlos)"}, ActionKeyPromoted, audit.Target{Type: "device", ID: id},
			map[string]string{"schluessel": pub, "hinweis": "alten Schlüssel aus authorized_keys entfernen"})
	})
	if err != nil {
		s.log().Warn("agentlos: neuer Schlüssel nicht übernommen", "geraet", id, "fehler", err)
	}
}

// ---- Verbindung prüfen ----------------------------------------------------------------

// ProbeResult ist das Ergebnis von "Verbindung prüfen".
type ProbeResult struct {
	Reachable     bool    `json:"reachable"`
	HostKeyType   string  `json:"hostKeyType"`
	HostKeyFP     string  `json:"hostKeyFingerprint"`
	HostKeyStatus string  `json:"hostKeyStatus"` // confirmed | new | auto_confirmed | changed
	AuthOK        bool    `json:"authOk"`
	Root          string  `json:"root"` // ok | missing | not_needed
	OSName        string  `json:"osName"`
	Message       string  `json:"message"`
	Target        *Target `json:"target"`
}

// Probe verbindet sich, zeigt den Host-Key und prüft Anmeldung und Rechte.
// Befehle laufen nur, wenn der Host-Key bestätigt ist.
func (s *Service) Probe(ctx context.Context, actor audit.Actor, id string) (*ProbeResult, error) {
	r, err := s.loadRow(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.revoked {
		return nil, ErrRevoked
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	res := &ProbeResult{Root: "not_needed"}
	ep := Endpoint{Address: r.address, Port: r.port, User: r.user}
	enc := r.keyEnc
	usedNext := false
	if r.nextEnc != nil {
		enc, usedNext = r.nextEnc, true
	}
	if enc == nil {
		return nil, errors.New("kein SSH-Schlüssel vorhanden (Gerät gesperrt?)")
	}
	sg, err := s.signer(enc, r.id)
	if err != nil {
		return nil, err
	}
	var seen ssh.PublicKey
	run, closeFn, dialErr := s.dial(ctx, ep, sg, nil, &seen)
	if dialErr != nil && errors.Is(dialErr, ErrAuth) && usedNext && r.keyEnc != nil {
		// neuer Schlüssel noch nicht eingetragen: mit dem bisherigen prüfen
		if sg2, err := s.signer(r.keyEnc, r.id); err == nil {
			run, closeFn, dialErr = s.dial(ctx, ep, sg2, nil, &seen)
			usedNext = false
		}
	}
	if closeFn != nil {
		defer closeFn()
	}
	if seen == nil {
		res.Message = dialErr.Error()
		s.noteContact(ctx, r.id, dialErr)
		res.Target, _ = s.Get(ctx, id)
		return res, nil
	}
	res.Reachable = true
	res.HostKeyType, res.HostKeyFP = seen.Type(), ssh.FingerprintSHA256(seen)
	seenLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(seen)))
	switch pinnedKey := parseKey(r.hostKey); {
	case pinnedKey != nil && string(pinnedKey.Marshal()) == string(seen.Marshal()):
		res.HostKeyStatus = "confirmed"
	case pinnedKey != nil:
		res.HostKeyStatus = "changed"
		_, _ = s.pool.Exec(ctx, "UPDATE ssh_target SET host_key_seen=$2 WHERE device_id::text=$1", r.id, seenLine)
	case r.expectedFP != "" && r.expectedFP == res.HostKeyFP:
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			return s.setHostKey(ctx, tx, actor, r.id, seenLine, "Fingerabdruck bei der Anlage angegeben")
		}); err != nil {
			return nil, err
		}
		res.HostKeyStatus = "auto_confirmed"
	default:
		res.HostKeyStatus = "new"
		_, _ = s.pool.Exec(ctx, "UPDATE ssh_target SET host_key_seen=$2 WHERE device_id::text=$1", r.id, seenLine)
	}
	if dialErr != nil {
		res.Message = dialErr.Error()
		s.noteContact(ctx, r.id, dialErr)
		res.Target, _ = s.Get(ctx, id)
		return res, nil
	}
	res.AuthOK = true
	if usedNext {
		s.promoteKey(ctx, r.id)
	}
	switch res.HostKeyStatus {
	case "changed":
		res.Message = "Host-Key hat sich geändert. Wenn das System neu installiert wurde: Host-Key zurücksetzen und den neuen bestätigen. Sonst nicht verbinden!"
	case "new":
		res.Message = "Fingerabdruck auf dem Zielsystem prüfen (ssh-keygen -lf /etc/ssh/ssh_host_" + strings.TrimPrefix(res.HostKeyType, "ssh-") + "_key.pub) und bestätigen."
	default:
		m := &remote{r: run, mode: r.rootMode()}
		out, _, err := m.run(ctx, `. /etc/os-release 2>/dev/null; echo "OS=$PRETTY_NAME"; id -u`, nil, 4096)
		if err == nil {
			for _, l := range strings.Split(out, "\n") {
				if v, ok := strings.CutPrefix(l, "OS="); ok {
					res.OSName = strings.TrimSpace(v)
				}
			}
		}
		if r.level == "manage" {
			res.Root = "missing"
			if r.user == "root" {
				res.Root = "ok"
			} else if _, code, err := m.run(ctx, "sudo -n true", nil, 4096); err == nil && code == 0 {
				res.Root = "ok"
			}
		}
		res.Message = "Verbindung in Ordnung."
		if res.Root == "missing" {
			res.Message = "Anmeldung in Ordnung, aber sudo ohne Kennwort fehlt (Stufe „Verwaltung“ braucht es, siehe Handbuch)."
		}
		s.noteContact(ctx, r.id, nil)
	}
	res.Target, _ = s.Get(ctx, id)
	return res, nil
}

// noteContact vermerkt Erfolg bzw. Fehler und plant den nächsten Versuch
// (Backoff 2, 4, 8 … höchstens 60 Minuten).
func (s *Service) noteContact(ctx context.Context, id string, err error) {
	if err == nil {
		_, _ = s.pool.Exec(ctx, `UPDATE ssh_target SET last_contact_at=$2, last_error='', fail_count=0, next_try_at=NULL WHERE device_id::text=$1`, id, s.now())
		_, _ = s.pool.Exec(ctx, `UPDATE device SET last_seen_at=$2 WHERE id::text=$1`, id, s.now())
		return
	}
	msg := err.Error()
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	_, _ = s.pool.Exec(ctx, `UPDATE ssh_target SET last_error=$2, fail_count=fail_count+1,
		next_try_at = $3::timestamptz + make_interval(mins => LEAST(60, power(2, LEAST(fail_count+1, 6))::int)) WHERE device_id::text=$1`, id, msg, s.now())
}
