// Package osd ist das OS-Deployment: Rollout-Vorlagen, Zuweisungen per
// MAC/UUID, Antwortdateien, Fortschritt sowie der OSD-Dienst (DHCP-Proxy,
// TFTP, HTTP-Boot) für die Rolle "osd".
package osd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
)

const (
	ActionTemplateSaved     = "osd.template_saved"
	ActionTemplateDeleted   = "osd.template_deleted"
	ActionAssignmentCreated = "osd.assignment_created"
	ActionAssignmentChanged = "osd.assignment_changed"
	ActionPasswordRevealed  = "osd.password_revealed"

	// Gültigkeit einer Zuweisung (danach wird PXE nicht mehr beantwortet).
	DefaultValidity = 7 * 24 * time.Hour
	// Antwortdateien dürfen nur wenige Male abgerufen werden (Wiederholung nach Netzfehler).
	MaxAnswerFetches = 5
)

var (
	ErrNotFound = errors.New("nicht gefunden")
	ErrBadInput = errors.New("ungültige Angaben")
	ErrConflict = errors.New("Konflikt")
	ErrToken    = errors.New("Installations-Token ungültig oder abgelaufen")
)

// Zustände einer Zuweisung.
const (
	StatePending    = "pending"
	StateBooting    = "booting"
	StateInstalling = "installing"
	StateFinalizing = "finalizing"
	StateDone       = "done"
	StateFailed     = "failed"
	StateCanceled   = "canceled"
)

var openStates = []string{StatePending, StateBooting, StateInstalling, StateFinalizing}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	box   *crypt.Box
	Now   func() time.Time
	// MediaDir: Medienverzeichnis (winpe/, linux/, windows/, drivers/).
	MediaDir string
}

func New(pool *pgxpool.Pool, a *audit.Log, masterKey []byte, mediaDir string) (*Service, error) {
	box, err := crypt.NewBox(crypt.Derive(masterKey, crypt.PurposeOSDSecrets))
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, audit: a, box: box, MediaDir: mediaDir}, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ---- Vorlagen -------------------------------------------------------------------------

type Template struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	OS             string    `json:"os"`
	BootMedia      string    `json:"bootMedia"`
	ImageMedia     string    `json:"imageMedia"`
	ImageIndex     int       `json:"imageIndex"`
	Locale         string    `json:"locale"`
	Keyboard       string    `json:"keyboard"`
	Timezone       string    `json:"timezone"`
	AdminUser      string    `json:"adminUser"`
	InstallDrivers bool      `json:"installDrivers"`
	ProductKey     string    `json:"productKey"`
	UpdatedAt      time.Time `json:"updatedAt"`
	Assignments    int       `json:"assignments"` // offene Zuweisungen
}

var (
	localeRE  = regexp.MustCompile(`^[a-z]{2,3}[-_][A-Z]{2}$`)
	kbdRE     = regexp.MustCompile(`^[a-z]{2,3}([-_][a-z0-9]{1,8})?$`)
	tzRE      = regexp.MustCompile(`^[A-Za-z]+(/[A-Za-z0-9_+\-]+){0,2}$`)
	userRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	keyRE     = regexp.MustCompile(`^([A-Z0-9]{5}-){4}[A-Z0-9]{5}$`)
	mediaRE   = regexp.MustCompile(`^(winpe|linux|windows)/[A-Za-z0-9._-]{1,64}$`)
	hostRE    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	uuidRE    = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	winNameRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,15}$`)
)

func (t *Template) validate() error {
	t.Name = strings.TrimSpace(t.Name)
	t.ProductKey = strings.ToUpper(strings.TrimSpace(t.ProductKey))
	if t.Name == "" || len(t.Name) > 100 {
		return fmt.Errorf("%w: Name fehlt", ErrBadInput)
	}
	switch t.OS {
	case "windows":
		if !strings.HasPrefix(t.BootMedia, "winpe/") || !strings.HasPrefix(t.ImageMedia, "windows/") || !mediaRE.MatchString(t.ImageMedia) {
			return fmt.Errorf("%w: Windows braucht ein WinPE-Bootmedium und ein Windows-Image", ErrBadInput)
		}
	case "ubuntu", "debian":
		if !strings.HasPrefix(t.BootMedia, "linux/") {
			return fmt.Errorf("%w: Linux braucht ein Linux-Bootmedium", ErrBadInput)
		}
		t.ImageMedia, t.ProductKey, t.InstallDrivers = "", "", false
	default:
		return fmt.Errorf("%w: Betriebssystem windows, ubuntu oder debian", ErrBadInput)
	}
	if !mediaRE.MatchString(t.BootMedia) {
		return fmt.Errorf("%w: Bootmedium", ErrBadInput)
	}
	if t.ImageIndex < 1 || t.ImageIndex > 99 {
		t.ImageIndex = 1
	}
	if !localeRE.MatchString(t.Locale) || !kbdRE.MatchString(t.Keyboard) || !tzRE.MatchString(t.Timezone) {
		return fmt.Errorf("%w: Sprache (z. B. de-DE), Tastatur (z. B. de) oder Zeitzone (z. B. Europe/Berlin)", ErrBadInput)
	}
	if !userRE.MatchString(t.AdminUser) || t.AdminUser == "root" || t.AdminUser == "administrator" {
		return fmt.Errorf("%w: Admin-Benutzer: Kleinbuchstaben/Ziffern, nicht root/administrator", ErrBadInput)
	}
	if t.OS == "windows" && WindowsTimezone(t.Timezone) == "" {
		return fmt.Errorf("%w: Zeitzone %s ist für Windows nicht zugeordnet (z. B. Europe/Berlin)", ErrBadInput, t.Timezone)
	}
	if t.ProductKey != "" && !keyRE.MatchString(t.ProductKey) {
		return fmt.Errorf("%w: Produktschlüssel im Format XXXXX-XXXXX-XXXXX-XXXXX-XXXXX", ErrBadInput)
	}
	return nil
}

const tplCols = `t.id::text, t.name, t.os, t.boot_media, t.image_media, t.image_index, t.locale, t.keyboard, t.timezone, t.admin_user, t.install_drivers, t.product_key, t.updated_at`

func scanTemplate(row pgx.Row, extra ...any) (*Template, error) {
	t := &Template{}
	dst := append([]any{&t.ID, &t.Name, &t.OS, &t.BootMedia, &t.ImageMedia, &t.ImageIndex, &t.Locale, &t.Keyboard, &t.Timezone, &t.AdminUser, &t.InstallDrivers, &t.ProductKey, &t.UpdatedAt}, extra...)
	return t, row.Scan(dst...)
}

func (s *Service) Templates(ctx context.Context) ([]Template, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+tplCols+`, (SELECT count(*) FROM osd_assignment a WHERE a.template_id = t.id AND a.state = ANY($1))
		FROM osd_template t ORDER BY lower(t.name)`, openStates)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Template{}
	for rows.Next() {
		var n int
		t, err := scanTemplate(rows, &n)
		if err != nil {
			return nil, err
		}
		t.Assignments = n
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Service) Template(ctx context.Context, id string) (*Template, error) {
	t, err := scanTemplate(s.pool.QueryRow(ctx, `SELECT `+tplCols+` FROM osd_template t WHERE t.id::text = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

func (s *Service) SaveTemplate(ctx context.Context, actor audit.Actor, t Template) (*Template, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if t.ID == "" {
			err = tx.QueryRow(ctx, `INSERT INTO osd_template (name, os, boot_media, image_media, image_index, locale, keyboard, timezone, admin_user, install_drivers, product_key, created_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text, updated_at`,
				t.Name, t.OS, t.BootMedia, t.ImageMedia, t.ImageIndex, t.Locale, t.Keyboard, t.Timezone, t.AdminUser, t.InstallDrivers, t.ProductKey, actor.Name).Scan(&t.ID, &t.UpdatedAt)
		} else {
			err = tx.QueryRow(ctx, `UPDATE osd_template SET name=$2, os=$3, boot_media=$4, image_media=$5, image_index=$6, locale=$7, keyboard=$8, timezone=$9, admin_user=$10,
				install_drivers=$11, product_key=$12, updated_at=now() WHERE id::text=$1 RETURNING updated_at`,
				t.ID, t.Name, t.OS, t.BootMedia, t.ImageMedia, t.ImageIndex, t.Locale, t.Keyboard, t.Timezone, t.AdminUser, t.InstallDrivers, t.ProductKey).Scan(&t.UpdatedAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "osd_template_name_key") {
				return fmt.Errorf("%w: Name bereits vergeben", ErrConflict)
			}
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTemplateSaved, audit.Target{Type: "osd_template", ID: t.ID}, map[string]any{"name": t.Name, "os": t.OS, "boot": t.BootMedia, "image": t.ImageMedia})
	})
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Service) DeleteTemplate(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		var used int
		err := tx.QueryRow(ctx, "SELECT name, (SELECT count(*) FROM osd_assignment WHERE template_id = t.id) FROM osd_template t WHERE id::text=$1", id).Scan(&name, &used)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if used > 0 {
			return fmt.Errorf("%w: Vorlage wird von %d Zuweisung(en) verwendet", ErrConflict, used)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM osd_template WHERE id::text=$1", id); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTemplateDeleted, audit.Target{Type: "osd_template", ID: id}, map[string]string{"name": name})
	})
}

// ---- Zuweisungen ------------------------------------------------------------------------

// secrets werden verschlüsselt je Zuweisung gespeichert.
type secrets struct {
	Token         string `json:"token"`                 // Installations-Token (URL)
	AdminPassword string `json:"adminPassword"`         // lokaler Admin
	EnrollToken   string `json:"enrollToken,omitempty"` // Registrierungstoken (erst beim Abruf erzeugt)
	ODJ           string `json:"odj,omitempty"`         // Offline-Domänenbeitritt (djoin-Blob, Base64)
}

type Assignment struct {
	ID          string     `json:"id"`
	MAC         string     `json:"mac"`
	UUID        string     `json:"uuid"`
	Hostname    string     `json:"hostname"`
	TemplateID  string     `json:"templateId"`
	Template    string     `json:"template"`
	OS          string     `json:"os"`
	State       string     `json:"state"`
	Progress    int        `json:"progress"`
	Message     string     `json:"message"`
	ClientIP    string     `json:"clientIp"`
	DeviceID    *string    `json:"deviceId"`
	DomainJoin  bool       `json:"domainJoin"`
	CreatedBy   string     `json:"createdBy"`
	CreatedAt   time.Time  `json:"createdAt"`
	StartedAt   *time.Time `json:"startedAt"`
	FinishedAt  *time.Time `json:"finishedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	LastEventAt *time.Time `json:"lastEventAt"`
}

// NewAssignment: Eingaben für eine Zuweisung.
type NewAssignment struct {
	MAC        string `json:"mac"`
	UUID       string `json:"uuid"`
	Hostname   string `json:"hostname"`
	TemplateID string `json:"templateId"`
	// ODJ: optional Offline-Domänenbeitritt (Ausgabe von `djoin /provision … /savefile`, Base64 oder Text).
	ODJ       string `json:"odj"`
	ValidDays int    `json:"validDays"`
}

// NormalizeMAC: "AA-BB-CC-DD-EE-FF" -> "aa:bb:cc:dd:ee:ff".
func NormalizeMAC(m string) (string, bool) {
	m = strings.TrimSpace(m)
	if m == "" {
		return "", true
	}
	hw, err := net.ParseMAC(strings.ReplaceAll(m, "-", ":"))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

func NormalizeUUID(u string) (string, bool) {
	u = strings.ToUpper(strings.Trim(strings.TrimSpace(u), "{}"))
	if u == "" {
		return "", true
	}
	return u, uuidRE.MatchString(u)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) []byte { h := sha256.Sum256([]byte(t)); return h[:] }

func (s *Service) seal(id string, sec secrets) []byte {
	b, _ := json.Marshal(sec)
	return s.box.Seal(b, []byte(id))
}

func (s *Service) open(id string, enc []byte) (secrets, error) {
	var sec secrets
	b, err := s.box.Open(enc, []byte(id))
	if err != nil {
		return sec, errors.New("Geheimnisse der Zuweisung nicht entschlüsselbar")
	}
	return sec, json.Unmarshal(b, &sec)
}

// CreateAssignment legt eine Zuweisung an. Ein Gerät (MAC/UUID) hat höchstens
// eine offene Zuweisung.
func (s *Service) CreateAssignment(ctx context.Context, actor audit.Actor, in NewAssignment) (*Assignment, error) {
	mac, ok1 := NormalizeMAC(in.MAC)
	uuid, ok2 := NormalizeUUID(in.UUID)
	if !ok1 || !ok2 || (mac == "" && uuid == "") {
		return nil, fmt.Errorf("%w: MAC-Adresse (z. B. 00:15:5D:0A:0B:0C) und/oder UUID angeben", ErrBadInput)
	}
	in.Hostname = strings.TrimSpace(in.Hostname)
	tpl, err := s.Template(ctx, in.TemplateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%w: Vorlage nicht gefunden", ErrBadInput)
		}
		return nil, err
	}
	if !hostRE.MatchString(in.Hostname) || (tpl.OS == "windows" && !winNameRE.MatchString(in.Hostname)) {
		return nil, fmt.Errorf("%w: Gerätename (Windows: max. 15 Zeichen, Buchstaben/Ziffern/Bindestrich)", ErrBadInput)
	}
	odj := strings.TrimSpace(in.ODJ)
	if odj != "" {
		if tpl.OS != "windows" {
			return nil, fmt.Errorf("%w: Domänenbeitritt nur für Windows", ErrBadInput)
		}
		if len(odj) > 64<<10 {
			return nil, fmt.Errorf("%w: Domänenbeitritts-Daten zu groß", ErrBadInput)
		}
		odj = normalizeODJ(odj)
		if odj == "" {
			return nil, fmt.Errorf("%w: Domänenbeitritts-Daten nicht lesbar (Ausgabe von djoin /provision … /savefile)", ErrBadInput)
		}
	}
	valid := DefaultValidity
	if in.ValidDays > 0 && in.ValidDays <= 30 {
		valid = time.Duration(in.ValidDays) * 24 * time.Hour
	}
	sec := secrets{Token: randomToken(), AdminPassword: RandomPassword(), ODJ: odj}
	var id string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id = newID()
		_, err := tx.Exec(ctx, `INSERT INTO osd_assignment (id, mac, uuid, hostname, template_id, token_hash, secrets_enc, created_by, created_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, mac, uuid, in.Hostname, tpl.ID, hashToken(sec.Token), s.seal(id, sec), actor.Name, s.now(), s.now().Add(valid))
		if err != nil {
			if strings.Contains(err.Error(), "osd_assignment_mac_open") || strings.Contains(err.Error(), "osd_assignment_uuid_open") {
				return fmt.Errorf("%w: für dieses Gerät gibt es bereits eine offene Zuweisung", ErrConflict)
			}
			return err
		}
		if err := s.eventTx(ctx, tx, id, "angelegt", fmt.Sprintf("Vorlage %s, Gerätename %s", tpl.Name, in.Hostname)); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionAssignmentCreated, audit.Target{Type: "osd_assignment", ID: id},
			map[string]any{"mac": mac, "uuid": uuid, "hostname": in.Hostname, "vorlage": tpl.Name, "domaene": odj != ""})
	})
	if err != nil {
		return nil, err
	}
	return s.Assignment(ctx, id)
}

// normalizeODJ akzeptiert die djoin-Datei als Base64 oder als Text (UTF-16LE mit BOM).
func normalizeODJ(v string) string {
	if b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), "")); err == nil && len(b) > 0 {
		// Datei war bereits Base64 der UTF-16-Datei -> Inhalt (Base64-Blob) extrahieren
		if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
			return strings.TrimSpace(utf16le(b[2:]))
		}
		return strings.Join(strings.Fields(v), "")
	}
	return ""
}

func utf16le(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(b[i]) | rune(b[i+1])<<8
		if r != 0 {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

const asgCols = `a.id::text, a.mac, a.uuid, a.hostname, a.template_id::text, t.name, t.os, a.state, a.progress, a.message, a.client_ip, a.device_id::text,
	a.created_by, a.created_at, a.started_at, a.finished_at, a.expires_at, (SELECT max(at) FROM osd_event e WHERE e.assignment_id = a.id)`

func scanAssignment(row pgx.Row) (*Assignment, []byte, error) {
	a := &Assignment{}
	var enc []byte
	err := row.Scan(&a.ID, &a.MAC, &a.UUID, &a.Hostname, &a.TemplateID, &a.Template, &a.OS, &a.State, &a.Progress, &a.Message, &a.ClientIP, &a.DeviceID,
		&a.CreatedBy, &a.CreatedAt, &a.StartedAt, &a.FinishedAt, &a.ExpiresAt, &a.LastEventAt, &enc)
	return a, enc, err
}

func (s *Service) assignments(ctx context.Context, where string, args ...any) ([]Assignment, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+asgCols+`, a.secrets_enc FROM osd_assignment a JOIN osd_template t ON t.id = a.template_id WHERE `+where+` ORDER BY a.created_at DESC LIMIT 1000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Assignment{}
	for rows.Next() {
		a, enc, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		if sec, err := s.open(a.ID, enc); err == nil {
			a.DomainJoin = sec.ODJ != ""
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Service) Assignments(ctx context.Context) ([]Assignment, error) {
	return s.assignments(ctx, "true")
}

func (s *Service) Assignment(ctx context.Context, id string) (*Assignment, error) {
	l, err := s.assignments(ctx, "a.id::text = $1", id)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, ErrNotFound
	}
	return &l[0], nil
}

// Cancel bricht eine offene Zuweisung ab; Retry setzt eine beendete zurück
// (neues Token und neues Kennwort, Ereignisse bleiben erhalten).
func (s *Service) Cancel(ctx context.Context, actor audit.Actor, id string) error {
	return s.setState(ctx, actor, id, StateCanceled, "vom Administrator abgebrochen", openStates)
}

func (s *Service) Retry(ctx context.Context, actor audit.Actor, id string) (*Assignment, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var state string
		var enc []byte
		err := tx.QueryRow(ctx, "SELECT state, secrets_enc FROM osd_assignment WHERE id::text=$1 FOR UPDATE", id).Scan(&state, &enc)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		old, err := s.open(id, enc)
		if err != nil {
			return err
		}
		sec := secrets{Token: randomToken(), AdminPassword: RandomPassword(), ODJ: old.ODJ}
		_, err = tx.Exec(ctx, `UPDATE osd_assignment SET state='pending', progress=0, message='', token_hash=$2, secrets_enc=$3, answer_fetches=0, answer_ip='',
			enroll_token_id=NULL, device_id=NULL, started_at=NULL, finished_at=NULL, expires_at=$4 WHERE id::text=$1`,
			id, hashToken(sec.Token), s.seal(id, sec), s.now().Add(DefaultValidity))
		if err != nil {
			if strings.Contains(err.Error(), "_open") {
				return fmt.Errorf("%w: für dieses Gerät gibt es bereits eine andere offene Zuweisung", ErrConflict)
			}
			return err
		}
		if err := s.eventTx(ctx, tx, id, "wiederholt", "Zuweisung zurückgesetzt (vorher: "+stateLabel(state)+")"); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionAssignmentChanged, audit.Target{Type: "osd_assignment", ID: id}, map[string]string{"aktion": "wiederholen"})
	})
	if err != nil {
		return nil, err
	}
	return s.Assignment(ctx, id)
}

func (s *Service) setState(ctx context.Context, actor audit.Actor, id, state, msg string, from []string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE osd_assignment SET state=$2, message=$3, finished_at=$4 WHERE id::text=$1 AND state = ANY($5)", id, state, msg, s.now(), from)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			_ = tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM osd_assignment WHERE id::text=$1)", id).Scan(&exists)
			if !exists {
				return ErrNotFound
			}
			return fmt.Errorf("%w: Zuweisung ist nicht mehr offen", ErrConflict)
		}
		if err := s.eventTx(ctx, tx, id, stateLabel(state), msg); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionAssignmentChanged, audit.Target{Type: "osd_assignment", ID: id}, map[string]string{"zustand": state})
	})
}

func (s *Service) DeleteAssignment(ctx context.Context, actor audit.Actor, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM osd_assignment WHERE id::text=$1 AND NOT (state = ANY($2))", id, []string{StateBooting, StateInstalling, StateFinalizing})
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: nicht gefunden oder Installation läuft gerade", ErrConflict)
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionAssignmentChanged, audit.Target{Type: "osd_assignment", ID: id}, map[string]string{"aktion": "gelöscht"})
	})
}

// RevealPassword liefert das Kennwort des lokalen Admins (Abruf protokolliert).
func (s *Service) RevealPassword(ctx context.Context, actor audit.Actor, id, reason string) (string, string, error) {
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < 5 || len(reason) > 500 {
		return "", "", fmt.Errorf("%w: bitte einen Grund angeben (mindestens 5 Zeichen)", ErrBadInput)
	}
	var pw, user string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var enc []byte
		var host string
		err := tx.QueryRow(ctx, "SELECT a.secrets_enc, a.hostname, t.admin_user FROM osd_assignment a JOIN osd_template t ON t.id=a.template_id WHERE a.id::text=$1", id).Scan(&enc, &host, &user)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		sec, err := s.open(id, enc)
		if err != nil {
			return err
		}
		pw = sec.AdminPassword
		return s.audit.WriteTx(ctx, tx, actor, ActionPasswordRevealed, audit.Target{Type: "osd_assignment", ID: id}, map[string]string{"hostname": host, "benutzer": user, "grund": reason})
	})
	return user, pw, err
}

// ---- Ereignisse -------------------------------------------------------------------------

type Event struct {
	At      time.Time `json:"at"`
	Stage   string    `json:"stage"`
	Message string    `json:"message"`
}

func (s *Service) eventTx(ctx context.Context, tx pgx.Tx, id, stage, msg string) error {
	_, err := tx.Exec(ctx, "INSERT INTO osd_event (assignment_id, at, stage, message) VALUES ($1,$2,$3,$4)", id, s.now(), clip(stage, 100), clip(msg, 2000))
	return err
}

func (s *Service) Events(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.pool.Query(ctx, "SELECT at, stage, message FROM osd_event WHERE assignment_id::text=$1 ORDER BY id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.At, &e.Stage, &e.Message); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func stateLabel(s string) string {
	return map[string]string{StatePending: "wartet auf Netzwerkstart", StateBooting: "startet", StateInstalling: "wird installiert",
		StateFinalizing: "wird abgeschlossen", StateDone: "fertig", StateFailed: "fehlgeschlagen", StateCanceled: "abgebrochen"}[s]
}

// ---- gesehene PXE-Clients ---------------------------------------------------------------

type Seen struct {
	MAC       string    `json:"mac"`
	UUID      string    `json:"uuid"`
	Arch      int       `json:"arch"`
	Vendor    string    `json:"vendor"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Count     int       `json:"count"`
	Device    string    `json:"device"` // Hostname eines bekannten Geräts mit dieser MAC/UUID
}

func (s *Service) RecordSeen(ctx context.Context, mac, uuid string, arch int, vendor string) {
	_, _ = s.pool.Exec(ctx, `INSERT INTO osd_seen (mac, uuid, arch, vendor, first_seen, last_seen) VALUES ($1,$2,$3,$4,$5,$5)
		ON CONFLICT (mac) DO UPDATE SET uuid=EXCLUDED.uuid, arch=EXCLUDED.arch, vendor=EXCLUDED.vendor, last_seen=EXCLUDED.last_seen, count=osd_seen.count+1`,
		mac, uuid, arch, clip(vendor, 100), s.now())
}

// SeenClients: PXE-Clients der letzten 7 Tage ohne offene Zuweisung.
func (s *Service) SeenClients(ctx context.Context) ([]Seen, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.mac, s.uuid, s.arch, s.vendor, s.first_seen, s.last_seen, s.count,
			coalesce((SELECT d.hostname FROM device d JOIN device_inventory i ON i.device_id = d.id
				WHERE (s.uuid <> '' AND upper(i.data->'computer'->>'uuid') = s.uuid)
				   OR EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(i.data->'network','[]'::jsonb)) n WHERE lower(replace(n->>'mac','-',':')) = s.mac) LIMIT 1), '')
		FROM osd_seen s
		WHERE s.last_seen > $1 AND NOT EXISTS (SELECT 1 FROM osd_assignment a WHERE a.state = ANY($2) AND (a.mac = s.mac OR (a.uuid <> '' AND a.uuid = s.uuid)))
		ORDER BY s.last_seen DESC LIMIT 200`, s.now().Add(-7*24*time.Hour), openStates)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Seen{}
	for rows.Next() {
		var x Seen
		if err := rows.Scan(&x.MAC, &x.UUID, &x.Arch, &x.Vendor, &x.FirstSeen, &x.LastSeen, &x.Count, &x.Device); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// DeviceIdentity liefert MAC-Adressen und UUID eines bekannten Geräts aus dem
// Inventar (für „Neu installieren“ in den Gerätedetails).
func (s *Service) DeviceIdentity(ctx context.Context, deviceID string) (hostname string, macs []string, uuid string, err error) {
	var raw []byte
	err = s.pool.QueryRow(ctx, `SELECT d.hostname, coalesce(i.data, '{}'::jsonb) FROM device d LEFT JOIN device_inventory i ON i.device_id = d.id WHERE d.id::text=$1`, deviceID).Scan(&hostname, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, "", ErrNotFound
	}
	if err != nil {
		return "", nil, "", err
	}
	var inv struct {
		Computer struct {
			UUID string `json:"uuid"`
		} `json:"computer"`
		Network []struct {
			MAC string   `json:"mac"`
			IPs []string `json:"ips"`
		} `json:"network"`
	}
	_ = json.Unmarshal(raw, &inv)
	uuid, _ = NormalizeUUID(inv.Computer.UUID)
	for _, n := range inv.Network {
		if m, ok := NormalizeMAC(n.MAC); ok && m != "" && len(n.IPs) > 0 {
			macs = append(macs, m)
		}
	}
	return hostname, macs, uuid, nil
}
