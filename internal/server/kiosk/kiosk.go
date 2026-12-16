// Package kiosk verwaltet den Software-Kiosk: Kategorien, Einträge (je ein
// Verweis auf eine Aufgabe) und das Branding, und erzeugt daraus den
// Katalog für ein Gerät.
package kiosk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/audit"
)

const (
	ActionCategorySaved   = "kiosk.category_saved"
	ActionCategoryDeleted = "kiosk.category_deleted"
	ActionItemSaved       = "kiosk.item_saved"
	ActionItemDeleted     = "kiosk.item_deleted"
	ActionBrandingSaved   = "kiosk.branding_saved"
	brandingKey           = "kiosk.branding"
	maxImageBytes         = 100_000 // Base64-Text eines Symbols/Logos
)

var (
	ErrNotFound = errors.New("Kiosk-Kategorie oder -Eintrag nicht gefunden")
	ErrBadInput = errors.New("ungültige Angaben")
	ErrInUse    = errors.New("die Kategorie enthält noch Einträge")
)

// BuiltinIcons sind die eingebauten Symbole der Kiosk-App.
var BuiltinIcons = []string{"box", "monitor", "grid", "globe", "printer", "archive", "file", "edit", "alert", "shield", "refresh", "mail", "users", "key", "download", "tool"}

var (
	colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	imageRE = regexp.MustCompile(`^data:image/(png|svg\+xml|jpeg|webp);base64,[A-Za-z0-9+/]+=*$`)
	paramRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	// OnChange wird nach jeder Änderung aufgerufen (Agenten benachrichtigen).
	OnChange func()
}

func New(pool *pgxpool.Pool, a *audit.Log) *Service { return &Service{pool: pool, audit: a} }

type Category struct {
	ID        string    `json:"id"`
	NameDE    string    `json:"nameDe"`
	NameEN    string    `json:"nameEn"`
	Sort      int       `json:"sort"`
	Items     int       `json:"items"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Item struct {
	ID            string            `json:"id"`
	CategoryID    string            `json:"categoryId"`
	TaskID        string            `json:"taskId"`
	NameDE        string            `json:"nameDe"`
	NameEN        string            `json:"nameEn"`
	DescriptionDE string            `json:"descriptionDe"`
	DescriptionEN string            `json:"descriptionEn"`
	Icon          string            `json:"icon"`
	Params        map[string]string `json:"params"`
	Sort          int               `json:"sort"`
	Enabled       bool              `json:"enabled"`
	UpdatedAt     time.Time         `json:"updatedAt"`
	// nur Ausgabe
	TaskName        string   `json:"taskName"`
	TaskPlatforms   []string `json:"taskPlatforms"`
	ReleasedVersion int      `json:"releasedVersion"` // 0 = keine Freigabe -> erscheint nicht im Kiosk
	Runs30d         int      `json:"runs30d"`
}

type Branding = agentproto.KioskBranding

func (s *Service) changed() {
	if s.OnChange != nil {
		go s.OnChange()
	}
}

// ---- Kategorien -------------------------------------------------------------------

func (s *Service) Categories(ctx context.Context) ([]Category, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.id::text, c.name_de, c.name_en, c.sort, c.updated_at, (SELECT count(*) FROM kiosk_item i WHERE i.category_id = c.id)
		FROM kiosk_category c ORDER BY c.sort, lower(c.name_de)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Category{}
	for rows.Next() {
		var c Category
		if err := rows.Scan(&c.ID, &c.NameDE, &c.NameEN, &c.Sort, &c.UpdatedAt, &c.Items); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) SaveCategory(ctx context.Context, actor audit.Actor, c Category) (*Category, error) {
	c.NameDE, c.NameEN = strings.TrimSpace(c.NameDE), strings.TrimSpace(c.NameEN)
	if c.NameDE == "" || len(c.NameDE) > 100 || len(c.NameEN) > 100 {
		return nil, fmt.Errorf("%w: Name (deutsch) erforderlich, höchstens 100 Zeichen", ErrBadInput)
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if c.ID == "" {
			err = tx.QueryRow(ctx, "INSERT INTO kiosk_category (name_de, name_en, sort) VALUES ($1,$2,$3) RETURNING id::text, updated_at", c.NameDE, c.NameEN, c.Sort).Scan(&c.ID, &c.UpdatedAt)
		} else {
			err = tx.QueryRow(ctx, "UPDATE kiosk_category SET name_de=$2, name_en=$3, sort=$4, updated_at=now() WHERE id::text=$1 RETURNING updated_at", c.ID, c.NameDE, c.NameEN, c.Sort).Scan(&c.UpdatedAt)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionCategorySaved, audit.Target{Type: "kiosk_category", ID: c.ID}, map[string]any{"name": c.NameDE})
	})
	if err != nil {
		return nil, err
	}
	s.changed()
	return &c, nil
}

func (s *Service) DeleteCategory(ctx context.Context, actor audit.Actor, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, "DELETE FROM kiosk_category WHERE id::text=$1 RETURNING name_de", id).Scan(&name)
		var pe *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case errors.As(err, &pe) && pe.Code == "23503":
			return ErrInUse
		case err != nil:
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionCategoryDeleted, audit.Target{Type: "kiosk_category", ID: id}, map[string]any{"name": name})
	})
	if err == nil {
		s.changed()
	}
	return err
}

// ---- Einträge ---------------------------------------------------------------------

const itemSelect = `SELECT i.id::text, i.category_id::text, i.task_id::text, i.name_de, i.name_en, i.description_de, i.description_en, i.icon, i.params,
		i.sort, i.enabled, i.updated_at, t.name, t.platforms,
		coalesce((SELECT version FROM task_version v WHERE v.task_id = t.id AND v.status = 'released'), 0),
		(SELECT count(*) FROM job j WHERE j.kiosk_item_id = i.id AND j.created_at > now() - interval '30 days')
	FROM kiosk_item i JOIN task t ON t.id = i.task_id`

func scanItem(row pgx.Row) (*Item, error) {
	var it Item
	var params []byte
	if err := row.Scan(&it.ID, &it.CategoryID, &it.TaskID, &it.NameDE, &it.NameEN, &it.DescriptionDE, &it.DescriptionEN, &it.Icon, &params,
		&it.Sort, &it.Enabled, &it.UpdatedAt, &it.TaskName, &it.TaskPlatforms, &it.ReleasedVersion, &it.Runs30d); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	it.Params = map[string]string{}
	_ = json.Unmarshal(params, &it.Params)
	return &it, nil
}

func (s *Service) Items(ctx context.Context) ([]Item, error) {
	rows, err := s.pool.Query(ctx, itemSelect+" ORDER BY i.sort, lower(i.name_de)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *it)
	}
	return out, rows.Err()
}

func (s *Service) Item(ctx context.Context, id string) (*Item, error) {
	return scanItem(s.pool.QueryRow(ctx, itemSelect+" WHERE i.id::text = $1", id))
}

func validIcon(icon string) bool {
	if strings.HasPrefix(icon, "data:") {
		return len(icon) <= maxImageBytes && imageRE.MatchString(icon)
	}
	for _, b := range BuiltinIcons {
		if b == icon {
			return true
		}
	}
	return false
}

func (it *Item) normalize() error {
	it.NameDE, it.NameEN = strings.TrimSpace(it.NameDE), strings.TrimSpace(it.NameEN)
	it.DescriptionDE, it.DescriptionEN = strings.TrimSpace(it.DescriptionDE), strings.TrimSpace(it.DescriptionEN)
	switch {
	case it.NameDE == "" || len(it.NameDE) > 100 || len(it.NameEN) > 100:
		return fmt.Errorf("%w: Name (deutsch) erforderlich, höchstens 100 Zeichen", ErrBadInput)
	case len(it.DescriptionDE) > 1000 || len(it.DescriptionEN) > 1000:
		return fmt.Errorf("%w: Beschreibung höchstens 1000 Zeichen", ErrBadInput)
	case it.CategoryID == "" || it.TaskID == "":
		return fmt.Errorf("%w: Kategorie und Aufgabe auswählen", ErrBadInput)
	}
	if it.Icon == "" {
		it.Icon = "box"
	}
	if !validIcon(it.Icon) {
		return fmt.Errorf("%w: Symbol ungültig (eingebautes Symbol oder PNG/SVG/JPEG/WebP bis ca. 70 KB)", ErrBadInput)
	}
	if it.Params == nil {
		it.Params = map[string]string{}
	}
	if len(it.Params) > 50 {
		return fmt.Errorf("%w: höchstens 50 Parameter", ErrBadInput)
	}
	for k, v := range it.Params {
		if !paramRE.MatchString(k) || len(v) > 4000 {
			return fmt.Errorf("%w: Parameter %q ungültig (Name: Buchstaben, Ziffern, _)", ErrBadInput, k)
		}
	}
	return nil
}

func (s *Service) SaveItem(ctx context.Context, actor audit.Actor, it Item) (*Item, error) {
	if err := it.normalize(); err != nil {
		return nil, err
	}
	params, _ := json.Marshal(it.Params)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM task WHERE id::text=$1 AND archived_at IS NULL) AND EXISTS (SELECT 1 FROM kiosk_category WHERE id::text=$2)", it.TaskID, it.CategoryID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: Aufgabe oder Kategorie existiert nicht", ErrBadInput)
		}
		var err error
		if it.ID == "" {
			err = tx.QueryRow(ctx, `INSERT INTO kiosk_item (category_id, task_id, name_de, name_en, description_de, description_en, icon, params, sort, enabled, created_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id::text`,
				it.CategoryID, it.TaskID, it.NameDE, it.NameEN, it.DescriptionDE, it.DescriptionEN, it.Icon, params, it.Sort, it.Enabled, actor.Name).Scan(&it.ID)
		} else {
			err = tx.QueryRow(ctx, `UPDATE kiosk_item SET category_id=$2, task_id=$3, name_de=$4, name_en=$5, description_de=$6, description_en=$7, icon=$8,
				params=$9, sort=$10, enabled=$11, updated_at=now() WHERE id::text=$1 RETURNING id::text`,
				it.ID, it.CategoryID, it.TaskID, it.NameDE, it.NameEN, it.DescriptionDE, it.DescriptionEN, it.Icon, params, it.Sort, it.Enabled).Scan(&it.ID)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionItemSaved, audit.Target{Type: "kiosk_item", ID: it.ID},
			map[string]any{"name": it.NameDE, "aufgabe": it.TaskID, "aktiv": it.Enabled, "parameter": len(it.Params)})
	})
	if err != nil {
		return nil, err
	}
	s.changed()
	return s.Item(ctx, it.ID)
}

func (s *Service) DeleteItem(ctx context.Context, actor audit.Actor, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM kiosk_item WHERE id::text=$1 RETURNING name_de", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionItemDeleted, audit.Target{Type: "kiosk_item", ID: id}, map[string]any{"name": name})
	})
	if err == nil {
		s.changed()
	}
	return err
}

// ---- Branding ---------------------------------------------------------------------

func DefaultBranding() Branding {
	return Branding{Title: agentproto.I18n{DE: "Software-Kiosk", EN: "Software Kiosk"}, AccentColor: "#2563eb", LogoText: "IT"}
}

func (s *Service) Branding(ctx context.Context) (Branding, error) {
	b := DefaultBranding()
	var raw []byte
	err := s.pool.QueryRow(ctx, "SELECT value FROM setting WHERE key = $1", brandingKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	_ = json.Unmarshal(raw, &b)
	return b, nil
}

func (s *Service) SaveBranding(ctx context.Context, actor audit.Actor, b Branding) (Branding, error) {
	b.Title.DE, b.Title.EN = strings.TrimSpace(b.Title.DE), strings.TrimSpace(b.Title.EN)
	b.LogoText = strings.TrimSpace(b.LogoText)
	b.Support.DE, b.Support.EN = strings.TrimSpace(b.Support.DE), strings.TrimSpace(b.Support.EN)
	switch {
	case b.Title.DE == "" || len(b.Title.DE) > 60 || len(b.Title.EN) > 60:
		return b, fmt.Errorf("%w: Titel (deutsch) erforderlich, höchstens 60 Zeichen", ErrBadInput)
	case !colorRE.MatchString(b.AccentColor):
		return b, fmt.Errorf("%w: Farbe im Format #rrggbb", ErrBadInput)
	case len([]rune(b.LogoText)) > 3:
		return b, fmt.Errorf("%w: Kürzel höchstens 3 Zeichen", ErrBadInput)
	case b.Logo != "" && (len(b.Logo) > maxImageBytes || !imageRE.MatchString(b.Logo)):
		return b, fmt.Errorf("%w: Logo als PNG/SVG/JPEG/WebP bis ca. 70 KB", ErrBadInput)
	case len(b.Support.DE) > 300 || len(b.Support.EN) > 300:
		return b, fmt.Errorf("%w: Hinweistext höchstens 300 Zeichen", ErrBadInput)
	}
	raw, _ := json.Marshal(b)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1,$2,now(),$3)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`, brandingKey, raw, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionBrandingSaved, audit.Target{Type: "setting", ID: brandingKey},
			map[string]any{"titel": b.Title.DE, "farbe": b.AccentColor, "logo": b.Logo != ""})
	})
	if err != nil {
		return b, err
	}
	s.changed()
	return b, nil
}

// ---- Katalog für ein Gerät --------------------------------------------------------

// Catalog liefert die für die Plattform verfügbaren Einträge: aktiv, Aufgabe
// nicht archiviert, mit freigegebener Version, Plattform passt. Leere
// Kategorien entfallen.
func (s *Service) Catalog(ctx context.Context, osFamily string) (*agentproto.KioskCatalog, error) {
	b, err := s.Branding(ctx)
	if err != nil {
		return nil, err
	}
	cats, err := s.Categories(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT i.id::text, i.category_id::text, i.name_de, i.name_en, i.description_de, i.description_en, i.icon
		FROM kiosk_item i JOIN task t ON t.id = i.task_id AND t.archived_at IS NULL
		WHERE i.enabled AND $1 = ANY(t.platforms)
		  AND EXISTS (SELECT 1 FROM task_version v WHERE v.task_id = t.id AND v.status = 'released')
		ORDER BY i.sort, lower(i.name_de)`, osFamily)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byCat := map[string][]agentproto.KioskEntry{}
	for rows.Next() {
		var e agentproto.KioskEntry
		var cat string
		if err := rows.Scan(&e.ID, &cat, &e.Name.DE, &e.Name.EN, &e.Description.DE, &e.Description.EN, &e.Icon); err != nil {
			return nil, err
		}
		byCat[cat] = append(byCat[cat], e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := &agentproto.KioskCatalog{Branding: b, Categories: []agentproto.KioskCategory{}}
	for _, c := range cats {
		if len(byCat[c.ID]) == 0 {
			continue
		}
		out.Categories = append(out.Categories, agentproto.KioskCategory{ID: c.ID, Name: agentproto.I18n{DE: c.NameDE, EN: c.NameEN}, Order: c.Sort, Entries: byCat[c.ID]})
	}
	sort.SliceStable(out.Categories, func(i, j int) bool { return out.Categories[i].Order < out.Categories[j].Order })
	raw, _ := json.Marshal(out)
	sum := sha256.Sum256(raw)
	out.Version = hex.EncodeToString(sum[:8])
	return out, nil
}
