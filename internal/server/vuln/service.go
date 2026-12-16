package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
)

const (
	FeedOSVDebian = "osv-debian"
	FeedOSVUbuntu = "osv-ubuntu"
	FeedMSRC      = "msrc"
	FeedNVD       = "nvd"

	settingsKey   = "vuln.settings"
	refreshKey    = "vuln.refresh"
	feedInterval  = 24 * time.Hour
	ActionMapping = "vuln.cpe_mapping"
	ActionRefresh = "vuln.refresh_requested"
	ActionSetting = "vuln.settings_saved"
)

var Feeds = []string{FeedOSVDebian, FeedOSVUbuntu, FeedMSRC, FeedNVD}

var ErrBadInput = errors.New("ungültige Angaben")

// Settings: welche Feeds genutzt werden (zusätzlich lädt jeder Feed nur,
// wenn es passende Geräte gibt).
type Settings struct {
	OSVDebian  bool `json:"osvDebian"`
	OSVUbuntu  bool `json:"osvUbuntu"`
	MSRC       bool `json:"msrc"`
	NVD        bool `json:"nvd"`
	MSRCMonths int  `json:"msrcMonths"` // wie viele Monate MSRC-Dokumente (Standard 24)
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Log
	Log   *slog.Logger
	Now   func() time.Time
	// HTTP für die Feeds (Proxy über HTTPS_PROXY, Zeitlimits).
	HTTP *http.Client
	// TempDir für große Downloads (OSV-Archive).
	TempDir string
	// NVDKey: optionaler API-Schlüssel der NVD (höheres Abruflimit), aus EDGAR_NVD_API_KEY.
	NVDKey string
	// Basisadressen (für Tests überschreibbar).
	OSVBase, MSRCBase, NVDBase string
}

func New(pool *pgxpool.Pool, a *audit.Log) *Service {
	return &Service{pool: pool, audit: a,
		HTTP:    &http.Client{Timeout: 30 * time.Minute, CheckRedirect: httpsOnly},
		OSVBase: "https://osv-vulnerabilities.storage.googleapis.com", MSRCBase: "https://api.msrc.microsoft.com", NVDBase: "https://services.nvd.nist.gov"}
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

func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st := Settings{OSVDebian: true, OSVUbuntu: true, MSRC: true, NVD: true, MSRCMonths: 24}
	var raw []byte
	err := s.pool.QueryRow(ctx, "SELECT value FROM setting WHERE key=$1", settingsKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	_ = json.Unmarshal(raw, &st)
	return st, nil
}

func (s *Service) SaveSettings(ctx context.Context, actor audit.Actor, st Settings) (Settings, error) {
	if st.MSRCMonths < 1 || st.MSRCMonths > 120 {
		return st, fmt.Errorf("%w: MSRC 1–120 Monate", ErrBadInput)
	}
	raw, _ := json.Marshal(st)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1,$2,now(),$3)
			ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now(), updated_by=EXCLUDED.updated_by`, settingsKey, raw, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionSetting, audit.Target{Type: "setting", ID: settingsKey}, st)
	})
	return st, err
}

// RequestRefresh bittet den Worker, alle Feeds beim nächsten Durchlauf neu zu laden.
func (s *Service) RequestRefresh(ctx context.Context, actor audit.Actor) error {
	raw, _ := json.Marshal(s.now().UTC())
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1,$2,now(),$3)
			ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now(), updated_by=EXCLUDED.updated_by`, refreshKey, raw, actor.Name); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionRefresh, audit.Target{Type: "vuln_feed"}, nil)
	})
}

// FeedState: Stand eines Feeds für die Anzeige.
type FeedState struct {
	Feed        string     `json:"feed"`
	LastRun     *time.Time `json:"lastRun"`
	LastSuccess *time.Time `json:"lastSuccess"`
	LastError   string     `json:"lastError"`
	Items       int        `json:"items"`
	Needed      bool       `json:"needed"` // es gibt passende Geräte und der Feed ist eingeschaltet
}

func (s *Service) FeedStates(ctx context.Context) ([]FeedState, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out := []FeedState{}
	for _, f := range Feeds {
		fs := FeedState{Feed: f}
		err := s.pool.QueryRow(ctx, "SELECT last_run, last_success, last_error, items FROM vuln_feed WHERE feed=$1", f).Scan(&fs.LastRun, &fs.LastSuccess, &fs.LastError, &fs.Items)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		fs.Needed, _ = s.feedNeeded(ctx, f, st)
		out = append(out, fs)
	}
	return out, nil
}

// feedNeeded: Feed eingeschaltet und passende Geräte vorhanden.
func (s *Service) feedNeeded(ctx context.Context, feed string, st Settings) (bool, error) {
	var on bool
	var cond string
	switch feed {
	case FeedOSVDebian:
		on, cond = st.OSVDebian, "os_family='linux' AND os_name ILIKE '%debian%'"
	case FeedOSVUbuntu:
		on, cond = st.OSVUbuntu, "os_family='linux' AND os_name ILIKE '%ubuntu%'"
	case FeedMSRC:
		on, cond = st.MSRC, "os_family='windows'"
	case FeedNVD:
		on, cond = st.NVD, "os_family='windows'"
	}
	if !on {
		return false, nil
	}
	var n int
	err := s.pool.QueryRow(ctx, "SELECT count(*) FROM device WHERE revoked_at IS NULL AND "+cond).Scan(&n)
	return n > 0, err
}

func (s *Service) markFeed(ctx context.Context, feed string, items int, ferr error) {
	msg := ""
	if ferr != nil {
		msg = ferr.Error()
		if len(msg) > 1000 {
			msg = msg[:1000]
		}
	}
	now := s.now()
	_, err := s.pool.Exec(ctx, `INSERT INTO vuln_feed (feed, last_run, last_success, last_error, items) VALUES ($1,$2,CASE WHEN $4 = '' THEN $2::timestamptz END,$4,$3)
		ON CONFLICT (feed) DO UPDATE SET last_run=$2, last_error=$4,
			last_success = CASE WHEN $4 = '' THEN $2::timestamptz ELSE vuln_feed.last_success END,
			items = CASE WHEN $4 = '' THEN $3 ELSE vuln_feed.items END`, feed, now, items, msg)
	if err != nil {
		s.log().Warn("Feed-Stand nicht gespeichert", "feed", feed, "fehler", err)
	}
}

// RunDue lädt fällige Feeds (älter als 24 h oder Neuladen angefordert) und
// gleicht danach ab. Wird vom Worker regelmäßig aufgerufen.
func (s *Service) RunDue(ctx context.Context) error {
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	var requested *time.Time
	var raw []byte
	if s.pool.QueryRow(ctx, "SELECT value FROM setting WHERE key=$1", refreshKey).Scan(&raw) == nil {
		var t time.Time
		if json.Unmarshal(raw, &t) == nil {
			requested = &t
		}
	}
	for _, f := range Feeds {
		need, err := s.feedNeeded(ctx, f, st)
		if err != nil || !need {
			continue
		}
		var last *time.Time
		_ = s.pool.QueryRow(ctx, "SELECT last_run FROM vuln_feed WHERE feed=$1", f).Scan(&last)
		due := last == nil || s.now().Sub(*last) >= feedInterval || (requested != nil && requested.After(*last))
		if !due {
			continue
		}
		start := time.Now()
		n, err := s.RunFeed(ctx, f, st)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			s.log().Warn("Schwachstellen-Feed fehlgeschlagen", "feed", f, "fehler", err)
		} else {
			s.log().Info("Schwachstellen-Feed geladen", "feed", f, "eintraege", n, "dauer_s", int(time.Since(start).Seconds()))
		}
	}
	_, err = s.Match(ctx)
	return err
}

// RunFeed lädt einen Feed.
func (s *Service) RunFeed(ctx context.Context, feed string, st Settings) (int, error) {
	var n int
	var err error
	switch feed {
	case FeedOSVDebian:
		n, err = s.loadOSV(ctx, "Debian", "osv-debian")
	case FeedOSVUbuntu:
		n, err = s.loadOSV(ctx, "Ubuntu", "osv-ubuntu")
	case FeedMSRC:
		n, err = s.loadMSRC(ctx, st.MSRCMonths)
	case FeedNVD:
		n, err = s.loadNVD(ctx)
	default:
		return 0, fmt.Errorf("unbekannter Feed %q", feed)
	}
	s.markFeed(ctx, feed, n, err)
	return n, err
}
