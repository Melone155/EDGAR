package agentless

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Melone155/EDGAR/internal/agent/patch"
	"github.com/Melone155/EDGAR/internal/agentproto"
)

// Run ist die Schleife im Worker: jede Minute prüfen, welche agentlosen
// Geräte etwas zu tun haben (Auftrag, Inventar, Update-Suche, Wartungsfenster).
func (s *Service) Run(ctx context.Context) error {
	s.log().Info("agentlose Verwaltung (SSH) gestartet")
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		s.tick(ctx, &wg)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Tick führt einen Durchlauf aus und wartet, bis alle Geräte fertig sind (Tests).
func (s *Service) Tick(ctx context.Context) {
	var wg sync.WaitGroup
	s.tick(ctx, &wg)
	wg.Wait()
}

func (s *Service) interval() time.Duration {
	if s.Interval > 0 {
		return s.Interval
	}
	return 6 * time.Hour
}

func (s *Service) tick(ctx context.Context, wg *sync.WaitGroup) {
	if err := s.Wipe(ctx, ""); err != nil && ctx.Err() == nil {
		s.log().Warn("agentlos: Schlüssel gesperrter Geräte nicht gelöscht", "fehler", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT t.device_id::text FROM ssh_target t JOIN device d ON d.id=t.device_id
		WHERE d.revoked_at IS NULL AND NOT t.paused AND t.host_key <> '' AND t.key_enc IS NOT NULL
		AND (t.next_try_at IS NULL OR t.next_try_at <= $1) ORDER BY t.last_contact_at NULLS FIRST`, s.now())
	if err != nil {
		if ctx.Err() == nil {
			s.log().Warn("agentlos: Geräteliste nicht lesbar", "fehler", err)
		}
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	n := s.Concurrency
	if n <= 0 {
		n = 8
	}
	sem := make(chan struct{}, n)
	for _, id := range ids {
		s.busyMu.Lock()
		if s.busy[id] {
			s.busyMu.Unlock()
			continue // läuft noch (z. B. lange Installation)
		}
		s.busy[id] = true
		s.busyMu.Unlock()
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			defer func() { s.busyMu.Lock(); delete(s.busy, id); s.busyMu.Unlock() }()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if err := s.process(ctx, id); err != nil && ctx.Err() == nil {
				s.log().Warn("agentlos: Gerät nicht bearbeitet", "geraet", id, "fehler", err)
			}
		}(id)
	}
}

type dueState struct {
	inventoryAt, scanAt *time.Time
	invReq, scanReq     bool
	lastWindow          string
}

// process bearbeitet ein Gerät. Ohne Anlass wird keine Verbindung aufgebaut.
func (s *Service) process(ctx context.Context, id string) error {
	r, err := s.loadRow(ctx, id)
	if err != nil {
		return err
	}
	var st dueState
	if err := s.pool.QueryRow(ctx, "SELECT inventory_at, scan_at, inventory_requested, scan_requested, last_window FROM ssh_target WHERE device_id::text=$1", id).
		Scan(&st.inventoryAt, &st.scanAt, &st.invReq, &st.scanReq, &st.lastWindow); err != nil {
		return err
	}
	now := s.now()
	old := func(t *time.Time) bool { return t == nil || now.Sub(*t) >= s.interval() }
	needInv, needScan := st.invReq || old(st.inventoryAt), st.scanReq || old(st.scanAt)
	var execs []pending
	if r.level == "manage" && s.Jobs != nil {
		if execs, err = s.pendingExecutions(ctx, id); err != nil {
			return err
		}
	}
	windowKey := ""
	if r.level == "manage" && s.Patches != nil {
		p, err := s.Patches.Policy(ctx, id)
		if err != nil {
			return err
		}
		local := now.In(time.FixedZone("Zielsystem", r.tzOffset*60))
		if len(p.Approved) > 0 && patch.InWindow(local, p.Window) {
			if k := patch.WindowKey(local, p.Window); k != st.lastWindow {
				windowKey = k
			}
		}
	}
	if !needInv && !needScan && len(execs) == 0 && windowKey == "" {
		return nil
	}

	c, err := s.open(ctx, r)
	if err != nil {
		s.noteContact(ctx, id, err)
		return err
	}
	defer c.close()
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if needInv {
		note(s.inventoryAndStore(ctx, c))
	}
	if needScan && s.Patches != nil {
		_, err := s.scanAndStore(ctx, c)
		note(err)
	}
	if windowKey != "" {
		_, _ = s.pool.Exec(ctx, "UPDATE ssh_target SET last_window=$2 WHERE device_id::text=$1", id, windowKey) // ein Versuch je Fenster
		s.log().Info("agentlos: Wartungsfenster, freigegebene Updates werden installiert", "geraet", r.host)
		sum, err := s.installApproved(ctx, c, false, "ring", func(m string) { s.log().Debug("agentlos: Installation", "geraet", r.host, "meldung", m) })
		if err != nil {
			note(fmt.Errorf("Installation im Wartungsfenster: %w", err))
		} else {
			s.log().Info("agentlos: Updates installiert", "geraet", r.host, "ergebnis", sum.String())
		}
	}
	for _, p := range execs {
		if ctx.Err() != nil {
			break
		}
		if err := s.runExecution(ctx, c, p); err != nil {
			note(fmt.Errorf("Ausführung %s: %w", p.id, err))
		}
	}
	s.noteContact(context.WithoutCancel(ctx), id, firstErr)
	return firstErr
}

// inventoryAndStore erfasst das Inventar und speichert es wie das eines Agenten.
func (s *Service) inventoryAndStore(ctx context.Context, c *conn) error {
	now := s.now()
	inv, tz, err := c.collectInventory(ctx, now)
	if err != nil {
		return err
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO device_inventory (device_id, collected_at, data) VALUES ($1,$2,$3)
		ON CONFLICT (device_id) DO UPDATE SET collected_at = EXCLUDED.collected_at, received_at = now(), data = EXCLUDED.data`, c.t.id, now, data); err != nil {
		return err
	}
	// Der Name bleibt der bei der Anlage vergebene (Hostname steht im Inventar).
	_, err = s.pool.Exec(ctx, `UPDATE device SET os_name=$2, os_version=$3, arch=$4 WHERE id::text=$1`,
		c.t.id, clip(inv.OS.Name, 200), clip(inv.OS.Version, 100), clip(inv.OS.Architecture, 32))
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, "UPDATE ssh_target SET inventory_at=$2, inventory_requested=false, tz_offset_min=$3 WHERE device_id::text=$1", c.t.id, now, tz)
	return err
}

// scanAndStore sucht Updates und speichert das Ergebnis. Vorher werden
// apt-Proxy und Steuerung wie beim Agenten gesetzt (Stufe "Verwaltung").
func (s *Service) scanAndStore(ctx context.Context, c *conn) (int, error) {
	if c.mode != rootNone {
		if p, err := s.Patches.Policy(ctx, c.t.id); err == nil {
			if err := c.applyAptConfig(ctx, *p); err != nil {
				s.log().Warn("agentlos: apt-Einstellungen nicht gesetzt", "geraet", c.t.host, "fehler", err)
			}
		}
	}
	sc := c.scanUpdates(ctx, s.now())
	if err := s.Patches.StoreScan(ctx, c.t.id, "linux", sc); err != nil {
		return 0, err
	}
	if _, err := s.pool.Exec(ctx, "UPDATE ssh_target SET scan_at=$2, scan_requested=false WHERE device_id::text=$1", c.t.id, s.now()); err != nil {
		return 0, err
	}
	if sc.Error != "" {
		return 0, errors.New(sc.Error)
	}
	return len(sc.Missing), nil
}

// Summary beschreibt eine Installationsrunde (wie beim Agenten).
type Summary struct {
	Attempted, Installed, Failed int
	RebootPending                bool
}

func (s Summary) String() string {
	if s.Attempted == 0 {
		return "keine freigegebenen Updates offen"
	}
	msg := fmt.Sprintf("%d von %d Updates installiert", s.Installed, s.Attempted)
	if s.Failed > 0 {
		msg += fmt.Sprintf(", %d fehlgeschlagen", s.Failed)
	}
	if s.RebootPending {
		msg += ", Neustart erforderlich"
	}
	return msg
}

// installApproved: aktueller Stand, dann nur Freigegebenes installieren,
// Ergebnis melden, erneut suchen. reboot = ring | never | now.
func (s *Service) installApproved(ctx context.Context, c *conn, securityOnly bool, reboot string, logf func(string)) (Summary, error) {
	if c.mode == rootNone {
		return Summary{}, errNoRoot
	}
	if _, err := s.scanAndStore(ctx, c); err != nil {
		return Summary{}, fmt.Errorf("Update-Suche: %w", err)
	}
	p, err := s.Patches.Policy(ctx, c.t.id)
	if err != nil {
		return Summary{}, err
	}
	ids := p.Approved
	if securityOnly && len(ids) > 0 {
		rows, err := s.pool.Query(ctx, "SELECT id FROM update_item WHERE id = ANY($1) AND classification IN ($2,$3) ORDER BY id", ids, agentproto.ClassSecurity, agentproto.ClassCritical)
		if err != nil {
			return Summary{}, err
		}
		ids = nil
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
	}
	if len(ids) == 0 {
		logf("keine freigegebenen Updates offen")
		return Summary{}, nil
	}
	logf(fmt.Sprintf("%d freigegebene Updates werden installiert", len(ids)))
	res, rebootPending, err := c.installUpdates(ctx, ids, logf)
	sum := Summary{Attempted: len(ids), RebootPending: rebootPending}
	for _, r := range res {
		if r.Result == "installed" {
			sum.Installed++
		} else {
			sum.Failed++
		}
	}
	if len(res) > 0 {
		if err := s.Patches.StoreResults(context.WithoutCancel(ctx), c.t.id, agentproto.PatchResults{Results: res, RebootPending: rebootPending}); err != nil {
			return sum, err
		}
	}
	if err != nil {
		return sum, err
	}
	if _, err := s.scanAndStore(ctx, c); err != nil {
		logf("erneute Suche fehlgeschlagen: " + err.Error())
	}
	if !rebootPending {
		return sum, nil
	}
	switch {
	case reboot == "ring" && p.Reboot == "auto":
		msg := fmt.Sprintf("Wegen installierter Updates wird der Computer in %d Minuten neu gestartet. Bitte speichern Sie Ihre Arbeit.", p.RebootDelayMin)
		if err := c.reboot(ctx, time.Duration(p.RebootDelayMin)*time.Minute, msg); err != nil {
			logf("Neustart nicht möglich: " + err.Error())
		} else {
			logf(fmt.Sprintf("Neustart in %d Minuten geplant", p.RebootDelayMin))
		}
	case reboot == "now":
		if err := c.reboot(ctx, 5*time.Minute, "Wegen installierter Updates wird der Computer in 5 Minuten neu gestartet. Bitte speichern Sie Ihre Arbeit."); err != nil {
			logf("Neustart nicht möglich: " + err.Error())
		} else {
			logf("Neustart in 5 Minuten geplant")
		}
	}
	return sum, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
