package patches

import (
	"context"
	"time"
)

// CatalogItem: ein Update mit Verbreitung und Freigaben.
type CatalogItem struct {
	ID             string     `json:"id"`
	Platform       string     `json:"platform"`
	Title          string     `json:"title"`
	KB             string     `json:"kb"`
	Classification string     `json:"classification"`
	Severity       string     `json:"severity"`
	SizeBytes      int64      `json:"sizeBytes"`
	ReleasedAt     *time.Time `json:"releasedAt"`
	FirstSeen      time.Time  `json:"firstSeen"`
	Declined       bool       `json:"declined"`
	Missing        int        `json:"missing"`
	Installed      int        `json:"installed"`
	Failed         int        `json:"failed"`
	ApprovedRings  []string   `json:"approvedRings"` // Ring-IDs
}

// Catalog liefert die Updates, die mindestens ein Gerät gemeldet hat
// (fehlend, fehlgeschlagen oder in den letzten 90 Tagen installiert).
func (s *Service) Catalog(ctx context.Context, platform string) ([]CatalogItem, error) {
	rows, err := s.pool.Query(ctx, `SELECT i.id, i.platform, i.title, i.kb, i.classification, i.severity, i.size_bytes, i.released_at, i.first_seen, i.declined_at IS NOT NULL,
			count(*) FILTER (WHERE du.state='missing'), count(*) FILTER (WHERE du.state='installed'), count(*) FILTER (WHERE du.state='failed'),
			coalesce((SELECT array_agg(a.ring_id::text) FROM update_approval a WHERE a.update_id = i.id), '{}')
		FROM update_item i LEFT JOIN device_update du ON du.update_id = i.id
		WHERE ($1 = '' OR i.platform = $1)
		GROUP BY i.id ORDER BY i.first_seen DESC, i.title LIMIT 20000`, platform)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CatalogItem{}
	for rows.Next() {
		var c CatalogItem
		if err := rows.Scan(&c.ID, &c.Platform, &c.Title, &c.KB, &c.Classification, &c.Severity, &c.SizeBytes, &c.ReleasedAt, &c.FirstSeen, &c.Declined,
			&c.Missing, &c.Installed, &c.Failed, &c.ApprovedRings); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeviceUpdate: Update aus Sicht eines Geräts.
type DeviceUpdate struct {
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	KB             string    `json:"kb"`
	Classification string    `json:"classification"`
	State          string    `json:"state"`
	Message        string    `json:"message"`
	ChangedAt      time.Time `json:"changedAt"`
	Approved       bool      `json:"approved"` // für den Ring des Geräts
	Declined       bool      `json:"declined"`
}

type DeviceStatus struct {
	Ring          string         `json:"ring"`
	RingID        string         `json:"ringId"`
	ScannedAt     *time.Time     `json:"scannedAt"`
	Source        string         `json:"source"`
	RebootPending bool           `json:"rebootPending"`
	Error         string         `json:"error"`
	Updates       []DeviceUpdate `json:"updates"`
}

func (s *Service) DeviceStatus(ctx context.Context, deviceID string) (*DeviceStatus, error) {
	st := &DeviceStatus{Updates: []DeviceUpdate{}}
	err := s.pool.QueryRow(ctx, `SELECT coalesce(r.name, ''), coalesce(r.id::text, ''), sc.scanned_at, coalesce(sc.source, ''), coalesce(sc.reboot_pending, false), coalesce(sc.error, '')
		FROM device d
		LEFT JOIN patch_ring r ON r.id = d.patch_ring_id OR (d.patch_ring_id IS NULL AND r.is_default)
		LEFT JOIN device_update_scan sc ON sc.device_id = d.id
		WHERE d.id::text = $1 ORDER BY (r.id = d.patch_ring_id) DESC NULLS LAST LIMIT 1`, deviceID).
		Scan(&st.Ring, &st.RingID, &st.ScannedAt, &st.Source, &st.RebootPending, &st.Error)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT i.id, i.title, i.kb, i.classification, du.state, du.message, du.changed_at,
			EXISTS (SELECT 1 FROM update_approval a WHERE a.update_id = i.id AND a.ring_id::text = $2), i.declined_at IS NOT NULL
		FROM device_update du JOIN update_item i ON i.id = du.update_id
		WHERE du.device_id::text = $1 ORDER BY (du.state = 'installed'), du.changed_at DESC LIMIT 5000`, deviceID, st.RingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u DeviceUpdate
		if err := rows.Scan(&u.ID, &u.Title, &u.KB, &u.Classification, &u.State, &u.Message, &u.ChangedAt, &u.Approved, &u.Declined); err != nil {
			return nil, err
		}
		st.Updates = append(st.Updates, u)
	}
	return st, rows.Err()
}

// ComplianceRing: Stand eines Rings.
type ComplianceRing struct {
	RingID        string `json:"ringId"`
	Ring          string `json:"ring"`
	Devices       int    `json:"devices"`
	Compliant     int    `json:"compliant"`       // keine freigegebenen Updates offen
	MissingDev    int    `json:"missingDevices"`  // Geräte mit offenen freigegebenen Updates
	MissingTotal  int    `json:"missingApproved"` // Summe offener freigegebener Updates
	Failed        int    `json:"failedDevices"`
	RebootPending int    `json:"rebootPending"`
	NoScan        int    `json:"noScan"` // noch nie oder seit über 3 Tagen nicht gesucht
}

type ComplianceDevice struct {
	DeviceID        string     `json:"deviceId"`
	Hostname        string     `json:"hostname"`
	OSFamily        string     `json:"osFamily"`
	Ring            string     `json:"ring"`
	ScannedAt       *time.Time `json:"scannedAt"`
	RebootPending   bool       `json:"rebootPending"`
	ScanError       string     `json:"scanError"`
	MissingApproved int        `json:"missingApproved"`
	MissingAll      int        `json:"missingAll"`
	Failed          int        `json:"failed"`
}

// Compliance liefert den Bericht je Ring und je Gerät.
func (s *Service) Compliance(ctx context.Context) ([]ComplianceRing, []ComplianceDevice, error) {
	rows, err := s.pool.Query(ctx, `
		WITH dev AS (
			SELECT d.id, d.hostname, d.os_family, r.id AS ring_id, r.name AS ring, r.sort
			FROM device d JOIN patch_ring r ON r.id = d.patch_ring_id OR (d.patch_ring_id IS NULL AND r.is_default)
			WHERE d.revoked_at IS NULL AND (d.patch_ring_id IS NULL OR r.id = d.patch_ring_id)
		)
		SELECT dev.id::text, dev.hostname, dev.os_family, dev.ring_id::text, dev.ring, sc.scanned_at, coalesce(sc.reboot_pending, false), coalesce(sc.error, ''),
			count(du.update_id) FILTER (WHERE du.state IN ('missing','failed') AND a.update_id IS NOT NULL AND i.declined_at IS NULL),
			count(du.update_id) FILTER (WHERE du.state IN ('missing','failed') AND i.declined_at IS NULL),
			count(du.update_id) FILTER (WHERE du.state = 'failed')
		FROM dev
		LEFT JOIN device_update_scan sc ON sc.device_id = dev.id
		LEFT JOIN device_update du ON du.device_id = dev.id
		LEFT JOIN update_item i ON i.id = du.update_id
		LEFT JOIN update_approval a ON a.update_id = du.update_id AND a.ring_id = dev.ring_id
		GROUP BY dev.id, dev.hostname, dev.os_family, dev.ring_id, dev.ring, dev.sort, sc.scanned_at, sc.reboot_pending, sc.error
		ORDER BY dev.sort, lower(dev.hostname)`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	devs := []ComplianceDevice{}
	ringIDs := map[string]string{}
	for rows.Next() {
		var d ComplianceDevice
		var ringID string
		if err := rows.Scan(&d.DeviceID, &d.Hostname, &d.OSFamily, &ringID, &d.Ring, &d.ScannedAt, &d.RebootPending, &d.ScanError, &d.MissingApproved, &d.MissingAll, &d.Failed); err != nil {
			return nil, nil, err
		}
		ringIDs[d.DeviceID] = ringID
		devs = append(devs, d)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rings, err := s.Rings(ctx)
	if err != nil {
		return nil, nil, err
	}
	byID := map[string]*ComplianceRing{}
	out := []ComplianceRing{}
	for _, r := range rings {
		out = append(out, ComplianceRing{RingID: r.ID, Ring: r.Name})
	}
	for i := range out {
		byID[out[i].RingID] = &out[i]
	}
	stale := s.now().Add(-72 * time.Hour)
	for _, d := range devs {
		c := byID[ringIDs[d.DeviceID]]
		if c == nil {
			continue
		}
		c.Devices++
		if d.MissingApproved == 0 {
			c.Compliant++
		} else {
			c.MissingDev++
			c.MissingTotal += d.MissingApproved
		}
		if d.Failed > 0 {
			c.Failed++
		}
		if d.RebootPending {
			c.RebootPending++
		}
		if d.ScannedAt == nil || d.ScannedAt.Before(stale) {
			c.NoScan++
		}
	}
	return out, devs, nil
}
