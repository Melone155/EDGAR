package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// Finding ist ein Befund (Gerät × Schwachstelle × betroffenes Element).
type Finding struct {
	VulnID     string
	Kind       string // package | kb | cpe
	Confidence string // sicher | wahrscheinlich
	Item       string
	Installed  string
	FixedBy    string
}

type invDoc struct {
	OS struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Build   string `json:"build"` // Windows: 26100.1742
	} `json:"os"`
	Software []struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		Source     string `json:"source"`
		SrcName    string `json:"srcName"`
		SrcVersion string `json:"srcVersion"`
	} `json:"software"`
}

// Ecosystem leitet das OSV-Ökosystem aus dem Inventar ab ("Debian:12", "Ubuntu:24.04").
func Ecosystem(osName, osVersion string) string {
	n := strings.ToLower(osName)
	switch {
	case strings.Contains(n, "ubuntu") && osVersion != "":
		return "Ubuntu:" + osVersion
	case strings.Contains(n, "debian") && osVersion != "":
		v, _, _ := strings.Cut(osVersion, ".") // Debian: Hauptversion
		return "Debian:" + v
	}
	return ""
}

type cpeMap struct {
	re              *regexp.Regexp
	vendor, product string
}

// Match berechnet die Befunde aller Geräte neu. Liefert die Zahl der Befunde.
func (s *Service) Match(ctx context.Context) (int, error) {
	maps, err := s.loadMappings(ctx)
	if err != nil {
		return 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, d.os_family, coalesce(i.data, '{}'::jsonb)
		FROM device d LEFT JOIN device_inventory i ON i.device_id = d.id WHERE d.revoked_at IS NULL`)
	if err != nil {
		return 0, err
	}
	type dev struct {
		id, family string
		inv        invDoc
	}
	var devs []dev
	for rows.Next() {
		var d dev
		var raw []byte
		if err := rows.Scan(&d.id, &d.family, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		_ = json.Unmarshal(raw, &d.inv)
		devs = append(devs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	total := 0
	now := s.now()
	for _, d := range devs {
		var fs []Finding
		switch d.family {
		case "linux":
			fs, err = s.matchLinux(ctx, d.inv)
		case "windows":
			fs, err = s.matchWindows(ctx, d.id, d.inv, maps)
		}
		if err != nil {
			return total, fmt.Errorf("Abgleich %s: %w", d.id, err)
		}
		if err := s.storeFindings(ctx, d.id, fs, now); err != nil {
			return total, err
		}
		total += len(fs)
	}
	return total, nil
}

func (s *Service) loadMappings(ctx context.Context) ([]cpeMap, error) {
	rows, err := s.pool.Query(ctx, "SELECT pattern, vendor, product FROM software_cpe WHERE enabled")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []cpeMap
	for rows.Next() {
		var p, v, pr string
		if err := rows.Scan(&p, &v, &pr); err != nil {
			return nil, err
		}
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			s.log().Warn("ungültige Software-Zuordnung übersprungen", "muster", p, "fehler", err)
			continue
		}
		out = append(out, cpeMap{re: re, vendor: v, product: pr})
	}
	return out, rows.Err()
}

func (s *Service) matchLinux(ctx context.Context, inv invDoc) ([]Finding, error) {
	eco := Ecosystem(inv.OS.Name, inv.OS.Version)
	if eco == "" {
		return nil, nil
	}
	// Quellpaket -> installierte Quellversion (bei mehreren Binärpaketen die älteste)
	src := map[string]string{}
	for _, a := range inv.Software {
		if a.Source != "dpkg" {
			continue
		}
		name, ver := a.SrcName, a.SrcVersion
		if name == "" {
			name, ver = a.Name, a.Version
		}
		if ver == "" {
			ver = a.Version
		}
		if old, ok := src[name]; !ok || CompareDeb(ver, old) < 0 {
			src[name] = ver
		}
	}
	if len(src) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(src))
	for n := range src {
		names = append(names, n)
	}
	rows, err := s.pool.Query(ctx, "SELECT vuln_id, package, introduced, fixed FROM vuln_pkg WHERE ecosystem=$1 AND package = ANY($2)", eco, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	best := map[[2]string]Finding{}
	for rows.Next() {
		var r PkgRange
		var id string
		if err := rows.Scan(&id, &r.Package, &r.Introduced, &r.Fixed); err != nil {
			return nil, err
		}
		v := src[r.Package]
		if !InDebRange(v, r) {
			continue
		}
		k := [2]string{id, r.Package}
		f, ok := best[k]
		// mehrere Bereiche: der mit bekanntem Fix gewinnt
		if !ok || (f.FixedBy == "" && r.Fixed != "") {
			best[k] = Finding{VulnID: id, Kind: "package", Confidence: "sicher", Item: r.Package, Installed: v, FixedBy: r.Fixed}
		}
	}
	out := make([]Finding, 0, len(best))
	for _, f := range best {
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Service) matchWindows(ctx context.Context, deviceID string, inv invDoc, maps []cpeMap) ([]Finding, error) {
	var out []Finding
	known := map[string]bool{}
	// 1) fehlende KBs laut Update-Suche (MSRC): sicher
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT k.vuln_id, i.kb FROM device_update du
		JOIN update_item i ON i.id = du.update_id
		JOIN vuln_kb k ON k.kb = i.kb
		WHERE du.device_id=$1 AND du.state IN ('missing','failed') AND i.kb <> ''`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.VulnID, &f.FixedBy); err != nil {
			rows.Close()
			return nil, err
		}
		f.Kind, f.Confidence, f.Item = "kb", "sicher", f.FixedBy
		out = append(out, f)
		known[f.VulnID] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 2) installierter Build älter als der Build mit dem Fix (MSRC): sicher. Findet auch
	// Schwachstellen früherer Monate und braucht keine Update-Suche.
	if build, rev, ok := winBuild(inv.OS.Build); ok {
		rows, err := s.pool.Query(ctx, "SELECT vuln_id, kb FROM vuln_build WHERE build=$1 AND server=$2 AND fixed_rev>$3",
			build, strings.Contains(inv.OS.Name, "Server"), rev)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			f := Finding{Kind: "kb", Confidence: "sicher", Item: "Windows", Installed: "Build " + inv.OS.Build}
			if err := rows.Scan(&f.VulnID, &f.FixedBy); err != nil {
				rows.Close()
				return nil, err
			}
			if !known[f.VulnID] {
				out = append(out, f)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	// 3) Drittsoftware über CPE-Zuordnung (NVD): wahrscheinlich
	type hit struct{ name, version string }
	byProduct := map[[2]string][]hit{}
	for _, a := range inv.Software {
		if a.Version == "" {
			continue
		}
		for _, m := range maps {
			if m.re.MatchString(a.Name) {
				k := [2]string{m.vendor, m.product}
				byProduct[k] = append(byProduct[k], hit{a.Name, a.Version})
			}
		}
	}
	seen := map[[2]string]bool{}
	for k, apps := range byProduct {
		rows, err := s.pool.Query(ctx, "SELECT vuln_id, version, start_incl, start_excl, end_incl, end_excl FROM vuln_cpe WHERE vendor=$1 AND product=$2", k[0], k[1])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var r CPERange
			if err := rows.Scan(&id, &r.Version, &r.StartIncl, &r.StartExcl, &r.EndIncl, &r.EndExcl); err != nil {
				rows.Close()
				return nil, err
			}
			for _, a := range apps {
				sk := [2]string{id, a.name}
				if seen[sk] || !InCPERange(a.version, r) {
					continue
				}
				seen[sk] = true
				fix := r.EndExcl
				out = append(out, Finding{VulnID: id, Kind: "cpe", Confidence: "wahrscheinlich", Item: a.name, Installed: a.version, FixedBy: fix})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// winBuild zerlegt "26100.1742" in Build und Revision.
func winBuild(s string) (build, rev int, ok bool) {
	b, r, found := strings.Cut(s, ".")
	build, err1 := strconv.Atoi(b)
	rev, err2 := strconv.Atoi(r)
	return build, rev, found && err1 == nil && err2 == nil
}

// storeFindings ersetzt die Befunde eines Geräts; first_seen bleibt erhalten.
func (s *Service) storeFindings(ctx context.Context, deviceID string, fs []Finding, now time.Time) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, f := range fs {
			batch.Queue(`INSERT INTO device_vuln (device_id, vuln_id, kind, confidence, item, installed, fixed_by, first_seen, last_seen)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8)
				ON CONFLICT (device_id, vuln_id, item) DO UPDATE SET kind=EXCLUDED.kind, confidence=EXCLUDED.confidence,
					installed=EXCLUDED.installed, fixed_by=EXCLUDED.fixed_by, last_seen=EXCLUDED.last_seen`,
				deviceID, f.VulnID, f.Kind, f.Confidence, clip(f.Item, 300), clip(f.Installed, 200), clip(f.FixedBy, 200), now)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM device_vuln WHERE device_id=$1 AND last_seen <> $2", deviceID, now)
		return err
	})
}
