package vuln

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/version"
)

const maxDownload = 2 << 30 // 2 GiB je Archiv

// httpsOnly verhindert, dass eine Umleitung auf unverschlüsseltes HTTP führt.
func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" || len(via) >= 10 {
		return fmt.Errorf("Umleitung abgelehnt: %s", req.URL.Redacted())
	}
	return nil
}

// get lädt eine Adresse (nur HTTPS, außer in Tests mit http://127.0.0.1).
func (s *Service) get(ctx context.Context, rawURL string, hdr map[string]string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && !strings.HasPrefix(u.Host, "127.0.0.1")) {
		return nil, fmt.Errorf("nur HTTPS-Adressen erlaubt: %s", rawURL)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	req.Header.Set("User-Agent", "EDGAR/"+version.Version)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s %s", u.Host, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (s *Service) getBytes(ctx context.Context, rawURL string, hdr map[string]string, max int64) ([]byte, error) {
	resp, err := s.get(ctx, rawURL, hdr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: Antwort größer als %d Byte", rawURL, max)
	}
	return b, nil
}

// ---- Speichern ----------------------------------------------------------------------

// upsertVulns speichert Stammdaten (Schweregrad/CVSS werden nie herabgestuft,
// Aliasse vereinigt).
func upsertVulns(ctx context.Context, tx pgx.Tx, rs []*Record) error {
	batch := &pgx.Batch{}
	for _, r := range rs {
		if r.Aliases == nil {
			r.Aliases = []string{}
		}
		batch.Queue(`INSERT INTO vuln (id, aliases, summary, severity, cvss, published, modified, url) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (id) DO UPDATE SET
				aliases = (SELECT coalesce(array_agg(DISTINCT a), '{}') FROM unnest(vuln.aliases || EXCLUDED.aliases) a),
				summary = CASE WHEN vuln.summary = '' THEN EXCLUDED.summary ELSE vuln.summary END,
				severity = CASE WHEN array_position(ARRAY['unknown','low','medium','high','critical'], EXCLUDED.severity)
				                   > array_position(ARRAY['unknown','low','medium','high','critical'], vuln.severity) THEN EXCLUDED.severity ELSE vuln.severity END,
				cvss = GREATEST(vuln.cvss, EXCLUDED.cvss),
				published = coalesce(vuln.published, EXCLUDED.published),
				modified = GREATEST(vuln.modified, EXCLUDED.modified),
				url = CASE WHEN vuln.url = '' THEN EXCLUDED.url ELSE vuln.url END`,
			r.ID, r.Aliases, clip(r.Summary, 1000), r.Severity, r.CVSS, r.Published, r.Modified, r.URL)
	}
	return tx.SendBatch(ctx, batch).Close()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- OSV ----------------------------------------------------------------------------

func (s *Service) loadOSV(ctx context.Context, ecosystem, source string) (int, error) {
	resp, err := s.get(ctx, s.OSVBase+"/"+ecosystem+"/all.zip", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp(s.TempDir, "osv-*.zip")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	size, err := io.Copy(f, io.LimitReader(resp.Body, maxDownload))
	if err != nil {
		return 0, fmt.Errorf("OSV-Download: %w", err)
	}
	var recs []*Record
	n, err := ParseOSVZip(f, size, func(r *Record) error { recs = append(recs, r); return nil })
	if err != nil {
		return n, err
	}
	return n, s.storeOSV(ctx, source, recs)
}

// storeOSV ersetzt alle Paketbereiche dieser Quelle in einer Transaktion.
func (s *Service) storeOSV(ctx context.Context, source string, recs []*Record) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for i := 0; i < len(recs); i += 1000 {
			end := min(i+1000, len(recs))
			if err := upsertVulns(ctx, tx, recs[i:end]); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM vuln_pkg WHERE source=$1", source); err != nil {
			return err
		}
		seen := map[[5]string]bool{}
		var rows [][]any
		for _, r := range recs {
			for _, p := range r.Pkgs {
				k := [5]string{r.ID, p.Ecosystem, p.Package, p.Introduced, p.Fixed}
				if seen[k] {
					continue
				}
				seen[k] = true
				intro := p.Introduced
				if intro == "" {
					intro = "0"
				}
				rows = append(rows, []any{r.ID, p.Ecosystem, p.Package, intro, p.Fixed, source})
			}
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_pkg"}, []string{"vuln_id", "ecosystem", "package", "introduced", "fixed", "source"}, pgx.CopyFromRows(rows))
		return err
	})
}

// ---- MSRC ---------------------------------------------------------------------------

func (s *Service) loadMSRC(ctx context.Context, months int) (int, error) {
	raw, err := s.getBytes(ctx, s.MSRCBase+"/cvrf/v3.0/updates", map[string]string{"Accept": "application/json"}, 20<<20)
	if err != nil {
		return 0, err
	}
	idx, err := parseMSRCIndex(raw)
	if err != nil {
		return 0, err
	}
	if len(idx) > months {
		idx = idx[len(idx)-months:]
	}
	total := 0
	for _, d := range idx {
		docURL := d.url
		if !strings.HasPrefix(docURL, "https://") {
			docURL = s.MSRCBase + "/cvrf/v3.0/cvrf/" + url.PathEscape(d.id)
		}
		raw, err := s.getBytes(ctx, docURL, map[string]string{"Accept": "application/json"}, 200<<20)
		if err != nil {
			return total, fmt.Errorf("MSRC %s: %w", d.id, err)
		}
		recs, err := ParseMSRC(raw)
		if err != nil {
			return total, fmt.Errorf("MSRC %s: %w", d.id, err)
		}
		if err := s.storeKB(ctx, recs); err != nil {
			return total, err
		}
		total += len(recs)
	}
	return total, nil
}

type msrcDocRef struct {
	id, url string
	date    time.Time
}

func parseMSRCIndex(raw []byte) ([]msrcDocRef, error) {
	var idx msrcIndex
	if err := jsonUnmarshal(raw, &idx); err != nil {
		return nil, fmt.Errorf("MSRC-Übersicht: %w", err)
	}
	var out []msrcDocRef
	for _, v := range idx.Value {
		t := parseTime(v.CurrentReleaseDate)
		if t == nil || v.ID == "" {
			continue
		}
		// Die ID nennt den Monat ("2025-Jun"). Das Änderungsdatum taugt nicht zum Sortieren:
		// Microsoft überarbeitet auch uralte Dokumente, die dann aktuelle Monate verdrängen.
		if m, err := time.Parse("2006-Jan", v.ID); err == nil {
			t = &m
		}
		out = append(out, msrcDocRef{id: v.ID, url: v.CvrfURL, date: *t})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].date.Before(out[j].date) })
	return out, nil
}

func (s *Service) storeKB(ctx context.Context, recs []*Record) error {
	if len(recs) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := upsertVulns(ctx, tx, recs); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, r := range recs {
			for _, kb := range r.KBs {
				batch.Queue("INSERT INTO vuln_kb (vuln_id, kb) VALUES ($1,$2) ON CONFLICT DO NOTHING", r.ID, kb)
			}
			for _, b := range r.Builds {
				batch.Queue(`INSERT INTO vuln_build (vuln_id, build, server, fixed_rev, kb) VALUES ($1,$2,$3,$4,$5)
					ON CONFLICT (vuln_id, build, server) DO UPDATE SET fixed_rev=EXCLUDED.fixed_rev, kb=EXCLUDED.kb`, r.ID, b.Build, b.Server, b.FixedRev, b.KB)
			}
		}
		return tx.SendBatch(ctx, batch).Close()
	})
}

// ---- NVD ----------------------------------------------------------------------------

func (s *Service) loadNVD(ctx context.Context) (int, error) {
	rows, err := s.pool.Query(ctx, "SELECT DISTINCT vendor, product FROM software_cpe WHERE enabled ORDER BY vendor, product")
	if err != nil {
		return 0, err
	}
	type vp struct{ vendor, product string }
	var list []vp
	for rows.Next() {
		var x vp
		if err := rows.Scan(&x.vendor, &x.product); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, x)
	}
	rows.Close()
	pause := 6500 * time.Millisecond // ohne Schlüssel: 5 Anfragen je 30 s
	hdr := map[string]string{}
	if s.NVDKey != "" {
		pause = 700 * time.Millisecond
		hdr["apiKey"] = s.NVDKey
	}
	if strings.HasPrefix(s.NVDBase, "http://127.0.0.1") {
		pause = 0 // Test
	}
	total := 0
	var errs []string
	for _, p := range list {
		var recs []*Record
		start := 0
		for start >= 0 {
			q := url.Values{"virtualMatchString": {"cpe:2.3:a:" + p.vendor + ":" + p.product}, "resultsPerPage": {"2000"}, "startIndex": {fmt.Sprint(start)}}
			raw, err := s.getBytes(ctx, s.NVDBase+"/rest/json/cves/2.0?"+q.Encode(), hdr, 200<<20)
			if err != nil {
				errs = append(errs, p.vendor+":"+p.product+": "+err.Error())
				recs = nil
				break
			}
			page, next, err := ParseNVD(raw, p.vendor, p.product)
			if err != nil {
				errs = append(errs, err.Error())
				recs = nil
				break
			}
			recs = append(recs, page...)
			start = next
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			case <-time.After(pause):
			}
		}
		if recs == nil {
			continue
		}
		if err := s.storeCPE(ctx, p.vendor, p.product, recs); err != nil {
			return total, err
		}
		total += len(recs)
	}
	if len(errs) > 0 {
		return total, fmt.Errorf("%d Produkt(e) nicht geladen: %s", len(errs), strings.Join(errs, "; "))
	}
	return total, nil
}

func (s *Service) storeCPE(ctx context.Context, vendor, product string, recs []*Record) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := upsertVulns(ctx, tx, recs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM vuln_cpe WHERE vendor=$1 AND product=$2", vendor, product); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, r := range recs {
			for _, c := range r.CPEs {
				batch.Queue(`INSERT INTO vuln_cpe (vuln_id, vendor, product, version, start_incl, start_excl, end_incl, end_excl) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
					r.ID, vendor, product, c.Version, c.StartIncl, c.StartExcl, c.EndIncl, c.EndExcl)
			}
		}
		return tx.SendBatch(ctx, batch).Close()
	})
}
