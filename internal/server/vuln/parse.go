package vuln

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Record ist eine Schwachstelle in einheitlicher Form (aus einem der Feeds).
type Record struct {
	ID        string
	Aliases   []string
	Summary   string
	Severity  string // critical | high | medium | low | unknown
	CVSS      *float64
	Published *time.Time
	Modified  *time.Time
	URL       string
	Pkgs      []PkgRange
	KBs       []string
	Builds    []WinBuild
	CPEs      []CPERange
}

// WinBuild: Windows-Build, ab dem die Schwachstelle behoben ist (Build.FixedRev).
type WinBuild struct {
	Build, FixedRev int
	Server          bool
	KB              string
	hotpatch        bool // KB ist nur ein Hotpatch (kein normales Update bekannt)
}

type PkgRange struct{ Ecosystem, Package, Introduced, Fixed string }

type CPERange struct{ Vendor, Product, Version, StartIncl, StartExcl, EndIncl, EndExcl string }

var (
	cveRE       = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	ubuntuVerRE = regexp.MustCompile(`^\d\d\.\d\d$`)
)

// primaryID: CVE-Nummer, falls vorhanden (DEBIAN-CVE-…, UBUNTU-CVE-… und
// Aliasse werden so zu einem Eintrag zusammengeführt), sonst die Advisory-ID.
func primaryID(id string, aliases []string) string {
	if m := cveRE.FindString(id); m != "" {
		return m
	}
	for _, a := range aliases {
		if m := cveRE.FindString(a); m != "" {
			return m
		}
	}
	return id
}

func severityFromScore(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "unknown"
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "negligible":
		return "low"
	}
	return "unknown"
}

// CVSS3Base berechnet die Basispunktzahl aus einem CVSS-3.x-Vektor.
func CVSS3Base(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/")[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	changed := m["S"] == "C"
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	if changed && m["PR"] == "L" {
		pr = 0.68
	} else if changed && m["PR"] == "H" {
		pr = 0.5
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, i, a := cia[m["C"]], cia[m["I"]], cia[m["A"]]
	if av == 0 || ac == 0 || ui == 0 || pr == 0 {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	var base float64
	if changed {
		base = math.Min(1.08*(impact+expl), 10)
	} else {
		base = math.Min(impact+expl, 10)
	}
	return roundUp(base), true
}

// roundUp: CVSS-Aufrundung auf eine Nachkommastelle.
func roundUp(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

func parseTime(s string) *time.Time {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04:05.000"} {
		if t, err := time.Parse(f, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// ---- OSV (Debian, Ubuntu) ------------------------------------------------------------

type osvEntry struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	} `json:"affected"`
}

// normEcosystem: "Debian:12" bleibt, "Ubuntu:22.04:LTS" -> "Ubuntu:22.04";
// andere (z. B. "Ubuntu:Pro:…") werden nicht verwendet.
func normEcosystem(e string) string {
	parts := strings.Split(e, ":")
	switch {
	case len(parts) >= 2 && parts[0] == "Debian" && parts[1] != "":
		return "Debian:" + parts[1]
	case len(parts) >= 2 && parts[0] == "Ubuntu" && ubuntuVerRE.MatchString(parts[1]):
		return "Ubuntu:" + parts[1]
	}
	return ""
}

// ParseOSV liest einen OSV-Eintrag.
func ParseOSV(raw []byte) (*Record, error) {
	var e osvEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	aliases := append(append([]string{}, e.Aliases...), e.Upstream...)
	r := &Record{ID: primaryID(e.ID, aliases), Severity: "unknown", Published: parseTime(e.Published), Modified: parseTime(e.Modified)}
	for _, a := range append([]string{e.ID}, aliases...) {
		if a != r.ID {
			r.Aliases = append(r.Aliases, a)
		}
	}
	r.Summary = e.Summary
	if r.Summary == "" {
		r.Summary = firstLine(e.Details, 300)
	}
	for _, s := range e.Severity {
		switch s.Type {
		case "CVSS_V3":
			if sc, ok := CVSS3Base(s.Score); ok && (r.CVSS == nil || sc > *r.CVSS) {
				v := sc
				r.CVSS = &v
				r.Severity = severityFromScore(sc)
			}
		case "Ubuntu":
			if r.CVSS == nil {
				r.Severity = normSeverity(s.Score)
			}
		}
	}
	if strings.HasPrefix(r.ID, "CVE-") {
		r.URL = "https://nvd.nist.gov/vuln/detail/" + r.ID
	}
	for _, a := range e.Affected {
		eco := normEcosystem(a.Package.Ecosystem)
		if eco == "" || a.Package.Name == "" {
			continue
		}
		if r.Severity == "unknown" { // Ubuntu: Priorität je Paket
			if p, ok := a.EcosystemSpecific["ubuntu_priority"].(string); ok {
				r.Severity = normSeverity(p)
			}
		}
		for _, rg := range a.Ranges {
			if rg.Type != "ECOSYSTEM" {
				continue
			}
			intro := ""
			open := false
			for _, ev := range rg.Events {
				if v, ok := ev["introduced"]; ok {
					intro, open = v, true
				}
				if v, ok := ev["fixed"]; ok && open {
					r.Pkgs = append(r.Pkgs, PkgRange{Ecosystem: eco, Package: a.Package.Name, Introduced: intro, Fixed: v})
					open = false
				}
			}
			if open {
				r.Pkgs = append(r.Pkgs, PkgRange{Ecosystem: eco, Package: a.Package.Name, Introduced: intro})
			}
		}
	}
	return r, nil
}

// ParseOSVZip liest ein OSV-Archiv (all.zip) und ruft fn je Eintrag mit
// Debian-/Ubuntu-Paketen auf.
func ParseOSVZip(ra io.ReaderAt, size int64, fn func(*Record) error) (int, error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return 0, fmt.Errorf("OSV-Archiv: %w", err)
	}
	n := 0
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 8<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return n, err
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if err != nil {
			return n, err
		}
		r, err := ParseOSV(raw)
		if err != nil || len(r.Pkgs) == 0 {
			continue
		}
		if err := fn(r); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = s[:max] + " …"
	}
	return s
}

// ---- MSRC (CVRF, Windows) ----------------------------------------------------------

type msrcIndex struct {
	Value []struct {
		ID                 string `json:"ID"`
		CvrfURL            string `json:"CvrfUrl"`
		CurrentReleaseDate string `json:"CurrentReleaseDate"`
	} `json:"value"`
}

type msrcDoc struct {
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		CVE   string `json:"CVE"`
		Title struct {
			Value string `json:"Value"`
		} `json:"Title"`
		Threats []struct {
			Type        int `json:"Type"`
			Description struct {
				Value string `json:"Value"`
			} `json:"Description"`
		} `json:"Threats"`
		CVSSScoreSets []struct {
			BaseScore float64 `json:"BaseScore"`
		} `json:"CVSSScoreSets"`
		Remediations []struct {
			Type        int `json:"Type"`
			Description struct {
				Value string `json:"Value"`
			} `json:"Description"`
			ProductID  []string `json:"ProductID"`
			SubType    string   `json:"SubType"`
			FixedBuild string   `json:"FixedBuild"`
		} `json:"Remediations"`
		RevisionHistory []struct {
			Date string `json:"Date"`
		} `json:"RevisionHistory"`
	} `json:"Vulnerability"`
}

var (
	kbNumRE    = regexp.MustCompile(`^\d{6,8}$`)
	winBuildRE = regexp.MustCompile(`^\d{1,2}\.\d\.(\d{4,5})\.(\d{1,6})$`)
)

// addBuild merkt sich je Windows-Build die kleinste Revision mit Fix. Hotpatches tragen
// eine eigene, niedrigere Revision; angezeigt wird das normale kumulative Update.
func (r *Record) addBuild(b WinBuild) {
	for i := range r.Builds {
		o := &r.Builds[i]
		if o.Build != b.Build || o.Server != b.Server {
			continue
		}
		if o.hotpatch && !b.hotpatch || o.hotpatch == b.hotpatch && b.FixedRev < o.FixedRev {
			o.KB, o.hotpatch = b.KB, b.hotpatch
		}
		o.FixedRev = min(o.FixedRev, b.FixedRev)
		return
	}
	r.Builds = append(r.Builds, b)
}

// ParseMSRC liest ein monatliches CVRF-Dokument: CVE -> KBs, Schweregrad, CVSS.
func ParseMSRC(raw []byte) ([]*Record, error) {
	var d msrcDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("MSRC-Dokument: %w", err)
	}
	products := map[string]string{}
	for _, p := range d.ProductTree.FullProductName {
		products[p.ProductID] = p.Value
	}
	var out []*Record
	for _, v := range d.Vulnerability {
		if !cveRE.MatchString(v.CVE) {
			continue
		}
		r := &Record{ID: cveRE.FindString(v.CVE), Summary: v.Title.Value, Severity: "unknown", URL: "https://msrc.microsoft.com/update-guide/vulnerability/" + v.CVE}
		rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
		for _, th := range v.Threats {
			if th.Type == 3 { // Schweregrad
				if s := normSeverity(th.Description.Value); rank[s] > rank[r.Severity] {
					r.Severity = s
				}
			}
		}
		for _, cs := range v.CVSSScoreSets {
			if cs.BaseScore > 0 && (r.CVSS == nil || cs.BaseScore > *r.CVSS) {
				s := cs.BaseScore
				r.CVSS = &s
			}
		}
		if r.Severity == "unknown" && r.CVSS != nil {
			r.Severity = severityFromScore(*r.CVSS)
		}
		seen := map[string]bool{}
		for _, rem := range v.Remediations {
			kb := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(rem.Description.Value)), "KB")
			if rem.Type == 2 && kbNumRE.MatchString(kb) && !seen[kb] {
				seen[kb] = true
				r.KBs = append(r.KBs, "KB"+kb)
			}
			m := winBuildRE.FindStringSubmatch(rem.FixedBuild)
			if rem.Type != 2 || m == nil || !kbNumRE.MatchString(kb) || rem.SubType == "ServicingStackUpdate" {
				continue
			}
			build, _ := strconv.Atoi(m[1])
			rev, _ := strconv.Atoi(m[2])
			for _, id := range rem.ProductID {
				if name := products[id]; strings.HasPrefix(name, "Windows Server") || strings.HasPrefix(name, "Windows 1") {
					r.addBuild(WinBuild{Build: build, FixedRev: rev, Server: strings.HasPrefix(name, "Windows Server"), KB: "KB" + kb, hotpatch: rem.SubType == "SecurityHotpatchUpdate"})
				}
			}
		}
		if len(v.RevisionHistory) > 0 {
			r.Published = parseTime(v.RevisionHistory[0].Date)
			r.Modified = parseTime(v.RevisionHistory[len(v.RevisionHistory)-1].Date)
		}
		if len(r.KBs) > 0 {
			out = append(out, r)
		}
	}
	return out, nil
}

// ---- NVD (Drittsoftware über CPE) ----------------------------------------------------

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				CVSSData struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssData"`
				BaseSeverity string `json:"baseSeverity"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable bool   `json:"vulnerable"`
						Criteria   string `json:"criteria"`
						StartIncl  string `json:"versionStartIncluding"`
						StartExcl  string `json:"versionStartExcluding"`
						EndIncl    string `json:"versionEndIncluding"`
						EndExcl    string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// cpeUnescape: "notepad\+\+" -> "notepad++" für den Vergleich.
func cpeUnescape(s string) string { return strings.ReplaceAll(s, `\`, "") }

// ParseNVD liest eine Seite der NVD-API und behält nur Bereiche für vendor:product.
func ParseNVD(raw []byte, vendor, product string) ([]*Record, int, error) {
	var d nvdResponse
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, 0, fmt.Errorf("NVD-Antwort: %w", err)
	}
	var out []*Record
	for _, v := range d.Vulnerabilities {
		c := v.CVE
		r := &Record{ID: c.ID, Severity: "unknown", Published: parseTime(c.Published), Modified: parseTime(c.LastModified), URL: "https://nvd.nist.gov/vuln/detail/" + c.ID}
		for _, desc := range c.Descriptions {
			if desc.Lang == "en" {
				r.Summary = firstLine(desc.Value, 300)
			}
		}
		for _, key := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"} {
			if ms := c.Metrics[key]; len(ms) > 0 && ms[0].CVSSData.BaseScore > 0 {
				s := ms[0].CVSSData.BaseScore
				r.CVSS = &s
				r.Severity = severityFromScore(s)
				break
			}
		}
		for _, cfg := range c.Configurations {
			for _, n := range cfg.Nodes {
				for _, m := range n.CPEMatch {
					f := strings.Split(m.Criteria, ":")
					// cpe:2.3:a:vendor:product:version:...
					if !m.Vulnerable || len(f) < 6 || f[2] != "a" || cpeUnescape(f[3]) != cpeUnescape(vendor) || cpeUnescape(f[4]) != cpeUnescape(product) {
						continue
					}
					cr := CPERange{Vendor: vendor, Product: product, StartIncl: m.StartIncl, StartExcl: m.StartExcl, EndIncl: m.EndIncl, EndExcl: m.EndExcl}
					if f[5] != "*" && f[5] != "-" {
						cr.Version = cpeUnescape(f[5])
					}
					if cr.Version == "" && cr.StartIncl == "" && cr.StartExcl == "" && cr.EndIncl == "" && cr.EndExcl == "" {
						continue // "alle Versionen" ist zu ungenau
					}
					r.CPEs = append(r.CPEs, cr)
				}
			}
		}
		if len(r.CPEs) > 0 {
			out = append(out, r)
		}
	}
	next := d.StartIndex + d.ResultsPerPage
	if next >= d.TotalResults || d.ResultsPerPage == 0 {
		next = -1
	}
	return out, next, nil
}

// InCPERange prüft eine installierte Version gegen einen CPE-Bereich.
func InCPERange(v string, r CPERange) bool {
	if r.Version != "" {
		return CompareGeneric(v, r.Version) == 0
	}
	if r.StartIncl != "" && CompareGeneric(v, r.StartIncl) < 0 {
		return false
	}
	if r.StartExcl != "" && CompareGeneric(v, r.StartExcl) <= 0 {
		return false
	}
	if r.EndIncl != "" && CompareGeneric(v, r.EndIncl) > 0 {
		return false
	}
	if r.EndExcl != "" && CompareGeneric(v, r.EndExcl) >= 0 {
		return false
	}
	return true
}

// InDebRange prüft eine installierte Quellpaket-Version gegen [introduced, fixed).
func InDebRange(v string, r PkgRange) bool {
	if r.Introduced != "" && r.Introduced != "0" && CompareDeb(v, r.Introduced) < 0 {
		return false
	}
	return r.Fixed == "" || CompareDeb(v, r.Fixed) < 0
}
