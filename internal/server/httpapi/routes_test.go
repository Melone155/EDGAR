package httpapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/agentless"
	"github.com/Melone155/EDGAR/internal/server/devices"
	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/kiosk"
	"github.com/Melone155/EDGAR/internal/server/osd"
	"github.com/Melone155/EDGAR/internal/server/patches"
	"github.com/Melone155/EDGAR/internal/server/releases"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/security"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/server/vuln"
)

// route ist ein registriertes Muster „METHODE /pfad“.
type route struct{ Method, Path string }

// apiRoutes liest alle mux.HandleFunc-Muster unter /api/ aus dem Quelltext
// dieses Pakets. So fällt jede neue Route automatisch unter die Prüfungen
// (Anmeldepflicht, CSRF, OpenAPI-Dokumentation).
func apiRoutes(t *testing.T) []route {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var out []route
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			pat, _ := strconv.Unquote(lit.Value)
			m, p, ok := strings.Cut(pat, " ")
			if ok && strings.HasPrefix(p, "/api/") {
				out = append(out, route{m, p})
			}
			return true
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	if len(out) < 100 {
		t.Fatalf("nur %d Routen gefunden – Auslesen kaputt?", len(out))
	}
	return out
}

// Routen ohne Anmeldung (Anmeldeablauf selbst und öffentliche Angaben).
var publicRoutes = map[string]bool{
	"GET /api/v1/version":                 true,
	"GET /api/v1/setup/status":            true,
	"POST /api/v1/setup":                  true, // nur mit Einrichtungscode, nur solange kein Admin existiert
	"POST /api/v1/auth/login":             true,
	"POST /api/v1/auth/logout":            true, // CSRF-Pflicht, sobald eine Sitzung besteht
	"GET /api/v1/me":                      true, // liefert ohne Sitzung 401
	"GET /api/v1/auth/oidc/providers":     true,
	"GET /api/v1/auth/oidc/{id}/start":    true,
	"GET /api/v1/auth/oidc/{id}/callback": true, // state + PKCE + nonce
	"POST /api/v1/auth/desktop/exchange":  true, // Einmalcode + PKCE
	"POST /api/v1/auth/mfa":               true, // halbe Sitzung (eigene Prüfung)
	"POST /api/v1/auth/totp/begin":        true, // halbe Sitzung
	"POST /api/v1/auth/totp/confirm":      true, // halbe Sitzung
	"GET /api/v1/agent-packages/{name}":   true, // Installationspakete ohne Geheimnisse
}

var paramRE = regexp.MustCompile(`\{[^}]+\}`)

func concrete(p string) string {
	return paramRE.ReplaceAllStringFunc(p, func(s string) string {
		switch s {
		case "{sha}":
			return strings.Repeat("ab", 32)
		case "{action}":
			return "approve"
		}
		return "00000000-0000-4000-8000-000000000001"
	})
}

// TestEveryRouteRequiresAuth: Jede nicht öffentliche API-Route lehnt Anfragen
// ohne Sitzung (401) und ändernde Anfragen ohne CSRF-Token (403) ab. Die
// Prüfung greift, bevor ein Handler läuft (die Dienste sind hier nil).
func TestEveryRouteRequiresAuth(t *testing.T) {
	// Leere Dienste: Routen werden nur registriert, wenn der Dienst gesetzt
	// ist. Aufgerufen werden sie hier nie (die Prüfung greift vorher).
	ts, svc := newTestServerWith(t, func(s *Server) {
		s.Devices, s.Releases, s.Tasks, s.Repo, s.Jobs = &devices.Service{}, &releases.Service{}, &taskstore.Service{}, &repo.Service{}, &jobs.Service{}
		s.Kiosk, s.Patches, s.Vuln, s.Security, s.OSD = &kiosk.Service{}, &patches.Service{}, &vuln.Service{}, &security.Service{}, &osd.Service{}
		s.Agentless = &agentless.Service{}
	})
	routes := apiRoutes(t)
	anon := newClient(t, ts)
	for _, r := range routes {
		key := r.Method + " " + r.Path
		if publicRoutes[key] {
			continue
		}
		st, m := anon.do(r.Method, concrete(r.Path), nil, false)
		if st != http.StatusUnauthorized {
			t.Errorf("%s ohne Anmeldung: %d %v", key, st, m)
		}
	}
	full := newClient(t, ts)
	loginAdmin(t, full, svc)
	// Halbe Sitzung (Passwort ja, zweiter Faktor nein) darf nichts.
	half := newClient(t, ts)
	if st, m := half.do("POST", "/api/v1/auth/login", map[string]string{"username": "anna", "password": testPW}, false); st != 200 || m["state"] != "mfa_required" {
		t.Fatalf("halbe Anmeldung: %d %v", st, m)
	}
	for _, r := range routes {
		key := r.Method + " " + r.Path
		if publicRoutes[key] {
			continue
		}
		if st, _ := half.do(r.Method, concrete(r.Path), nil, true); st != http.StatusUnauthorized {
			t.Errorf("%s mit halber Sitzung: %d", key, st)
		}
	}
	// Voll angemeldet, aber ohne CSRF-Token: ändernde Anfragen werden abgelehnt.
	for _, r := range routes {
		key := r.Method + " " + r.Path
		if publicRoutes[key] || !isUnsafe(r.Method) || strings.HasPrefix(r.Path, "/api/v1/auth/") || r.Path == "/api/v1/setup" {
			continue
		}
		if st, m := full.do(r.Method, concrete(r.Path), nil, false); st != http.StatusForbidden || errCode(m) != "bad_csrf" {
			t.Errorf("%s ohne CSRF-Token: %d %v", key, st, m)
		}
	}
	// Fremde Herkunft wird vor allem anderen abgelehnt.
	evil := newClient(t, ts)
	evil.origin = "https://boese.example"
	for _, r := range routes {
		if !isUnsafe(r.Method) {
			continue
		}
		if st, m := evil.do(r.Method, concrete(r.Path), nil, false); st != http.StatusForbidden || errCode(m) != "bad_origin" {
			t.Errorf("%s %s fremde Herkunft: %d %v", r.Method, r.Path, st, m)
		}
	}
}
