package httpapi

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestOpenAPIMatchesRoutes: docs/openapi.yaml beschreibt genau die
// registrierten Routen (keine fehlende, keine veraltete).
func TestOpenAPIMatchesRoutes(t *testing.T) {
	f, err := os.Open("../../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pathRE := regexp.MustCompile(`^  (/api/\S+):\s*$`)
	methodRE := regexp.MustCompile(`^    (get|post|put|delete|patch):\s*$`)
	documented := map[string]bool{}
	inPaths, cur := false, ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "paths:" {
			inPaths = true
			continue
		}
		if !inPaths {
			continue
		}
		if m := pathRE.FindStringSubmatch(line); m != nil {
			cur = m[1]
			continue
		}
		if m := methodRE.FindStringSubmatch(line); m != nil && cur != "" {
			key := strings.ToUpper(m[1]) + " " + cur
			if documented[key] {
				t.Errorf("doppelt dokumentiert: %s", key)
			}
			documented[key] = true
		}
	}
	registered := map[string]bool{}
	for _, r := range apiRoutes(t) {
		key := r.Method + " " + r.Path
		registered[key] = true
		if !documented[key] {
			t.Errorf("Route fehlt in docs/openapi.yaml: %s", key)
		}
	}
	for key := range documented {
		if !registered[key] {
			t.Errorf("docs/openapi.yaml beschreibt eine Route, die es nicht gibt: %s", key)
		}
	}
}
