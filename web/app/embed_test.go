package app

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogo(t *testing.T) {
	if _, err := fs.Stat(files, "dist/logo.svg"); err != nil {
		t.Skip("Weboberfläche nicht gebaut")
	}
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logo.svg", nil))
	if ct := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || !strings.HasPrefix(ct, "image/svg+xml") {
		t.Fatalf("%d %s", rec.Code, ct)
	}
}
