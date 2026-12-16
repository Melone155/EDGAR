package main

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/Melone155/EDGAR/internal/server/config"
)

// Der angepasste HTTP-Client (Proxy) darf die HTTPS-Pflicht nicht verlieren.
func TestVulnFeedsRefuseHTTPRedirect(t *testing.T) {
	s := newVuln(&config.Config{DataDir: t.TempDir()}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.HTTP.CheckRedirect == nil || s.HTTP.Timeout == 0 {
		t.Fatal("Umleitungsprüfung oder Zeitlimit fehlt")
	}
	for url, ok := range map[string]bool{"http://example.com/": false, "https://example.com/": true} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.HTTP.CheckRedirect(req, nil); (err == nil) != ok {
			t.Errorf("%s: %v", url, err)
		}
	}
}
