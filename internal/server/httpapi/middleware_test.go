package httpapi

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	proxy := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	cases := []struct {
		name, remote, xff, want string
	}{
		{"direkt ohne Proxy", "192.168.1.5:5000", "", "192.168.1.5"},
		{"gefälschtes XFF von Nicht-Proxy wird ignoriert", "192.168.1.5:5000", "1.2.3.4", "192.168.1.5"},
		{"XFF vom Proxy wird übernommen", "10.0.0.1:443", "192.168.1.7", "192.168.1.7"},
		{"vorgeschaltete Fälschung, rechter Eintrag zählt", "10.0.0.1:443", "6.6.6.6, 192.168.1.7", "192.168.1.7"},
		{"kaputtes XFF -> Proxy-Adresse", "10.0.0.1:443", "unsinn", "10.0.0.1"},
		{"IPv4-in-IPv6", "[::ffff:192.168.1.9]:1", "", "192.168.1.9"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := clientIP(r, proxy); got != c.want {
			t.Errorf("%s: %s, erwartet %s", c.name, got, c.want)
		}
	}
}
