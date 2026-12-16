// Package httpapi enthält den HTTP-Server für Weboberfläche und REST-API.
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"
)

type ctxKey int

const (
	ctxRequestID ctxKey = iota
	ctxClientIP
)

// RequestID liefert die ID der aktuellen Anfrage (für Logs und Fehlermeldungen).
func RequestID(ctx context.Context) string { s, _ := ctx.Value(ctxRequestID).(string); return s }

// ClientIP liefert die ermittelte Client-Adresse.
func ClientIP(ctx context.Context) string { s, _ := ctx.Value(ctxClientIP).(string); return s }

// statusRecorder merkt sich den Statuscode für das Zugriffsprotokoll.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }
func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// withBasics: Request-ID, Client-IP, Panic-Schutz, Zugriffsprotokoll.
// Protokolliert werden Methode, Pfad (ohne Query), Status, Dauer, IP;
// keine Header, keine Bodies, keine Query-Strings (können Geheimnisse enthalten).
func withBasics(next http.Handler, trusted []netip.Prefix, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID()
		ip := clientIP(r, trusted)
		ctx := context.WithValue(context.WithValue(r.Context(), ctxRequestID, id), ctxClientIP, ip)
		w.Header().Set("X-Request-Id", id)
		rec := &statusRecorder{ResponseWriter: w}

		defer func() {
			if p := recover(); p != nil {
				log.Error("Panic in Anfrage", "request_id", id, "panic", p, "stack", string(debug.Stack()))
				if rec.status == 0 {
					writeError(rec, r.WithContext(ctx), http.StatusInternalServerError, "internal", "interner Fehler")
				}
			}
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				return // Healthchecks nicht protokollieren
			}
			log.Info("http",
				"request_id", id, "method", r.Method, "path", r.URL.Path,
				"status", rec.status, "bytes", rec.bytes,
				"dauer_ms", time.Since(start).Milliseconds(), "ip", ip)
		}()
		next.ServeHTTP(rec, r.WithContext(ctx))
	})
}

// withSecurityHeaders setzt Schutz-Header für alle Antworten.
func withSecurityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// clientIP glaubt X-Forwarded-For nur, wenn die direkte Gegenstelle ein
// vertrauenswürdiger Proxy ist. Dann wird von rechts nach links der erste
// Eintrag genommen, der selbst kein vertrauenswürdiger Proxy ist.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	remote = remote.Unmap()
	if !isTrusted(remote, trusted) {
		return remote.String()
	}
	xff := r.Header.Values("X-Forwarded-For")
	parts := strings.Split(strings.Join(xff, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !isTrusted(a, trusted) {
			return a.String()
		}
	}
	return remote.String()
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
