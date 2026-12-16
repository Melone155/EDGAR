// Package app liefert die Weboberfläche (React, gebaut mit "npm run build"
// nach dist/) eingebettet im Server-Programm aus.
package app

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var files embed.FS

// Handler: Dateien unter /assets/ mit langem Cache (Dateinamen enthalten
// eine Prüfsumme), alle anderen Pfade bekommen index.html (Routing im
// Browser).
func Handler() http.Handler {
	dist, err := fs.Sub(files, "dist")
	if err != nil {
		panic(err)
	}
	_, missing := fs.Stat(dist, "index.html")
	assets := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if missing != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("Die Weboberfläche wurde nicht mitgebaut (in web/app: npm ci && npm run build)."))
			return
		}
		p := path.Clean(r.URL.Path)
		if strings.HasPrefix(p, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			assets.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		if p == "/logo.svg" {
			assets.ServeHTTP(w, r)
			return
		}
		http.ServeFileFS(w, r, dist, "index.html")
	})
}
