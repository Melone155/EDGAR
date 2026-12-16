// Package version enthält Build-Informationen, gesetzt per -ldflags:
//
//	-X github.com/Melone155/EDGAR/internal/version.Version=1.2.3 -X github.com/Melone155/EDGAR/internal/version.Commit=abc123
package version

var (
	Version = "0.0.0-dev"
	Commit  = "unbekannt"
)
