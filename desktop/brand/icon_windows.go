package brand

import _ "embed"

// Icon enthält alle Größen; Windows wählt die passende.
//
//go:embed icon.ico
var Icon []byte
