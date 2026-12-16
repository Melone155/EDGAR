// Package brand enthält das EDGAR-Logo als Programmsymbol (erzeugt von generate.py).
package brand

import _ "embed"

// MenuBar ist die Vorlage für die Menüleiste von macOS.
//
//go:embed menubar.png
var MenuBar []byte
