//go:build !windows

package brand

import _ "embed"

// Icon ist das Programmsymbol (256 px).
//
//go:embed icon.png
var Icon []byte
