package patch

import (
	"bytes"
	"encoding/json"
)

// jsonError prüft, ob die Ausgabe ein JSON-Objekt mit Feld "error" ist.
func jsonError(out []byte, v any) bool {
	out = bytes.TrimSpace(bytes.TrimPrefix(out, []byte("\xef\xbb\xbf")))
	return len(out) > 0 && out[0] == '{' && json.Unmarshal(out, v) == nil
}
