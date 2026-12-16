package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// maxBodyBytes begrenzt JSON-Anfragen (Datei-Uploads bekommen eigene Wege).
const maxBodyBytes = 1 << 20

// apiError ist das einheitliche Fehlerformat der API.
type apiError struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"requestId"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	var e apiError
	e.Error.Code, e.Error.Message, e.Error.RequestID = code, msg, RequestID(r.Context())
	writeJSON(w, status, e)
}

// readJSON liest genau ein JSON-Objekt, lehnt unbekannte Felder und
// übergroße Bodies ab.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeError(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type muss application/json sein")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "Anfrage zu groß")
		} else {
			writeError(w, r, http.StatusBadRequest, "bad_request", "ungültiges JSON")
		}
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "bad_request", "genau ein JSON-Objekt erwartet")
		return false
	}
	return true
}
