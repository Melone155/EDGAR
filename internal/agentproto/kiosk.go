package agentproto

// Software-Kiosk: Katalog (Server -> Agent -> Kiosk-App) und Start eines
// Eintrags (Kiosk-App -> Agent -> Server). Die Kiosk-App kennt nur
// Eintrags-IDs; welche Aufgabe mit welchen Parametern läuft, entscheidet
// ausschließlich der Server.

const (
	PathKioskCatalog = "/agent/v1/kiosk/catalog" // GET, mTLS; ?known=<version> -> 304 wenn unverändert
	PathKioskRun     = "/agent/v1/kiosk/run"     // POST KioskRunRequest -> KioskRunResponse

	// TypeKioskChanged: Server teilt mit, dass sich Katalog oder Branding geändert haben.
	TypeKioskChanged = "kiosk.changed"
)

// I18n enthält einen Text je Sprache (EN fällt auf DE zurück, wenn leer).
type I18n struct {
	DE string `json:"de"`
	EN string `json:"en"`
}

type KioskBranding struct {
	Title       I18n   `json:"title"`
	AccentColor string `json:"accentColor"` // #rrggbb
	LogoText    string `json:"logoText"`    // Kürzel, wenn kein Logo hinterlegt ist
	Logo        string `json:"logo"`        // data:image/png|svg+xml;base64,... oder leer
	Support     I18n   `json:"support"`     // z. B. "Bei Problemen: IT-Hotline 1234"
}

type KioskEntry struct {
	ID          string `json:"id"`
	Name        I18n   `json:"name"`
	Description I18n   `json:"description"`
	Icon        string `json:"icon"` // Schlüssel eines eingebauten Symbols oder data:image/...
}

type KioskCategory struct {
	ID      string       `json:"id"`
	Name    I18n         `json:"name"`
	Order   int          `json:"order"`
	Entries []KioskEntry `json:"entries"`
}

// KioskCatalog ist der für ein Gerät gültige Katalog (nach Plattform gefiltert).
type KioskCatalog struct {
	Version    string          `json:"version"` // Prüfsumme des Inhalts
	Branding   KioskBranding   `json:"branding"`
	Categories []KioskCategory `json:"categories"`
}

type KioskRunRequest struct {
	EntryID string `json:"entryId"`
	// User ist der angemeldete Benutzer laut Betriebssystem (vom Agenten
	// ermittelt, nicht von der Kiosk-App behauptet) – nur für Protokoll/Audit.
	User string `json:"user"`
}

type KioskRunResponse struct {
	ExecutionID string `json:"executionId"`
	TaskName    string `json:"taskName"`
}
