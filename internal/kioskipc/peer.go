package kioskipc

import "fmt"

// Peer beschreibt die Gegenseite einer lokalen Verbindung, so wie das
// Betriebssystem sie meldet (nicht wie die Gegenseite sie behauptet).
type Peer struct {
	PID       int
	User      string // Windows: SID, Unix: UID
	UserName  string // Windows: DOMÄNE\Benutzer, Unix: Benutzername (für Protokoll/Audit)
	Session   int    // Windows: Sitzungs-ID (Konsole/RDP), Unix: -1
	ImagePath string // Pfad der ausführbaren Datei, falls ermittelbar
}

func (p Peer) String() string {
	return fmt.Sprintf("pid=%d user=%s (%s) session=%d image=%q", p.PID, p.User, p.UserName, p.Session, p.ImagePath)
}

// DialOptions steuert die Prüfung des Servers beim Verbindungsaufbau.
type DialOptions struct {
	// Address überschreibt Pipe-Name bzw. Socket-Pfad (nur für Entwicklung/Tests).
	Address string
	// AllowUnprivilegedServer erlaubt einen Agenten, der NICHT als
	// SYSTEM/root läuft. Nur für den Entwicklungsbetrieb mit dem Simulator!
	AllowUnprivilegedServer bool
}

// ListenOptions steuert den Server-Endpunkt.
type ListenOptions struct {
	Address string
}
