package agentproto

// Update-Management (Betriebssystem-Updates, nicht Agent-Updates).
// Der Agent sucht Updates mit den Mitteln des Systems (Windows Update Agent,
// apt), meldet sie und installiert nur, was der Server für den Ring des
// Geräts freigegeben hat.

const (
	PathUpdatesScan   = "/agent/v1/updates/scan"   // POST UpdateScan
	PathUpdatesPolicy = "/agent/v1/updates/policy" // GET -> UpdatePolicy (?known=<version> -> 304)
	PathUpdatesResult = "/agent/v1/updates/result" // POST PatchResults

	// TypeUpdatePolicyChanged: Freigaben, Ring oder Einstellungen haben sich geändert.
	TypeUpdatePolicyChanged = "updates.policy"
	// TypeUpdatesScanRequest: Server bittet um sofortige Update-Suche.
	TypeUpdatesScanRequest = "updates.scan"
)

// Klassifizierungen (einheitlich für Windows und Linux).
const (
	ClassSecurity   = "Security"
	ClassCritical   = "Critical"
	ClassDefinition = "Definition"
	ClassDriver     = "Driver"
	ClassFeature    = "Feature"
	ClassUpdate     = "Update"
	ClassUpgrade    = "Upgrade"
)

type UpdateInfo struct {
	ID             string `json:"id"` // windows:<UpdateID> | linux:<paket>=<version>
	Title          string `json:"title"`
	KB             string `json:"kb,omitempty"`
	Classification string `json:"classification"`
	Severity       string `json:"severity,omitempty"`
	SizeBytes      int64  `json:"sizeBytes,omitempty"`
	ReleasedAt     string `json:"releasedAt,omitempty"` // RFC 3339
}

// UpdateScan: Ergebnis einer Suche (alle fehlenden Updates).
type UpdateScan struct {
	ScannedAt     string       `json:"scannedAt"`
	Source        string       `json:"source"`
	RebootPending bool         `json:"rebootPending"`
	Error         string       `json:"error,omitempty"`
	Missing       []UpdateInfo `json:"missing"`
}

type MaintenanceWindow struct {
	Days  []int  `json:"days"`  // 1=Montag … 7=Sonntag; leer = kein automatisches Installieren
	Start string `json:"start"` // "HH:MM" Ortszeit des Geräts
	Hours int    `json:"hours"`
}

// UpdatePolicy gilt für ein Gerät (abhängig von seinem Ring).
type UpdatePolicy struct {
	Version        string            `json:"version"`
	Ring           string            `json:"ring"`
	Approved       []string          `json:"approved"` // Update-IDs
	Window         MaintenanceWindow `json:"window"`
	Reboot         string            `json:"reboot"` // none | auto
	RebootDelayMin int               `json:"rebootDelayMin"`
	// Windows: Plattform steuert Windows Update (automatische Installation aus);
	// WSUS optional als Quelle.
	ControlWindowsUpdate bool   `json:"controlWindowsUpdate"`
	WSUSServer           string `json:"wsusServer,omitempty"`
	// Linux: optionaler apt-Proxy (z. B. apt-cacher-ng)
	AptProxy string `json:"aptProxy,omitempty"`
}

type PatchResult struct {
	ID             string `json:"id"`
	Result         string `json:"result"` // installed | failed
	Message        string `json:"message,omitempty"`
	RebootRequired bool   `json:"rebootRequired,omitempty"`
}

type PatchResults struct {
	Results       []PatchResult `json:"results"`
	RebootPending bool          `json:"rebootPending"`
}
