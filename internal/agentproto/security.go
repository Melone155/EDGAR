package agentproto

// Sicherheitsstatus (Defender, Verschlüsselung) und Hinterlegung der
// BitLocker-Wiederherstellungsschlüssel.
const (
	PathSecurityState  = "/agent/v1/security/state"
	PathSecurityEscrow = "/agent/v1/security/escrow"

	// TypeSecurityRefresh: Server bittet um einen aktuellen Sicherheitsstatus.
	TypeSecurityRefresh = "security.refresh"
)

// SecurityState meldet der Agent nach dem Start, alle 6 Stunden und nach
// jeder Sicherheitsaktion.
type SecurityState struct {
	CollectedAt string      `json:"collectedAt"` // RFC 3339
	Defender    *Defender   `json:"defender,omitempty"`
	Volumes     []EncVolume `json:"volumes"`
	TPM         *TPMState   `json:"tpm,omitempty"`
	Errors      []string    `json:"errors,omitempty"`
}

type Defender struct {
	Enabled          bool         `json:"enabled"`          // Dienst aktiv (AMServiceEnabled)
	Antivirus        bool         `json:"antivirus"`        // AntivirusEnabled
	RealTime         bool         `json:"realTime"`         // Echtzeitschutz
	TamperProtection bool         `json:"tamperProtection"` // Manipulationsschutz
	Mode             string       `json:"mode"`             // Normal | Passive | EDR Block | …
	SignatureVersion string       `json:"signatureVersion"`
	SignatureUpdated string       `json:"signatureUpdated"` // RFC 3339
	EngineVersion    string       `json:"engineVersion"`
	QuickScanAt      string       `json:"quickScanAt"`
	FullScanAt       string       `json:"fullScanAt"`
	Threats          []Threat     `json:"threats"` // erkannte Bedrohungen (letzte 30 Tage)
	Exclusions       Exclusions   `json:"exclusions"`
	Schedule         ScanSchedule `json:"schedule"`
}

type Threat struct {
	Name       string `json:"name"`
	Severity   string `json:"severity"` // Low | Moderate | High | Severe | Unknown
	Resource   string `json:"resource"`
	DetectedAt string `json:"detectedAt"`
	Status     string `json:"status"` // z. B. Quarantined, Removed, Allowed, Active
	Active     bool   `json:"active"` // noch nicht behoben
}

type Exclusions struct {
	Paths      []string `json:"paths"`
	Extensions []string `json:"extensions"`
	Processes  []string `json:"processes"`
}

// ScanSchedule: Day 0 = täglich, 1–7 = So–Sa, 8 = nie; Time "HH:MM"; Type quick|full.
type ScanSchedule struct {
	Day  int    `json:"day"`
	Time string `json:"time"`
	Type string `json:"type"`
}

// EncVolume beschreibt ein verschlüsselbares Laufwerk.
type EncVolume struct {
	Kind       string   `json:"kind"`   // bitlocker | luks | filevault | none
	Mount      string   `json:"mount"`  // C:, /, /home …
	Device     string   `json:"device"` // Linux: /dev/nvme0n1p3
	OSVolume   bool     `json:"osVolume"`
	Encrypted  bool     `json:"encrypted"`  // vollständig verschlüsselt
	Status     string   `json:"status"`     // FullyEncrypted | EncryptionInProgress | FullyDecrypted | DecryptionInProgress | …
	Percent    int      `json:"percent"`    // Verschlüsselungsgrad
	Protection bool     `json:"protection"` // Schutz aktiv (BitLocker: nicht angehalten)
	Method     string   `json:"method"`     // XtsAes256, aes-xts-plain64 …
	Protectors []string `json:"protectors"` // Tpm, TpmPin, RecoveryPassword, Password …
	// RecoveryIDs: IDs der Wiederherstellungskennwort-Schutzvorrichtungen
	// (wie auf dem Wiederherstellungsbildschirm angezeigt, ohne Klammern).
	RecoveryIDs []string `json:"recoveryIds"`
}

type TPMState struct {
	Present bool   `json:"present"`
	Ready   bool   `json:"ready"`
	Version string `json:"version"`
}

// SecurityStateAck: Antwort auf den Status – welche Wiederherstellungs-IDs
// der Server bereits sicher hinterlegt hat. Fehlende hinterlegt der Agent nach.
type SecurityStateAck struct {
	Escrowed []string `json:"escrowed"`
}

// EscrowKey: ein BitLocker-Wiederherstellungskennwort zur Hinterlegung.
type EscrowKey struct {
	Mount            string `json:"mount"`
	ProtectorID      string `json:"protectorId"`      // GUID ohne Klammern
	RecoveryPassword string `json:"recoveryPassword"` // 48 Ziffern in 8 Blöcken
}

// EscrowAck bestätigt, dass der Schlüssel verschlüsselt gespeichert und
// nachgeprüft wurde. Erst danach aktiviert der Agent die Verschlüsselung.
type EscrowAck struct {
	Stored bool   `json:"stored"`
	KeyID  string `json:"keyId"`
}
