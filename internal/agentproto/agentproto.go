// Package agentproto definiert das Protokoll zwischen Agent und Server.
//
// Transport: HTTPS (TLS 1.3) mit Gerätezertifikat (mTLS) auf dem
// Agent-Port. Registrierung und Zertifikatserneuerung sind einfache
// JSON-POSTs, der dauerhafte Kanal ist eine WebSocket-Verbindung mit
// JSON-Nachrichten (Envelope).
package agentproto

import "encoding/json"

// Version des Protokolls; der Server lehnt unbekannte Hauptversionen ab.
const Version = 1

// Pfade auf dem Agent-Port.
const (
	PathEnroll    = "/agent/v1/enroll"
	PathRenew     = "/agent/v1/renew"
	PathConnect   = "/agent/v1/connect"
	PathInventory = "/agent/v1/inventory"
	// PathReleasePrefix + <id> + "/file": Download einer Agent-Version
	PathReleasePrefix = "/agent/v1/releases/"
	// PathFilePrefix + <sha256>: Repository-Datei für einen Auftrag
	PathFilePrefix = "/agent/v1/files/"
)

// EnrollRequest: Registrierung eines neuen Geräts (ohne Client-Zertifikat,
// berechtigt durch ein kurzlebiges Registrierungstoken).
type EnrollRequest struct {
	ProtocolVersion int        `json:"protocolVersion"`
	Token           string     `json:"token"`
	CSR             string     `json:"csr"` // PEM, vom Agent erzeugter Schlüssel
	Device          DeviceInfo `json:"device"`
}

// DeviceInfo sind Grunddaten, die der Agent bei Registrierung und
// Verbindungsaufbau meldet.
type DeviceInfo struct {
	Hostname     string `json:"hostname"`
	OSFamily     string `json:"osFamily"` // windows | linux | darwin
	OSName       string `json:"osName"`
	OSVersion    string `json:"osVersion"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agentVersion"`
	// MachineID: SHA-256 einer stabilen Rechnerkennung (z. B. Windows
	// MachineGuid), um Doppelregistrierungen zu erkennen.
	MachineID string `json:"machineId"`
}

type EnrollResponse struct {
	DeviceID    string `json:"deviceId"`
	Certificate string `json:"certificate"` // PEM
	CA          string `json:"ca"`          // PEM der Geräte-CA
	// JobKey: öffentlicher Schlüssel (Base64), mit dem der Server Aufträge signiert.
	JobKey string `json:"jobKey"`
}

type RenewRequest struct {
	CSR string `json:"csr"`
}

type RenewResponse struct {
	Certificate string `json:"certificate"`
}

// Envelope ist eine Nachricht auf dem WebSocket-Kanal.
type Envelope struct {
	Type string          `json:"type"`
	ID   string          `json:"id,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// Nachrichtentypen.
const (
	// Agent -> Server
	TypeHello        = "hello"         // Data: Hello
	TypeHeartbeat    = "heartbeat"     // Data: Heartbeat
	TypeUpdateResult = "update.result" // Data: UpdateResult
	TypeJobAck       = "job.ack"       // Data: JobAck
	TypeJobStart     = "job.start"     // Data: JobRef
	TypeJobLog       = "job.log"       // Data: JobLog
	TypeJobDone      = "job.done"      // Data: JobDone
	// Server -> Agent
	TypeWelcome          = "welcome"           // Data: Welcome
	TypeInventoryRequest = "inventory.request" // Server bittet um sofortiges Inventar
	TypeError            = "error"             // Data: ErrorData
	TypeUpdateAvailable  = "update.available"  // Data: UpdateOffer
	TypeJobOffer         = "job.offer"         // Data: JobOffer
	TypeJobCancel        = "job.cancel"        // Data: JobRef
	TypeJobDoneAck       = "job.done.ack"      // Data: JobRef (Ergebnis gespeichert, Agent darf Spool löschen)
)

type Hello struct {
	ProtocolVersion int        `json:"protocolVersion"`
	Device          DeviceInfo `json:"device"`
	// CertNotAfter: Ablauf des eigenen Zertifikats (Unix-Sekunden).
	CertNotAfter int64 `json:"certNotAfter"`
}

type Welcome struct {
	ServerTime   int64 `json:"serverTime"`
	HeartbeatSec int   `json:"heartbeatSec"`
	// RenewCert: Server empfiehlt, das Zertifikat jetzt zu erneuern.
	RenewCert bool `json:"renewCert"`
	// JobKey: öffentlicher Auftragsschlüssel (für Agenten, die ihn noch nicht kennen).
	JobKey string `json:"jobKey"`
}

type Heartbeat struct {
	UptimeSec int64 `json:"uptimeSec"`
}

type ErrorData struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// UpdateOffer: neue Agent-Version. Signed wird unverändert vom Server
// weitergegeben; der Agent prüft die Signatur selbst.
type UpdateOffer struct {
	ReleaseID string `json:"releaseId"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	KeyID     string `json:"keyId"`
}

// UpdateResult meldet den Stand eines Updates.
type UpdateResult struct {
	Version string `json:"version"`
	Status  string `json:"status"` // installing | failed | rejected
	Message string `json:"message"`
}

// JobOffer: signierter Auftrag (tasks.Signed).
type JobOffer struct {
	ExecutionID string `json:"executionId"`
	Payload     string `json:"payload"`
	Signature   string `json:"signature"`
}

type JobRef struct {
	ExecutionID string `json:"executionId"`
}

// JobAck: Agent hat den Auftrag angenommen oder abgelehnt.
type JobAck struct {
	ExecutionID string `json:"executionId"`
	Accepted    bool   `json:"accepted"`
	Reason      string `json:"reason,omitempty"`
}

// JobLogEntry ist ein Protokolleintrag einer Ausführung.
type JobLogEntry struct {
	Seq     int             `json:"seq"`
	Time    int64           `json:"ts"` // Unix-Millisekunden
	StepID  string          `json:"stepId,omitempty"`
	Kind    string          `json:"kind"` // step.start | step.end | output | info | error | var
	Status  string          `json:"status,omitempty"`
	Message string          `json:"message,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type JobLog struct {
	ExecutionID string        `json:"executionId"`
	Entries     []JobLogEntry `json:"entries"`
}

// JobDone: Endergebnis. Status: succeeded | failed | canceled
type JobDone struct {
	ExecutionID string `json:"executionId"`
	Status      string `json:"status"`
	Message     string `json:"message"`
	LogCount    int    `json:"logCount"`
}

// Marshal baut einen Envelope.
func Marshal(typ, id string, data any) (Envelope, error) {
	e := Envelope{Type: typ, ID: id}
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return e, err
		}
		e.Data = b
	}
	return e, nil
}
