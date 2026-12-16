// Package inventory erfasst Hardware und Software des Geräts.
//
// Das Ergebnis ist edgarübergreifend gleich aufgebaut; nicht
// verfügbare Bereiche bleiben leer. Teilfehler (z. B. fehlende Rechte für
// TPM-Abfragen) brechen das Inventar nicht ab, sondern stehen in Errors.
package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// SchemaVersion des Inventars; Server und Oberfläche richten sich danach.
const SchemaVersion = 1

type Inventory struct {
	Schema    int       `json:"schema"`
	Collected time.Time `json:"collected"`
	Computer  Computer  `json:"computer"`
	OS        OS        `json:"os"`
	CPUs      []CPU     `json:"cpus"`
	Memory    []Memory  `json:"memory"`
	Disks     []Disk    `json:"disks"`
	Volumes   []Volume  `json:"volumes"`
	Network   []NIC     `json:"network"`
	GPUs      []GPU     `json:"gpus"`
	Monitors  []Monitor `json:"monitors"`
	TPM       *TPM      `json:"tpm,omitempty"`
	Software  []App     `json:"software"`
	Hotfixes  []Hotfix  `json:"hotfixes"`
	Services  []Service `json:"services"`
	Errors    []string  `json:"errors,omitempty"`
}

type Computer struct {
	Hostname       string `json:"hostname"`
	Domain         string `json:"domain"`
	PartOfDomain   bool   `json:"partOfDomain"`
	Manufacturer   string `json:"manufacturer"`
	Model          string `json:"model"`
	SerialNumber   string `json:"serialNumber"`
	UUID           string `json:"uuid"`
	BIOSVendor     string `json:"biosVendor"`
	BIOSVersion    string `json:"biosVersion"`
	BIOSDate       string `json:"biosDate"`
	Mainboard      string `json:"mainboard"`
	TotalMemoryMB  uint64 `json:"totalMemoryMb"`
	LoggedOnUser   string `json:"loggedOnUser"`
	Virtualization string `json:"virtualization"` // leer = physisch / unbekannt
	TimeZone       string `json:"timeZone"`
}

type OS struct {
	Name           string     `json:"name"`
	Version        string     `json:"version"`
	Build          string     `json:"build"`
	DisplayVersion string     `json:"displayVersion"` // z. B. 24H2
	Architecture   string     `json:"architecture"`
	InstallDate    *time.Time `json:"installDate,omitempty"`
	LastBoot       *time.Time `json:"lastBoot,omitempty"`
}

type CPU struct {
	Name         string `json:"name"`
	Cores        uint32 `json:"cores"`
	LogicalCores uint32 `json:"logicalCores"`
	MaxMHz       uint32 `json:"maxMhz"`
}

type Memory struct {
	Slot         string `json:"slot"`
	CapacityMB   uint64 `json:"capacityMb"`
	SpeedMHz     uint32 `json:"speedMhz"`
	Manufacturer string `json:"manufacturer"`
	PartNumber   string `json:"partNumber"`
}

type Disk struct {
	Model     string `json:"model"`
	SizeGB    uint64 `json:"sizeGb"`
	Interface string `json:"interface"`
	Serial    string `json:"serial"`
	MediaType string `json:"mediaType"`
}

type Volume struct {
	Mount      string `json:"mount"`
	Label      string `json:"label"`
	FileSystem string `json:"fileSystem"`
	SizeGB     uint64 `json:"sizeGb"`
	FreeGB     uint64 `json:"freeGb"`
}

type NIC struct {
	Description string   `json:"description"`
	MAC         string   `json:"mac"`
	IPs         []string `json:"ips"`
	Gateways    []string `json:"gateways"`
	DNS         []string `json:"dns"`
	DHCP        bool     `json:"dhcp"`
}

type GPU struct {
	Name          string `json:"name"`
	DriverVersion string `json:"driverVersion"`
	MemoryMB      uint64 `json:"memoryMb"`
}

type Monitor struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
}

type TPM struct {
	Present     bool   `json:"present"`
	Enabled     bool   `json:"enabled"`
	Activated   bool   `json:"activated"`
	SpecVersion string `json:"specVersion"`
}

type App struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"installDate,omitempty"`
	Source      string `json:"source"` // msi | registry | user:<SID>
	ProductCode string `json:"productCode,omitempty"`
	// Linux: Quellpaket (Debian/Ubuntu führen Schwachstellen je Quellpaket)
	SrcName    string `json:"srcName,omitempty"`
	SrcVersion string `json:"srcVersion,omitempty"`
}

type Hotfix struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	InstalledOn string `json:"installedOn"`
}

type Service struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	StartMode   string `json:"startMode"`
	Account     string `json:"account"`
}

// Collect erfasst das Inventar und liefert es als JSON.
func Collect(ctx context.Context) (json.RawMessage, error) {
	inv := &Inventory{Schema: SchemaVersion, Collected: time.Now().UTC()}
	collect(ctx, inv)
	return json.Marshal(inv)
}

// virtualization erkennt gängige Hypervisoren an Hersteller/Modell.
func virtualization(manufacturer, model string) string {
	m := manufacturer + " " + model
	for _, c := range []struct{ needle, name string }{
		{"VMware", "VMware"}, {"Virtual Machine", "Hyper-V"}, {"VirtualBox", "VirtualBox"},
		{"innotek", "VirtualBox"}, {"QEMU", "QEMU/KVM"}, {"KVM", "QEMU/KVM"}, {"Xen", "Xen"},
		{"Parallels", "Parallels"}, {"Amazon EC2", "AWS"}, {"Google Compute", "GCP"},
	} {
		if containsFold(m, c.needle) {
			return c.name
		}
	}
	return ""
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}
