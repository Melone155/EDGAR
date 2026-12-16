//go:build windows

package inventory

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"
)

// WMI-Abbildungen: Feldnamen = WMI-Eigenschaften. Zeiger = darf NULL sein.
type win32ComputerSystem struct {
	Name, Domain, Manufacturer, Model string
	PartOfDomain                      bool
	TotalPhysicalMemory               uint64
	UserName                          *string
}
type win32ComputerSystemProduct struct{ IdentifyingNumber, UUID string }
type win32BIOS struct {
	Manufacturer, SMBIOSBIOSVersion, SerialNumber string
	ReleaseDate                                   *time.Time
}
type win32BaseBoard struct{ Manufacturer, Product string }
type win32OperatingSystem struct {
	Caption, Version, BuildNumber, OSArchitecture string
	InstallDate, LastBootUpTime                   *time.Time
}
type win32Processor struct {
	Name                                                    string
	NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed uint32
}
type win32PhysicalMemory struct {
	BankLabel, DeviceLocator, Manufacturer, PartNumber *string
	Capacity                                           uint64
	Speed                                              *uint32
}
type win32DiskDrive struct {
	Model, InterfaceType    string
	SerialNumber, MediaType *string
	Size                    *uint64
}
type win32LogicalDisk struct {
	DeviceID               string
	VolumeName, FileSystem *string
	Size, FreeSpace        *uint64
}
type win32NetworkAdapterConfiguration struct {
	Description                                       string
	MACAddress                                        *string
	IPAddress, DefaultIPGateway, DNSServerSearchOrder []string
	DHCPEnabled                                       bool
}
type win32VideoController struct {
	Name          string
	DriverVersion *string
	AdapterRAM    *uint32
}

// WMI liefert uint16-Felder über COM als 32-Bit-Werte mit Vorzeichen (VT_I4).
type wmiMonitorID struct {
	ManufacturerName, UserFriendlyName, SerialNumberID []int32
}
type win32Tpm struct {
	IsEnabled_InitialValue, IsActivated_InitialValue bool
	SpecVersion                                      string
}
type win32QuickFixEngineering struct {
	HotFixID, Description string
	InstalledOn           *string
}
type win32Service struct {
	Name, DisplayName, State, StartMode string
	StartName                           *string
}
type win32TimeZone struct{ Caption string }

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// safeWMI wandelt eine Panic der WMI-Bibliothek (unerwarteter Datentyp) in einen
// Fehler um: Ein einzelner Inventarbereich darf den Agenten nicht beenden.
func safeWMI(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("WMI-Abfrage: %v", r)
		}
	}()
	return f()
}

func queryNS(query string, dst any, ns string) error {
	return safeWMI(func() error { return wmi.QueryNamespace(query, dst, ns) })
}

func collect(ctx context.Context, inv *Inventory) {
	fail := func(area string, err error) {
		inv.Errors = append(inv.Errors, fmt.Sprintf("%s: %v", area, err))
	}
	q := func(area, query string, dst any, ns ...string) bool {
		if ctx.Err() != nil {
			return false
		}
		var err error
		if len(ns) > 0 {
			err = queryNS(query, dst, ns[0])
		} else {
			err = safeWMI(func() error { return wmi.Query(query, dst) })
		}
		if err != nil {
			fail(area, err)
			return false
		}
		return true
	}

	c := &inv.Computer
	c.Hostname, _ = os.Hostname()

	var cs []win32ComputerSystem
	if q("computer", "SELECT Name, Domain, Manufacturer, Model, PartOfDomain, TotalPhysicalMemory, UserName FROM Win32_ComputerSystem", &cs) && len(cs) > 0 {
		c.Domain, c.PartOfDomain = cs[0].Domain, cs[0].PartOfDomain
		c.Manufacturer, c.Model = strings.TrimSpace(cs[0].Manufacturer), strings.TrimSpace(cs[0].Model)
		c.TotalMemoryMB = cs[0].TotalPhysicalMemory / (1 << 20)
		c.LoggedOnUser = str(cs[0].UserName)
	}
	var prod []win32ComputerSystemProduct
	if q("computer", "SELECT IdentifyingNumber, UUID FROM Win32_ComputerSystemProduct", &prod) && len(prod) > 0 {
		c.SerialNumber, c.UUID = strings.TrimSpace(prod[0].IdentifyingNumber), prod[0].UUID
	}
	var bios []win32BIOS
	if q("bios", "SELECT Manufacturer, SMBIOSBIOSVersion, SerialNumber, ReleaseDate FROM Win32_BIOS", &bios) && len(bios) > 0 {
		c.BIOSVendor, c.BIOSVersion = bios[0].Manufacturer, bios[0].SMBIOSBIOSVersion
		if bios[0].ReleaseDate != nil {
			c.BIOSDate = bios[0].ReleaseDate.Format("2006-01-02")
		}
		if c.SerialNumber == "" {
			c.SerialNumber = strings.TrimSpace(bios[0].SerialNumber)
		}
	}
	var bb []win32BaseBoard
	if q("mainboard", "SELECT Manufacturer, Product FROM Win32_BaseBoard", &bb) && len(bb) > 0 {
		c.Mainboard = strings.TrimSpace(bb[0].Manufacturer + " " + bb[0].Product)
	}
	c.Virtualization = virtualization(c.Manufacturer, c.Model)
	var tz []win32TimeZone
	if q("zeitzone", "SELECT Caption FROM Win32_TimeZone", &tz) && len(tz) > 0 {
		c.TimeZone = tz[0].Caption
	}

	var osInfo []win32OperatingSystem
	if q("os", "SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime FROM Win32_OperatingSystem", &osInfo) && len(osInfo) > 0 {
		o := osInfo[0]
		inv.OS = OS{Name: strings.TrimSpace(o.Caption), Version: o.Version, Build: o.BuildNumber, Architecture: o.OSArchitecture, InstallDate: o.InstallDate, LastBoot: o.LastBootUpTime}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		inv.OS.DisplayVersion, _, _ = k.GetStringValue("DisplayVersion")
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil && inv.OS.Build != "" {
			inv.OS.Build = fmt.Sprintf("%s.%d", inv.OS.Build, ubr)
		}
		k.Close()
	}

	var cpus []win32Processor
	if q("cpu", "SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor", &cpus) {
		for _, p := range cpus {
			inv.CPUs = append(inv.CPUs, CPU{Name: strings.TrimSpace(p.Name), Cores: p.NumberOfCores, LogicalCores: p.NumberOfLogicalProcessors, MaxMHz: p.MaxClockSpeed})
		}
	}
	var mem []win32PhysicalMemory
	if q("arbeitsspeicher", "SELECT BankLabel, DeviceLocator, Manufacturer, PartNumber, Capacity, Speed FROM Win32_PhysicalMemory", &mem) {
		for _, m := range mem {
			slot := strings.TrimSpace(str(m.DeviceLocator) + " " + str(m.BankLabel))
			var speed uint32
			if m.Speed != nil {
				speed = *m.Speed
			}
			inv.Memory = append(inv.Memory, Memory{Slot: slot, CapacityMB: m.Capacity / (1 << 20), SpeedMHz: speed, Manufacturer: str(m.Manufacturer), PartNumber: str(m.PartNumber)})
		}
	}
	var disks []win32DiskDrive
	if q("festplatten", "SELECT Model, InterfaceType, SerialNumber, MediaType, Size FROM Win32_DiskDrive", &disks) {
		for _, d := range disks {
			var size uint64
			if d.Size != nil {
				size = *d.Size / 1e9
			}
			inv.Disks = append(inv.Disks, Disk{Model: strings.TrimSpace(d.Model), SizeGB: size, Interface: d.InterfaceType, Serial: str(d.SerialNumber), MediaType: str(d.MediaType)})
		}
	}
	var vols []win32LogicalDisk
	if q("laufwerke", "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3", &vols) {
		for _, v := range vols {
			var size, free uint64
			if v.Size != nil {
				size = *v.Size / 1e9
			}
			if v.FreeSpace != nil {
				free = *v.FreeSpace / 1e9
			}
			inv.Volumes = append(inv.Volumes, Volume{Mount: v.DeviceID, Label: str(v.VolumeName), FileSystem: str(v.FileSystem), SizeGB: size, FreeGB: free})
		}
	}
	var nics []win32NetworkAdapterConfiguration
	if q("netzwerk", "SELECT Description, MACAddress, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE", &nics) {
		for _, n := range nics {
			inv.Network = append(inv.Network, NIC{Description: n.Description, MAC: str(n.MACAddress), IPs: n.IPAddress, Gateways: n.DefaultIPGateway, DNS: n.DNSServerSearchOrder, DHCP: n.DHCPEnabled})
		}
	}
	var gpus []win32VideoController
	if q("grafik", "SELECT Name, DriverVersion, AdapterRAM FROM Win32_VideoController", &gpus) {
		for _, g := range gpus {
			var mb uint64
			if g.AdapterRAM != nil {
				mb = uint64(*g.AdapterRAM) / (1 << 20)
			}
			inv.GPUs = append(inv.GPUs, GPU{Name: g.Name, DriverVersion: str(g.DriverVersion), MemoryMB: mb})
		}
	}
	// Monitore: auf Servern/VMs oft leer; Fehler hier nicht melden.
	var mons []wmiMonitorID
	if err := queryNS("SELECT ManufacturerName, UserFriendlyName, SerialNumberID FROM WmiMonitorID", &mons, `root\wmi`); err == nil {
		for _, m := range mons {
			inv.Monitors = append(inv.Monitors, Monitor{Manufacturer: u16(m.ManufacturerName), Model: u16(m.UserFriendlyName), Serial: u16(m.SerialNumberID)})
		}
	}
	var tpm []win32Tpm
	if err := queryNS("SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion FROM Win32_Tpm", &tpm, `root\cimv2\Security\MicrosoftTpm`); err != nil {
		fail("tpm", err) // ohne Administratorrechte nicht lesbar; als SYSTEM ok
	} else if len(tpm) > 0 {
		inv.TPM = &TPM{Present: true, Enabled: tpm[0].IsEnabled_InitialValue, Activated: tpm[0].IsActivated_InitialValue, SpecVersion: tpm[0].SpecVersion}
	} else {
		inv.TPM = &TPM{Present: false}
	}
	var hf []win32QuickFixEngineering
	if q("hotfixes", "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering", &hf) {
		for _, h := range hf {
			inv.Hotfixes = append(inv.Hotfixes, Hotfix{ID: h.HotFixID, Description: h.Description, InstalledOn: str(h.InstalledOn)})
		}
	}
	var svcs []win32Service
	if q("dienste", "SELECT Name, DisplayName, State, StartMode, StartName FROM Win32_Service", &svcs) {
		for _, s := range svcs {
			inv.Services = append(inv.Services, Service{Name: s.Name, DisplayName: s.DisplayName, State: s.State, StartMode: s.StartMode, Account: str(s.StartName)})
		}
		sort.Slice(inv.Services, func(i, j int) bool { return inv.Services[i].Name < inv.Services[j].Name })
	}

	inv.Software = installedSoftware(fail)
}

func u16(a []int32) string {
	b := make([]rune, 0, len(a))
	for _, c := range a {
		if c == 0 {
			break
		}
		b = append(b, rune(c))
	}
	return strings.TrimSpace(string(b))
}

// installedSoftware liest die Uninstall-Schlüssel (64-/32-Bit, Maschine
// und angemeldete Benutzer). Systemkomponenten und Updates werden
// ausgelassen, wie es auch die Windows-Systemsteuerung tut.
func installedSoftware(fail func(string, error)) []App {
	const sub = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	seen := map[string]bool{}
	var apps []App
	read := func(root registry.Key, path, source string) {
		k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			return
		}
		defer k.Close()
		names, err := k.ReadSubKeyNames(-1)
		if err != nil {
			fail("software", err)
			return
		}
		for _, n := range names {
			ak, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := ak.GetStringValue("DisplayName")
			sysComp, _, _ := ak.GetIntegerValue("SystemComponent")
			parent, _, _ := ak.GetStringValue("ParentKeyName")
			relType, _, _ := ak.GetStringValue("ReleaseType")
			if name = strings.TrimSpace(name); name == "" || sysComp == 1 || parent != "" || relType == "Update" || relType == "Security Update" || relType == "Hotfix" {
				ak.Close()
				continue
			}
			ver, _, _ := ak.GetStringValue("DisplayVersion")
			pub, _, _ := ak.GetStringValue("Publisher")
			date, _, _ := ak.GetStringValue("InstallDate")
			wi, _, _ := ak.GetIntegerValue("WindowsInstaller")
			ak.Close()
			key := strings.ToLower(name + "|" + ver)
			if seen[key] {
				continue
			}
			seen[key] = true
			a := App{Name: name, Version: strings.TrimSpace(ver), Publisher: strings.TrimSpace(pub), InstallDate: date, Source: source}
			if wi == 1 && strings.HasPrefix(n, "{") {
				a.Source, a.ProductCode = "msi", n
			}
			apps = append(apps, a)
		}
	}
	read(registry.LOCAL_MACHINE, sub, "registry")
	read(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "registry")
	// Benutzerinstallationen (nur geladene Profile = angemeldete Benutzer)
	if users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := users.ReadSubKeyNames(-1)
		users.Close()
		for _, sid := range sids {
			if strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasSuffix(sid, "_Classes") {
				read(registry.USERS, sid+`\`+sub, "user:"+sid)
			}
		}
	}
	sort.Slice(apps, func(i, j int) bool { return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name) })
	return apps
}
