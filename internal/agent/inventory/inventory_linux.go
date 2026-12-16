//go:build linux

package inventory

import (
	"context"
	"fmt"
	"net"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// collect erfasst das Inventar unter Linux (Debian/Ubuntu). Fehlende
// Werkzeuge oder Rechte führen zu Einträgen in Errors, nicht zum Abbruch.
func collect(ctx context.Context, inv *Inventory) {
	note := func(area string, err error) {
		if err != nil {
			inv.Errors = append(inv.Errors, area+": "+err.Error())
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return strings.TrimSpace(string(b))
	}
	run := func(name string, args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd := osexec.CommandContext(cctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		return string(out), err
	}
	dmi := func(f string) string { return cleanDMI(read("/sys/class/dmi/id/" + f)) }

	// Rechner
	c := &inv.Computer
	c.Hostname, _ = os.Hostname()
	if h, d, ok := strings.Cut(c.Hostname, "."); ok {
		c.Hostname, c.Domain, c.PartOfDomain = h, d, true
	}
	if realm := read("/etc/krb5.conf"); c.Domain == "" && strings.Contains(realm, "default_realm") {
		for _, l := range strings.Split(realm, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "default_realm" {
				c.Domain, c.PartOfDomain = strings.ToLower(strings.TrimSpace(v)), true
			}
		}
	}
	c.Manufacturer, c.Model, c.SerialNumber, c.UUID = dmi("sys_vendor"), dmi("product_name"), dmi("product_serial"), dmi("product_uuid")
	c.BIOSVendor, c.BIOSVersion, c.BIOSDate, c.Mainboard = dmi("bios_vendor"), dmi("bios_version"), dmi("bios_date"), strings.TrimSpace(dmi("board_vendor")+" "+dmi("board_name"))
	c.Virtualization = virtualization(c.Manufacturer, c.Model)
	if out, err := run("systemd-detect-virt"); err == nil && c.Virtualization == "" {
		if v := strings.TrimSpace(out); v != "" && v != "none" {
			c.Virtualization = v
		}
	}
	c.TotalMemoryMB = parseMemTotalMB(read("/proc/meminfo"))
	c.LoggedOnUser = loggedOnUser(run)
	if tz := read("/etc/timezone"); tz != "" {
		c.TimeZone = tz
	} else if l, err := os.Readlink("/etc/localtime"); err == nil {
		c.TimeZone = strings.TrimPrefix(l, "/usr/share/zoneinfo/")
	}

	// Betriebssystem
	rel := ParseOSRelease(read("/etc/os-release"))
	inv.OS.Name = rel["PRETTY_NAME"]
	if inv.OS.Name == "" {
		inv.OS.Name = "Linux"
	}
	inv.OS.Version = rel["VERSION_ID"]
	inv.OS.DisplayVersion = rel["VERSION_CODENAME"]
	inv.OS.Build = read("/proc/sys/kernel/osrelease")
	inv.OS.Architecture = runtime.GOARCH
	if f := strings.Fields(read("/proc/uptime")); len(f) > 0 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
			t := time.Now().Add(-time.Duration(sec * float64(time.Second))).UTC().Truncate(time.Second)
			inv.OS.LastBoot = &t
		}
	}
	if fi, err := os.Stat("/etc/machine-id"); err == nil { // entsteht bei der Installation
		t := fi.ModTime().UTC()
		inv.OS.InstallDate = &t
	}

	// Hardware
	inv.CPUs = parseCPUInfo(read("/proc/cpuinfo"))
	if mhz := read("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"); mhz != "" && len(inv.CPUs) > 0 {
		if v, err := strconv.ParseUint(mhz, 10, 32); err == nil {
			for i := range inv.CPUs {
				inv.CPUs[i].MaxMHz = uint32(v / 1000)
			}
		}
	}
	if out, err := run("dmidecode", "-t", "17"); err == nil {
		inv.Memory = parseDmidecodeMemory(out)
	}
	inv.Disks = disks(read)
	inv.Volumes = volumes(read("/proc/mounts"))
	if out, err := run("lspci", "-mm"); err == nil {
		inv.GPUs = parseLspciGPUs(out)
	}
	if _, err := os.Stat("/sys/class/tpm/tpm0"); err == nil {
		v := read("/sys/class/tpm/tpm0/tpm_version_major")
		if v != "" {
			v += ".0"
		}
		inv.TPM = &TPM{Present: true, Enabled: true, Activated: true, SpecVersion: v}
	} else {
		inv.TPM = &TPM{Present: false}
	}

	// Netzwerk
	inv.Network = network(read)

	// Software und Dienste
	if out, err := run("dpkg-query", "-W", "-f", DpkgFormat); err == nil {
		inv.Software = parseDpkg(out)
	} else {
		note("Software (dpkg-query)", err)
	}
	units, err1 := run("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager")
	files, err2 := run("systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager")
	if err1 == nil && err2 == nil {
		inv.Services = parseSystemd(units, files)
	} else {
		note("Dienste (systemctl)", fmt.Errorf("%v %v", err1, err2))
	}
}

// loggedOnUser: Benutzer der aktiven grafischen bzw. Konsolen-Sitzung.
func loggedOnUser(run func(string, ...string) (string, error)) string {
	if out, err := run("loginctl", "list-sessions", "--no-legend"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 3 {
				continue
			}
			props, err := run("loginctl", "show-session", f[0], "-p", "Active", "-p", "Class", "-p", "Name")
			if err == nil && strings.Contains(props, "Active=yes") && strings.Contains(props, "Class=user") {
				for _, p := range strings.Split(props, "\n") {
					if n, ok := strings.CutPrefix(p, "Name="); ok {
						return n
					}
				}
			}
		}
	}
	if out, err := run("who"); err == nil {
		if f := strings.Fields(out); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

func disks(read func(string) string) []Disk {
	out := []Disk{}
	entries, _ := os.ReadDir("/sys/block")
	for _, e := range entries {
		n := e.Name()
		if skipBlock(n) {
			continue
		}
		base := filepath.Join("/sys/block", n)
		sectors, _ := strconv.ParseUint(read(base+"/size"), 10, 64)
		if sectors == 0 {
			continue
		}
		out = append(out, diskFrom(n, sectors, read(base+"/device/model"), read(base+"/device/serial"), read(base+"/queue/rotational")))
	}
	return out
}

func volumes(mounts string) []Volume {
	out := []Volume{}
	for _, m := range parseMounts(mounts) {
		var st unix.Statfs_t
		if unix.Statfs(m.path, &st) != nil {
			continue
		}
		size := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		out = append(out, Volume{Mount: m.path, Label: filepath.Base(m.dev), FileSystem: m.fs, SizeGB: size / 1e9, FreeGB: free / 1e9})
	}
	return out
}

func network(read func(string) string) []NIC {
	gws := parseDefaultGateways(read("/proc/net/route"))
	resolv := read("/run/systemd/resolve/resolv.conf") // echte Server statt 127.0.0.53
	if resolv == "" {
		resolv = read("/etc/resolv.conf")
	}
	dns := parseResolvConf(resolv)
	ifs, _ := net.Interfaces()
	out := []NIC{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) == 0 || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "veth") || strings.HasPrefix(i.Name, "br-") {
			continue
		}
		n := NIC{Description: i.Name, MAC: strings.ToUpper(i.HardwareAddr.String()), Gateways: gws[i.Name], DNS: dns}
		if addrs, err := i.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
					n.IPs = append(n.IPs, ipn.IP.String())
				}
			}
		}
		// DHCP: Lease von NetworkManager, dhclient oder systemd-networkd vorhanden
		for _, pat := range []string{"/var/lib/NetworkManager/*" + i.Name + "*.lease", "/var/lib/dhcp/*" + i.Name + "*.lease*", "/run/systemd/netif/leases/*"} {
			if m, _ := filepath.Glob(pat); len(m) > 0 {
				n.DHCP = true
			}
		}
		if model := read("/sys/class/net/" + i.Name + "/device/uevent"); model != "" {
			for _, l := range strings.Split(model, "\n") {
				if d, ok := strings.CutPrefix(l, "DRIVER="); ok {
					n.Description = i.Name + " (" + d + ")"
				}
			}
		}
		out = append(out, n)
	}
	return out
}
