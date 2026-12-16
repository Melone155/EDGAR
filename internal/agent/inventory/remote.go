package inventory

// Inventar ohne Agent: Der Server führt RemoteScript per SSH auf einem
// Debian/Ubuntu-System aus und wertet die Ausgabe mit FromLinuxSections aus.
// Die Auswertung nutzt dieselben Parser wie der Linux-Agent.

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// SectionMarker trennt die Abschnitte der Ausgabe von RemoteScript.
const SectionMarker = "@@@EDGAR@@@ "

// RemoteScript ist ein POSIX-sh-Skript (über stdin an "sh -s"). ROOTMODE
// legt fest, ob Abfragen mit Root-Rechten möglich sind: root (angemeldet als
// root), sudo (sudo -n) oder none (nur Benutzerrechte).
const RemoteScript = `LC_ALL=C; export LC_ALL
asroot() { case "$ROOTMODE" in root) "$@";; sudo) sudo -n "$@";; *) return 1;; esac; }
s() { printf '\n` + SectionMarker + `%s\n' "$1"; }
r() { [ -r "$1" ] && cat "$1" 2>/dev/null; }
rr() { r "$1" || asroot cat "$1" 2>/dev/null; }
s hostname; hostname -f 2>/dev/null || hostname
s osrelease; r /etc/os-release
s kernel; uname -r
s arch; uname -m
s uptime; r /proc/uptime
s machineid; stat -c %Y /etc/machine-id 2>/dev/null
s meminfo; r /proc/meminfo
s cpuinfo; r /proc/cpuinfo
s cpufreq; r /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq
s dmi; for f in sys_vendor product_name product_serial product_uuid bios_vendor bios_version bios_date board_vendor board_name; do printf '%s=%s\n' "$f" "$(rr /sys/class/dmi/id/$f | head -n 1)"; done
s virt; systemd-detect-virt 2>/dev/null
s timezone; r /etc/timezone
s localtime; readlink /etc/localtime 2>/dev/null
s tzoffset; date +%z
s krb5; r /etc/krb5.conf
s dmidecode; asroot dmidecode -t 17 2>/dev/null
s lspci; lspci -mm 2>/dev/null
s tpm; if [ -e /sys/class/tpm/tpm0 ]; then echo present; r /sys/class/tpm/tpm0/tpm_version_major; fi
s blocks; for d in /sys/block/*; do [ -e "$d" ] || continue; printf '%s\t%s\t%s\t%s\t%s\n' "${d##*/}" "$(r $d/size)" "$(r $d/device/model)" "$(r $d/device/serial)" "$(r $d/queue/rotational)"; done
s mounts; r /proc/mounts
s df; df -P -k 2>/dev/null
s route; r /proc/net/route
s resolv; r /run/systemd/resolve/resolv.conf || r /etc/resolv.conf
s links; for d in /sys/class/net/*; do [ -e "$d" ] || continue; printf '%s\t%s\t%s\t%s\n' "${d##*/}" "$(r $d/address)" "$(r $d/type)" "$(grep -s '^DRIVER=' $d/device/uevent | cut -d= -f2)"; done
s addrs; ip -o addr show 2>/dev/null
s leases; ls -1 /var/lib/NetworkManager/*.lease /var/lib/dhcp/*.lease* /run/systemd/netif/leases/* 2>/dev/null
s dpkg; dpkg-query -W -f '` + DpkgFormat + `' 2>/dev/null
s units; systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null
s unitfiles; systemctl list-unit-files --type=service --no-legend --plain --no-pager 2>/dev/null
s sessions; loginctl list-sessions --no-legend 2>/dev/null | while read id rest; do loginctl show-session "$id" -p Active -p Class -p Name 2>/dev/null; echo; done
s who; who 2>/dev/null
s end
`

// SplitSections zerlegt die Ausgabe von RemoteScript in Abschnitte.
func SplitSections(out string) map[string]string {
	sec := map[string]string{}
	parts := strings.Split(out, "\n"+SectionMarker)
	for _, p := range parts[1:] {
		name, body, _ := strings.Cut(p, "\n")
		sec[strings.TrimSpace(name)] = strings.TrimRight(body, "\n")
	}
	return sec
}

// cleanDMI verwirft Platzhalter der Hersteller.
func cleanDMI(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "to be filled by o.e.m.", "default string", "not specified", "system serial number", "none":
		return ""
	}
	return v
}

// GoArch übersetzt "uname -m" in die Schreibweise von Go (amd64, arm64 …).
func GoArch(machine string) string {
	switch m := strings.TrimSpace(machine); m {
	case "x86_64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "i386", "i486", "i586", "i686":
		return "386"
	case "armv7l", "armv6l":
		return "arm"
	default:
		return m
	}
}

// ParseTZOffset liest "date +%z" (z. B. +0100) in Minuten.
func ParseTZOffset(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 5 || (s[0] != '+' && s[0] != '-') {
		return 0, false
	}
	h, err1 := strconv.Atoi(s[1:3])
	m, err2 := strconv.Atoi(s[3:5])
	if err1 != nil || err2 != nil || h > 14 || m > 59 {
		return 0, false
	}
	min := h*60 + m
	if s[0] == '-' {
		min = -min
	}
	return min, true
}

// FromLinuxSections baut das Inventar aus den Abschnitten von RemoteScript.
func FromLinuxSections(sec map[string]string, collected time.Time) *Inventory {
	inv := &Inventory{Schema: SchemaVersion, Collected: collected.UTC()}
	if _, ok := sec["end"]; !ok {
		inv.Errors = append(inv.Errors, "Ausgabe unvollständig (Skript nicht bis zum Ende gelaufen)")
	}
	line := func(k string) string { l, _, _ := strings.Cut(sec[k], "\n"); return strings.TrimSpace(l) }

	c := &inv.Computer
	c.Hostname = line("hostname")
	if h, d, ok := strings.Cut(c.Hostname, "."); ok {
		c.Hostname, c.Domain, c.PartOfDomain = h, d, true
	}
	if c.Domain == "" {
		for _, l := range strings.Split(sec["krb5"], "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "default_realm" {
				c.Domain, c.PartOfDomain = strings.ToLower(strings.TrimSpace(v)), true
			}
		}
	}
	dmi := map[string]string{}
	for _, l := range strings.Split(sec["dmi"], "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			dmi[k] = cleanDMI(v)
		}
	}
	c.Manufacturer, c.Model, c.SerialNumber, c.UUID = dmi["sys_vendor"], dmi["product_name"], dmi["product_serial"], dmi["product_uuid"]
	c.BIOSVendor, c.BIOSVersion, c.BIOSDate = dmi["bios_vendor"], dmi["bios_version"], dmi["bios_date"]
	c.Mainboard = strings.TrimSpace(dmi["board_vendor"] + " " + dmi["board_name"])
	c.Virtualization = virtualization(c.Manufacturer, c.Model)
	if v := line("virt"); c.Virtualization == "" && v != "" && v != "none" {
		c.Virtualization = v
	}
	c.TotalMemoryMB = parseMemTotalMB(sec["meminfo"])
	c.LoggedOnUser = loggedOnFromSections(sec["sessions"], sec["who"])
	if tz := line("timezone"); tz != "" {
		c.TimeZone = tz
	} else if l := line("localtime"); l != "" {
		c.TimeZone = strings.TrimPrefix(strings.TrimPrefix(l, "/usr/share/zoneinfo/"), "../usr/share/zoneinfo/")
	}

	rel := ParseOSRelease(sec["osrelease"])
	inv.OS.Name = rel["PRETTY_NAME"]
	if inv.OS.Name == "" {
		inv.OS.Name = "Linux"
	}
	inv.OS.Version = rel["VERSION_ID"]
	inv.OS.DisplayVersion = rel["VERSION_CODENAME"]
	inv.OS.Build = line("kernel")
	inv.OS.Architecture = GoArch(line("arch"))
	if f := strings.Fields(sec["uptime"]); len(f) > 0 {
		if s, err := strconv.ParseFloat(f[0], 64); err == nil {
			t := collected.Add(-time.Duration(s * float64(time.Second))).UTC().Truncate(time.Second)
			inv.OS.LastBoot = &t
		}
	}
	if s, err := strconv.ParseInt(line("machineid"), 10, 64); err == nil && s > 0 {
		t := time.Unix(s, 0).UTC()
		inv.OS.InstallDate = &t
	}

	inv.CPUs = parseCPUInfo(sec["cpuinfo"])
	if v, err := strconv.ParseUint(line("cpufreq"), 10, 32); err == nil {
		for i := range inv.CPUs {
			inv.CPUs[i].MaxMHz = uint32(v / 1000)
		}
	}
	inv.Memory = parseDmidecodeMemory(sec["dmidecode"])
	inv.Disks = parseBlockLines(sec["blocks"])
	inv.Volumes = volumesFromDF(sec["mounts"], sec["df"])
	inv.GPUs = parseLspciGPUs(sec["lspci"])
	if strings.HasPrefix(sec["tpm"], "present") {
		v := strings.TrimSpace(strings.TrimPrefix(sec["tpm"], "present"))
		if v != "" {
			v += ".0"
		}
		inv.TPM = &TPM{Present: true, Enabled: true, Activated: true, SpecVersion: v}
	} else {
		inv.TPM = &TPM{Present: false}
	}
	inv.Network = networkFromSections(sec)

	if strings.TrimSpace(sec["dpkg"]) == "" {
		inv.Errors = append(inv.Errors, "Software (dpkg-query): keine Ausgabe")
		inv.Software = []App{}
	} else {
		inv.Software = parseDpkg(sec["dpkg"])
	}
	if strings.TrimSpace(sec["units"]) == "" {
		inv.Errors = append(inv.Errors, "Dienste (systemctl): keine Ausgabe")
		inv.Services = []Service{}
	} else {
		inv.Services = parseSystemd(sec["units"], sec["unitfiles"])
	}
	if inv.Memory == nil {
		inv.Memory = []Memory{}
	}
	inv.Hotfixes, inv.Monitors = []Hotfix{}, []Monitor{}
	return inv
}

// loggedOnFromSections: aktive Benutzersitzung (loginctl), sonst erster "who"-Eintrag.
func loggedOnFromSections(sessions, who string) string {
	for _, block := range strings.Split(sessions, "\n\n") {
		if strings.Contains(block, "Active=yes") && strings.Contains(block, "Class=user") {
			for _, p := range strings.Split(block, "\n") {
				if n, ok := strings.CutPrefix(strings.TrimSpace(p), "Name="); ok {
					return n
				}
			}
		}
	}
	if f := strings.Fields(who); len(f) > 0 {
		return f[0]
	}
	return ""
}

// skipBlock: keine echten Datenträger.
func skipBlock(n string) bool {
	for _, p := range []string{"loop", "ram", "zram", "dm-", "sr", "md"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// diskFrom baut einen Datenträger aus den Angaben unter /sys/block/<name>.
func diskFrom(name string, sectors uint64, model, serial, rotational string) Disk {
	d := Disk{Model: strings.TrimSpace(model), SizeGB: sectors * 512 / 1e9, Serial: strings.TrimSpace(serial)}
	switch {
	case strings.HasPrefix(name, "nvme"):
		d.Interface, d.MediaType = "NVMe", "SSD"
	case strings.HasPrefix(name, "vd"):
		d.Interface = "virtio"
	case strings.HasPrefix(name, "mmcblk"):
		d.Interface, d.MediaType = "MMC", "SSD"
	default:
		d.Interface = "SATA/SCSI"
	}
	if d.MediaType == "" {
		if strings.TrimSpace(rotational) == "1" {
			d.MediaType = "HDD"
		} else {
			d.MediaType = "SSD"
		}
	}
	return d
}

// parseBlockLines liest "Name\tSektoren\tModell\tSeriennummer\trotational".
func parseBlockLines(s string) []Disk {
	out := []Disk{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 5 || skipBlock(f[0]) {
			continue
		}
		sectors, _ := strconv.ParseUint(strings.TrimSpace(f[1]), 10, 64)
		if sectors == 0 {
			continue
		}
		out = append(out, diskFrom(f[0], sectors, f[2], f[3], f[4]))
	}
	return out
}

// volumesFromDF verbindet /proc/mounts (Dateisystemtyp) mit "df -P -k" (Größe, frei).
func volumesFromDF(mounts, df string) []Volume {
	type space struct{ size, free uint64 }
	byPath := map[string]space{}
	for i, l := range strings.Split(df, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 {
			continue
		}
		size, err1 := strconv.ParseUint(f[1], 10, 64)
		free, err2 := strconv.ParseUint(f[3], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		byPath[strings.Join(f[5:], " ")] = space{size * 1024, free * 1024}
	}
	out := []Volume{}
	for _, m := range parseMounts(mounts) {
		sp, ok := byPath[m.path]
		if !ok {
			continue
		}
		label := m.dev
		if i := strings.LastIndexByte(label, '/'); i >= 0 {
			label = label[i+1:]
		}
		out = append(out, Volume{Mount: m.path, Label: label, FileSystem: m.fs, SizeGB: sp.size / 1e9, FreeGB: sp.free / 1e9})
	}
	return out
}

// networkFromSections: Netzwerkkarten aus /sys/class/net, "ip -o addr",
// /proc/net/route, resolv.conf und DHCP-Leases.
func networkFromSections(sec map[string]string) []NIC {
	gws := parseDefaultGateways(sec["route"])
	dns := parseResolvConf(sec["resolv"])
	ips := map[string][]string{}
	for _, l := range strings.Split(sec["addrs"], "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || (f[2] != "inet" && f[2] != "inet6") {
			continue
		}
		ip, _, err := net.ParseCIDR(f[3])
		if err != nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		ifc := strings.TrimSuffix(f[1], ":")
		if at := strings.IndexByte(ifc, '@'); at > 0 {
			ifc = ifc[:at]
		}
		ips[ifc] = append(ips[ifc], ip.String())
	}
	leases := strings.Split(sec["leases"], "\n")
	out := []NIC{}
	for _, l := range strings.Split(sec["links"], "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 4 {
			continue
		}
		name, mac, typ, drv := f[0], strings.TrimSpace(f[1]), strings.TrimSpace(f[2]), strings.TrimSpace(f[3])
		if typ == "772" || mac == "" || mac == "00:00:00:00:00:00" || strings.HasPrefix(name, "lo") ||
			strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") {
			continue
		}
		n := NIC{Description: name, MAC: strings.ToUpper(mac), IPs: ips[name], Gateways: gws[name], DNS: dns}
		if drv != "" {
			n.Description = name + " (" + drv + ")"
		}
		for _, le := range leases {
			le = strings.TrimSpace(le)
			if le != "" && (strings.Contains(le, name) || strings.HasPrefix(le, "/run/systemd/netif/leases/")) {
				n.DHCP = true
			}
		}
		out = append(out, n)
	}
	return out
}
