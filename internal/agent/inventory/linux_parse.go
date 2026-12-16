package inventory

// Auswertung der Linux-Quellen (/etc/os-release, /proc, dpkg, systemctl,
// dmidecode). Plattformunabhängig, damit sie überall getestet werden kann.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
)

// ParseOSRelease liest /etc/os-release (KEY=wert, Werte ggf. in Anführungszeichen).
func ParseOSRelease(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[k] = strings.ReplaceAll(v, `\"`, `"`)
	}
	return out
}

// parseCPUInfo liest /proc/cpuinfo: je physischem Prozessor Modell, Kerne, Threads.
func parseCPUInfo(s string) []CPU {
	type cpu struct {
		name    string
		cores   uint32
		threads uint32
		mhz     float64
	}
	byID := map[string]*cpu{}
	var order []string
	cur := map[string]string{}
	boardModel := "" // ARM: "Model" steht in einem eigenen Block am Ende
	flush := func() {
		if len(cur) == 0 {
			return
		}
		if _, ok := cur["processor"]; !ok {
			if m := cur["Model"]; m != "" {
				boardModel = m
			}
			cur = map[string]string{}
			return
		}
		id := cur["physical id"]
		c := byID[id]
		if c == nil {
			c = &cpu{}
			byID[id] = c
			order = append(order, id)
		}
		c.threads++
		if n := cur["model name"]; n != "" {
			c.name = n
		} else if n := cur["Model"]; n != "" && c.name == "" { // ARM
			c.name = n
		}
		if v, err := strconv.ParseUint(cur["cpu cores"], 10, 32); err == nil {
			c.cores = uint32(v)
		}
		if v, err := strconv.ParseFloat(cur["cpu MHz"], 64); err == nil && v > c.mhz {
			c.mhz = v
		}
		cur = map[string]string{}
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	flush()
	out := []CPU{}
	for _, id := range order {
		c := byID[id]
		if c.cores == 0 {
			c.cores = c.threads
		}
		if c.name == "" {
			c.name = boardModel
		}
		out = append(out, CPU{Name: c.name, Cores: c.cores, LogicalCores: c.threads, MaxMHz: uint32(c.mhz)})
	}
	return out
}

// parseMemTotalMB liest MemTotal aus /proc/meminfo.
func parseMemTotalMB(s string) uint64 {
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			return kb / 1024
		}
	}
	return 0
}

// DpkgFormat ist das Ausgabeformat für "dpkg-query -W -f".
const DpkgFormat = `${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\t${source:Package}\t${source:Version}\n`

// parseDpkg liest installierte Pakete (Status "ii").
func parseDpkg(s string) []App {
	out := []App{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 4 || !strings.HasPrefix(strings.TrimSpace(f[0]), "ii") {
			continue
		}
		pub := f[3]
		if i := strings.Index(pub, " <"); i > 0 { // "Name <mail>" -> Name
			pub = pub[:i]
		}
		a := App{Name: f[1], Version: f[2], Publisher: pub, Source: "dpkg"}
		if len(f) >= 6 {
			a.SrcName, a.SrcVersion = f[4], strings.TrimSpace(f[5])
		}
		out = append(out, a)
	}
	return out
}

// parseSystemd verbindet "systemctl list-units" (Zustand) und
// "systemctl list-unit-files" (Starttyp) zu Diensten.
func parseSystemd(units, files string) []Service {
	start := map[string]string{}
	for _, line := range strings.Split(files, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.HasSuffix(f[0], ".service") {
			start[f[0]] = f[1]
		}
	}
	mode := func(s string) string {
		switch s {
		case "enabled", "enabled-runtime", "static", "generated", "indirect", "alias":
			if s == "enabled" || s == "enabled-runtime" {
				return "Auto"
			}
			return "Manual"
		case "disabled":
			return "Manual"
		case "masked", "masked-runtime":
			return "Disabled"
		}
		return s
	}
	seen := map[string]bool{}
	out := []Service{}
	for _, line := range strings.Split(units, "\n") {
		f := strings.Fields(strings.TrimLeft(line, "●* "))
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		state := "Stopped"
		if f[3] == "running" {
			state = "Running"
		} else if f[2] == "failed" {
			state = "Failed"
		}
		out = append(out, Service{Name: f[0], DisplayName: strings.Join(f[4:], " "), State: state, StartMode: mode(start[f[0]])})
	}
	// Dienste ohne geladene Unit (deaktiviert, nie gestartet)
	for name, s := range start {
		if !seen[name] && !strings.Contains(name, "@") {
			out = append(out, Service{Name: name, State: "Stopped", StartMode: mode(s)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// parseDefaultGateways liest /proc/net/route: Schnittstelle -> Standard-Gateways.
func parseDefaultGateways(s string) map[string][]string {
	out := map[string][]string{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[1] != "00000000" || f[0] == "Iface" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, binary.BigEndian.Uint32(b))
		out[f[0]] = append(out[f[0]], ip.String())
	}
	return out
}

// parseResolvConf liest die DNS-Server.
func parseResolvConf(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// realFS: Dateisysteme, die als Laufwerk zählen.
var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "vfat": true, "exfat": true,
	"ntfs": true, "ntfs3": true, "zfs": true, "f2fs": true, "jfs": true, "reiserfs": true}

type mount struct{ dev, path, fs string }

// parseMounts liest /proc/mounts (nur echte Dateisysteme, jedes Gerät einmal).
func parseMounts(s string) []mount {
	seen := map[string]bool{}
	var out []mount
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		path := strings.ReplaceAll(f[1], `\040`, " ")
		out = append(out, mount{dev: f[0], path: path, fs: f[2]})
	}
	return out
}

// parseDmidecodeMemory liest "dmidecode -t 17" (Speicherriegel).
func parseDmidecodeMemory(s string) []Memory {
	out := []Memory{}
	for _, block := range strings.Split(s, "\n\n") {
		if !strings.Contains(block, "Memory Device") {
			continue
		}
		kv := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				kv[k] = strings.TrimSpace(v)
			}
		}
		size := kv["Size"]
		if size == "" || strings.HasPrefix(size, "No Module") || strings.HasPrefix(size, "Not") {
			continue
		}
		var mb uint64
		if f := strings.Fields(size); len(f) == 2 {
			n, _ := strconv.ParseUint(f[0], 10, 64)
			switch f[1] {
			case "MB":
				mb = n
			case "GB":
				mb = n * 1024
			case "TB":
				mb = n * 1024 * 1024
			}
		}
		var speed uint32
		if f := strings.Fields(kv["Speed"]); len(f) >= 1 {
			v, _ := strconv.ParseUint(f[0], 10, 32)
			speed = uint32(v)
		}
		clean := func(s string) string {
			if s == "Unknown" || s == "Not Specified" || strings.HasPrefix(s, "NO DIMM") {
				return ""
			}
			return s
		}
		out = append(out, Memory{Slot: kv["Locator"], CapacityMB: mb, SpeedMHz: speed, Manufacturer: clean(kv["Manufacturer"]), PartNumber: clean(kv["Part Number"])})
	}
	return out
}

// parseLspciGPUs liest "lspci -mm" (Grafikkarten).
func parseLspciGPUs(s string) []GPU {
	out := []GPU{}
	for _, line := range strings.Split(s, "\n") {
		f := splitQuoted(line) // Klasse, Hersteller, Gerät, ...
		if len(f) < 3 {
			continue
		}
		if c := strings.ToLower(f[0]); strings.Contains(c, "vga") || strings.Contains(c, "3d") || strings.Contains(c, "display") {
			out = append(out, GPU{Name: strings.TrimSpace(f[1] + " " + f[2])})
		}
	}
	return out
}

// splitQuoted trennt "a" "b c" "d" in Felder (Format von lspci -mm).
func splitQuoted(s string) []string {
	var out []string
	for {
		i := strings.IndexByte(s, '"')
		if i < 0 {
			return out
		}
		j := strings.IndexByte(s[i+1:], '"')
		if j < 0 {
			return out
		}
		out = append(out, s[i+1:i+1+j])
		s = s[i+2+j:]
	}
}
