package inventory

import "testing"

func TestParseOSRelease(t *testing.T) {
	r := ParseOSRelease(`PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION_CODENAME=noble
# Kommentar
ID=ubuntu`)
	if r["PRETTY_NAME"] != "Ubuntu 24.04.1 LTS" || r["VERSION_ID"] != "24.04" || r["VERSION_CODENAME"] != "noble" || r["ID"] != "ubuntu" {
		t.Fatalf("%v", r)
	}
	d := ParseOSRelease("PRETTY_NAME='Debian GNU/Linux 12 (bookworm)'\nVERSION_ID=\"12\"")
	if d["PRETTY_NAME"] != "Debian GNU/Linux 12 (bookworm)" || d["VERSION_ID"] != "12" {
		t.Fatalf("%v", d)
	}
}

func TestParseCPUInfo(t *testing.T) {
	cpu := `processor	: 0
model name	: Intel(R) Core(TM) i5-10210U CPU @ 1.60GHz
physical id	: 0
cpu cores	: 4
cpu MHz		: 1600.000

processor	: 1
model name	: Intel(R) Core(TM) i5-10210U CPU @ 1.60GHz
physical id	: 0
cpu cores	: 4
cpu MHz		: 2100.512

processor	: 2
model name	: Intel(R) Core(TM) i5-10210U CPU @ 1.60GHz
physical id	: 0
cpu cores	: 4
cpu MHz		: 800.000
`
	c := parseCPUInfo(cpu)
	if len(c) != 1 || c[0].Cores != 4 || c[0].LogicalCores != 3 || c[0].MaxMHz != 2100 || c[0].Name == "" {
		t.Fatalf("%+v", c)
	}
	// ARM (Raspberry Pi): kein "physical id"/"cpu cores"
	arm := "processor\t: 0\nBogoMIPS\t: 108.00\n\nprocessor\t: 1\nBogoMIPS\t: 108.00\n\nModel\t: Raspberry Pi 4 Model B Rev 1.4\n"
	a := parseCPUInfo(arm)
	if len(a) != 1 || a[0].LogicalCores != 2 || a[0].Cores != 2 {
		t.Fatalf("ARM: %+v", a)
	}
}

func TestParseMemDpkgSystemd(t *testing.T) {
	if mb := parseMemTotalMB("MemTotal:       16314648 kB\nMemFree: 1 kB"); mb != 15932 {
		t.Fatalf("MemTotal: %d", mb)
	}
	apps := parseDpkg("ii \tbash\t5.2.21-2ubuntu4\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\tbash\t5.2.21-2ubuntu4\n" +
		"ii \tlibssl3t64\t3.0.13-0ubuntu3.4\tUbuntu Developers <x@y>\topenssl\t3.0.13-0ubuntu3.4\n" +
		"rc \talt-entfernt\t1.0\tX <x@y>\n" +
		"ii \tfirefox\t1:1snap1-0ubuntu5\tUbuntu Mozilla Team <ubuntu-mozillateam@lists.ubuntu.com>\n")
	if len(apps) != 3 || apps[1].SrcName != "openssl" || apps[1].SrcVersion != "3.0.13-0ubuntu3.4" {
		t.Fatalf("Quellpaket: %+v", apps)
	}
	apps = append(apps[:1], apps[2:]...)
	if len(apps) != 2 || apps[0].Name != "bash" || apps[0].Publisher != "Ubuntu Developers" || apps[1].Version != "1:1snap1-0ubuntu5" || apps[0].Source != "dpkg" {
		t.Fatalf("dpkg: %+v", apps)
	}
	units := `cron.service                 loaded    active   running Regular background program processing daemon
● nginx.service              loaded    failed   failed  A high performance web server
ssh.service                  loaded    inactive dead    OpenBSD Secure Shell server
`
	files := "cron.service enabled enabled\nnginx.service enabled enabled\nssh.service disabled enabled\napport.service masked enabled\ngetty@.service enabled enabled\n"
	sv := parseSystemd(units, files)
	m := map[string]Service{}
	for _, s := range sv {
		m[s.Name] = s
	}
	if m["cron.service"].State != "Running" || m["cron.service"].StartMode != "Auto" || m["cron.service"].DisplayName != "Regular background program processing daemon" {
		t.Errorf("cron: %+v", m["cron.service"])
	}
	if m["nginx.service"].State != "Failed" || m["ssh.service"].State != "Stopped" || m["ssh.service"].StartMode != "Manual" {
		t.Errorf("nginx/ssh: %+v %+v", m["nginx.service"], m["ssh.service"])
	}
	if m["apport.service"].StartMode != "Disabled" {
		t.Errorf("maskiert: %+v", m["apport.service"])
	}
	if _, ok := m["getty@.service"]; ok {
		t.Error("Vorlage getty@ als Dienst gelistet")
	}
}

func TestParseNetworkAndMounts(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\nenp0s3\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\nenp0s3\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\n"
	g := parseDefaultGateways(route)
	if len(g["enp0s3"]) != 1 || g["enp0s3"][0] != "10.0.2.2" {
		t.Fatalf("Gateway: %v", g)
	}
	if d := parseResolvConf("# generated\nnameserver 192.0.2.1\nnameserver 1.1.1.1\nsearch example.com\n"); len(d) != 2 || d[0] != "192.0.2.1" {
		t.Fatalf("DNS: %v", d)
	}
	mounts := parseMounts("/dev/sda2 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sda1 /boot/efi vfat rw 0 0\n/dev/sda2 /var/snap ext4 rw 0 0\n/dev/sdb1 /mnt/mit\\040Leerzeichen xfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n")
	if len(mounts) != 3 || mounts[0].path != "/" || mounts[2].path != "/mnt/mit Leerzeichen" {
		t.Fatalf("Mounts: %+v", mounts)
	}
}

func TestParseDmidecodeAndLspci(t *testing.T) {
	dmi := `Handle 0x0040, DMI type 17, 92 bytes
Memory Device
	Size: 8 GB
	Locator: DIMM A
	Speed: 3200 MT/s
	Manufacturer: Samsung
	Part Number: M471A1K43DB1-CWE

Handle 0x0041, DMI type 17, 92 bytes
Memory Device
	Size: No Module Installed
	Locator: DIMM B
`
	m := parseDmidecodeMemory(dmi)
	if len(m) != 1 || m[0].CapacityMB != 8192 || m[0].SpeedMHz != 3200 || m[0].Slot != "DIMM A" || m[0].Manufacturer != "Samsung" {
		t.Fatalf("dmidecode: %+v", m)
	}
	gpus := parseLspciGPUs(`00:02.0 "VGA compatible controller" "Intel Corporation" "CometLake-U GT2 [UHD Graphics]" -r02 "Lenovo" "Device 5094"
00:1f.3 "Audio device" "Intel Corporation" "Comet Lake PCH-LP cAVS" -r00 "Lenovo" "Device 5094"`)
	if len(gpus) != 1 || gpus[0].Name != "Intel Corporation CometLake-U GT2 [UHD Graphics]" {
		t.Fatalf("lspci: %+v", gpus)
	}
}
