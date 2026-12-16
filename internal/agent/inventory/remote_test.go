package inventory

import (
	"strings"
	"testing"
	"time"
)

// sampleRemote ist eine gekürzte, echte Ausgabe von RemoteScript (Ubuntu 24.04, VM).
const sampleRemote = `
@@@EDGAR@@@ hostname
web01.example.local
@@@EDGAR@@@ osrelease
PRETTY_NAME="Ubuntu 24.04.1 LTS"
VERSION_ID="24.04"
VERSION_CODENAME=noble
@@@EDGAR@@@ kernel
6.8.0-45-generic
@@@EDGAR@@@ arch
x86_64
@@@EDGAR@@@ uptime
3600.50 7000.00
@@@EDGAR@@@ machineid
1700000000
@@@EDGAR@@@ meminfo
MemTotal:        4015772 kB
MemFree:          201234 kB
@@@EDGAR@@@ cpuinfo
processor	: 0
model name	: AMD EPYC 7763
physical id	: 0
cpu cores	: 2

processor	: 1
model name	: AMD EPYC 7763
physical id	: 0
cpu cores	: 2
@@@EDGAR@@@ cpufreq

@@@EDGAR@@@ dmi
sys_vendor=QEMU
product_name=Standard PC (Q35 + ICH9, 2009)
product_serial=
product_uuid=
bios_vendor=SeaBIOS
bios_version=1.16.3
bios_date=04/01/2014
board_vendor=
board_name=To Be Filled By O.E.M.
@@@EDGAR@@@ virt
kvm
@@@EDGAR@@@ timezone

@@@EDGAR@@@ localtime
/usr/share/zoneinfo/Europe/Berlin
@@@EDGAR@@@ tzoffset
+0100
@@@EDGAR@@@ krb5

@@@EDGAR@@@ dmidecode

@@@EDGAR@@@ lspci
00:01.0 "VGA compatible controller" "Red Hat, Inc." "Virtio GPU" -r01 "Red Hat, Inc." "Device 1100"
@@@EDGAR@@@ tpm
@@@EDGAR@@@ blocks
loop0	130000	 	 	0
sr0	2097151	QEMU DVD-ROM	QM00003	1
vda	83886080			1
@@@EDGAR@@@ mounts
/dev/vda2 / ext4 rw,relatime 0 0
/dev/vda1 /boot/efi vfat rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/vdb1 /srv/daten\040neu ext4 rw 0 0
@@@EDGAR@@@ df
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/vda2         40000000 10000000  30000000      25% /
/dev/vda1           524288     6000    518288       2% /boot/efi
tmpfs               400000        0    400000       0% /run
/dev/vdb1        100000000        0 100000000       0% /srv/daten neu
@@@EDGAR@@@ route
Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
ens3	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
@@@EDGAR@@@ resolv
nameserver 192.168.1.10
nameserver 192.168.1.11
@@@EDGAR@@@ links
docker0	02:42:ac:11:00:01	1	bridge
ens3	52:54:00:12:34:56	1	virtio_net
lo	00:00:00:00:00:00	772
@@@EDGAR@@@ addrs
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: ens3    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic ens3\       valid_lft 86000sec
2: ens3    inet6 fe80::5054:ff:fe12:3456/64 scope link \       valid_lft forever
2: ens3    inet6 2001:db8::20/64 scope global \       valid_lft forever
@@@EDGAR@@@ leases
/var/lib/dhcp/dhclient.ens3.leases
@@@EDGAR@@@ dpkg
ii 	openssl	3.0.13-0ubuntu3.4	Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>	openssl	3.0.13-0ubuntu3.4
ii 	libssl3t64	3.0.13-0ubuntu3.4	Ubuntu Developers <x@y>	openssl	3.0.13-0ubuntu3.4
rc 	alt	1.0	X <x@y>	alt	1.0
@@@EDGAR@@@ units
ssh.service loaded active running OpenBSD Secure Shell server
cron.service loaded active running Regular background program processing daemon
@@@EDGAR@@@ unitfiles
ssh.service enabled enabled
cron.service enabled enabled
apache2.service disabled enabled
@@@EDGAR@@@ sessions
Active=yes
Class=user
Name=admin

@@@EDGAR@@@ who
admin    pts/0        2026-12-07 09:00 (192.168.1.5)
@@@EDGAR@@@ end
`

func TestFromLinuxSections(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	sec := SplitSections(sampleRemote)
	inv := FromLinuxSections(sec, now)
	if len(inv.Errors) != 0 {
		t.Fatalf("Fehler: %v", inv.Errors)
	}
	c := inv.Computer
	if c.Hostname != "web01" || c.Domain != "example.local" || !c.PartOfDomain {
		t.Errorf("Rechnername: %+v", c)
	}
	if c.Manufacturer != "QEMU" || c.Mainboard != "" || c.Virtualization != "QEMU/KVM" || c.TotalMemoryMB != 3921 {
		t.Errorf("Rechner: %+v", c)
	}
	if c.TimeZone != "Europe/Berlin" || c.LoggedOnUser != "admin" {
		t.Errorf("Zeitzone/Benutzer: %q %q", c.TimeZone, c.LoggedOnUser)
	}
	if inv.OS.Name != "Ubuntu 24.04.1 LTS" || inv.OS.Architecture != "amd64" || inv.OS.Build != "6.8.0-45-generic" {
		t.Errorf("BS: %+v", inv.OS)
	}
	if inv.OS.LastBoot == nil || inv.OS.LastBoot.Format(time.RFC3339) != "2026-12-07T08:59:59Z" {
		t.Errorf("letzter Start: %v", inv.OS.LastBoot)
	}
	if len(inv.CPUs) != 1 || inv.CPUs[0].LogicalCores != 2 {
		t.Errorf("CPU: %+v", inv.CPUs)
	}
	if len(inv.Disks) != 1 || inv.Disks[0].Interface != "virtio" || inv.Disks[0].SizeGB != 42 || inv.Disks[0].MediaType != "HDD" {
		t.Errorf("Datenträger: %+v", inv.Disks)
	}
	if len(inv.Volumes) != 3 || inv.Volumes[0].Mount != "/" || inv.Volumes[0].SizeGB != 40 || inv.Volumes[0].FreeGB != 30 || inv.Volumes[2].Mount != "/srv/daten neu" {
		t.Errorf("Laufwerke: %+v", inv.Volumes)
	}
	if len(inv.Network) != 1 {
		t.Fatalf("Netzwerk: %+v", inv.Network)
	}
	n := inv.Network[0]
	if n.MAC != "52:54:00:12:34:56" || n.Description != "ens3 (virtio_net)" || strings.Join(n.IPs, ",") != "192.168.1.20,2001:db8::20" ||
		strings.Join(n.Gateways, ",") != "192.168.1.1" || len(n.DNS) != 2 || !n.DHCP {
		t.Errorf("NIC: %+v", n)
	}
	if len(inv.Software) != 2 || inv.Software[0].SrcName != "openssl" || inv.Software[0].Publisher != "Ubuntu Developers" {
		t.Errorf("Software: %+v", inv.Software)
	}
	if len(inv.Services) != 3 {
		t.Errorf("Dienste: %+v", inv.Services)
	}
	if len(inv.GPUs) != 1 || inv.TPM == nil || inv.TPM.Present {
		t.Errorf("GPU/TPM: %+v %+v", inv.GPUs, inv.TPM)
	}
	if m, ok := ParseTZOffset(sec["tzoffset"]); !ok || m != 60 {
		t.Errorf("Zeitzonen-Versatz: %d %v", m, ok)
	}
}

func TestFromLinuxSectionsIncomplete(t *testing.T) {
	inv := FromLinuxSections(SplitSections("\n@@@EDGAR@@@ hostname\nx\n"), time.Now())
	if len(inv.Errors) < 2 || inv.Software == nil || inv.Services == nil {
		t.Fatalf("%+v", inv.Errors)
	}
}

func TestParseTZOffset(t *testing.T) {
	for in, want := range map[string]int{"+0100": 60, "-0530": -330, "+0000": 0} {
		if got, ok := ParseTZOffset(in); !ok || got != want {
			t.Errorf("%s: %d", in, got)
		}
	}
	for _, bad := range []string{"", "0100", "+1", "+2500"} {
		if _, ok := ParseTZOffset(bad); ok {
			t.Errorf("%q angenommen", bad)
		}
	}
}

func TestRemoteScriptHasAllSections(t *testing.T) {
	for _, s := range []string{"hostname", "osrelease", "dpkg", "units", "unitfiles", "addrs", "links", "df", "mounts", "end"} {
		if !strings.Contains(RemoteScript, "s "+s+";") && !strings.Contains(RemoteScript, "s "+s+"\n") {
			t.Errorf("Abschnitt %s fehlt", s)
		}
	}
}
