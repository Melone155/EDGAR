package security

import (
	"testing"
)

const psSample = "\ufeff" + `{"errors":[],"defender":{"enabled":true,"antivirus":true,"realTime":false,"tamper":true,"mode":"Normal","sigVer":"1.421.10.0",
"sigUpdated":"2026-12-09T20:00:00Z","engine":"1.1.24090.11","quick":"2026-12-08T12:00:00Z","full":"","exPath":["C:\\Daten\\Build"],"exExt":[],"exProc":["devenv.exe"],
"day":0,"time":"02:00","scanType":1,"threats":[{"name":"Trojan:Win32/Wacatac.B!ml","sev":5,"res":"file:_C:\\Users\\x\\a.exe","detected":"2026-12-07T10:00:00Z","status":3,"active":false},
{"name":"PUA:Win32/Test","sev":1,"res":"","detected":"2026-12-06T10:00:00Z","status":1,"active":true}]},
"volumes":[{"mount":"c:","type":"OperatingSystem","status":"FullyEncrypted","percent":100,"protection":"On","method":"XtsAes256","protectors":["Tpm","RecoveryPassword"],"recovery":["{1a2b3c4d-0000-4000-8000-00000000000a}"]},
{"mount":"D:","type":"Data","status":"FullyDecrypted","percent":0,"protection":"Off","method":"None","protectors":[],"recovery":[]}],
"tpm":{"present":true,"ready":true,"version":"2.0"}}`

func TestParseWindows(t *testing.T) {
	st := parseWindows([]byte(psSample), "2026-12-10T09:00:00Z")
	if len(st.Errors) != 0 || st.Defender == nil || st.TPM == nil || !st.TPM.Ready {
		t.Fatalf("%+v", st)
	}
	d := st.Defender
	if d.RealTime || !d.TamperProtection || d.SignatureVersion != "1.421.10.0" || d.Schedule.Type != "quick" || d.Schedule.Time != "02:00" ||
		len(d.Exclusions.Paths) != 1 || d.Exclusions.Extensions == nil || len(d.Threats) != 2 || d.Threats[0].Severity != "Severe" || d.Threats[0].Status != "Quarantined" || !d.Threats[1].Active {
		t.Errorf("Defender: %+v", d)
	}
	if len(st.Volumes) != 2 {
		t.Fatalf("Volumes: %+v", st.Volumes)
	}
	c, dd := st.Volumes[0], st.Volumes[1]
	if c.Mount != "C:" || !c.OSVolume || !c.Encrypted || !c.Protection || c.Percent != 100 || len(c.RecoveryIDs) != 1 || c.RecoveryIDs[0] != "1A2B3C4D-0000-4000-8000-00000000000A" {
		t.Errorf("C: %+v", c)
	}
	if dd.OSVolume || dd.Encrypted || dd.Method != "" || dd.Protectors == nil {
		t.Errorf("D: %+v", dd)
	}
	bad := parseWindows([]byte("Fehler: kein JSON"), "x")
	if len(bad.Errors) != 1 || bad.Volumes == nil {
		t.Errorf("ungültige Ausgabe: %+v", bad)
	}
	ps, err := parseProtectors([]byte(`[{"id":"{abcdef01-0000-4000-8000-000000000001}","pw":"111111-222222"}]`))
	if err != nil || len(ps) != 1 || ps[0].ID != "ABCDEF01-0000-4000-8000-000000000001" {
		t.Errorf("Schutzvorrichtungen: %+v %v", ps, err)
	}
	if s := ps[0].String(); s != "Schutzvorrichtung ABCDEF01-0000-4000-8000-000000000001" {
		t.Errorf("String gibt Kennwort preis? %q", s)
	}
}

const lsblkLUKS = `{"blockdevices":[
 {"name":"nvme0n1","path":"/dev/nvme0n1","type":"disk","fstype":null,"mountpoint":null,"children":[
  {"name":"nvme0n1p1","path":"/dev/nvme0n1p1","type":"part","fstype":"vfat","mountpoint":"/boot/efi"},
  {"name":"nvme0n1p2","path":"/dev/nvme0n1p2","type":"part","fstype":"ext4","mountpoint":"/boot"},
  {"name":"nvme0n1p3","path":"/dev/nvme0n1p3","type":"part","fstype":"crypto_LUKS","mountpoint":null,"children":[
   {"name":"nvme0n1p3_crypt","path":"/dev/mapper/nvme0n1p3_crypt","type":"crypt","fstype":"LVM2_member","mountpoint":null,"children":[
    {"name":"vg-root","path":"/dev/mapper/vg-root","type":"lvm","fstype":"ext4","mountpoint":"/"},
    {"name":"vg-swap","path":"/dev/mapper/vg-swap","type":"lvm","fstype":"swap","mountpoint":"[SWAP]"}]}]}]},
 {"name":"sdb","path":"/dev/sdb","type":"disk","fstype":"ext4","mountpoint":"/srv/daten"},
 {"name":"loop0","path":"/dev/loop0","type":"loop","fstype":"squashfs","mountpoint":"/snap/core/1"}]}`

func TestParseLinux(t *testing.T) {
	ms, err := parseLsblk([]byte(lsblkLUKS))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("%+v", ms)
	}
	if ms[0].Mount != "/" || !ms[0].Encrypted || ms[0].Device != "/dev/nvme0n1p3" || ms[0].Mapper != "nvme0n1p3_crypt" {
		t.Errorf("root: %+v", ms[0])
	}
	if ms[1].Mount != "/srv/daten" || ms[1].Encrypted {
		t.Errorf("daten: %+v", ms[1])
	}
	vs := linuxVolumes(ms, func(m string) string {
		if m != "nvme0n1p3_crypt" {
			t.Errorf("Mapper %s", m)
		}
		return parseCryptsetupCipher("/dev/mapper/x is active and is in use.\n  type:    LUKS2\n  cipher:  aes-xts-plain64\n  keysize: 512 bits\n")
	})
	if vs[0].Kind != "luks" || !vs[0].OSVolume || vs[0].Method != "aes-xts-plain64" || vs[1].Kind != "none" || vs[1].Encrypted {
		t.Errorf("%+v", vs)
	}
	// unverschlüsselt
	ms, _ = parseLsblk([]byte(`{"blockdevices":[{"name":"sda","path":"/dev/sda","type":"disk","children":[{"name":"sda1","path":"/dev/sda1","type":"part","fstype":"ext4","mountpoint":"/"}]}]}`))
	if len(ms) != 1 || ms[0].Encrypted {
		t.Errorf("unverschlüsselt: %+v", ms)
	}
	if v := parseFdesetup("FileVault is On.\n"); !v.Encrypted || v.Kind != "filevault" {
		t.Errorf("FileVault an: %+v", v)
	}
	if v := parseFdesetup("FileVault is Off.\nEncryption in progress: Percent completed = 42\n"); v.Encrypted || v.Percent != 42 {
		t.Errorf("FileVault läuft: %+v", v)
	}
}
