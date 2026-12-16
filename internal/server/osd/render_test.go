package osd

import (
	"encoding/base64"
	"encoding/xml"
	"strings"
	"testing"
	"unicode/utf16"
)

func winInput() RenderInput {
	return RenderInput{Base: "http://192.168.50.10:8090", Token: "TOKEN_abcdefghijklmnopqrstuvwxyz0123", Hostname: "PC-0815",
		Tpl:      Template{OS: "windows", Locale: "de-DE", Keyboard: "de", Timezone: "Europe/Berlin", AdminUser: "lokaladmin", ProductKey: "NPPR9-FWDCX-D2C8J-H872K-2YT43"},
		Password: "Geh3im-Kennw0rt!<&>", ODJ: "QUJDREVGR0g=", EnrollToken: "pt_abcDEF123-_x", Bootstrap: "eyJzZXJ2ZXJVcmwiOiJodHRwczovL3gifQ=="}
}

func TestUnattend(t *testing.T) {
	in := winInput()
	s, err := in.Unattend()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		XMLName  xml.Name
		Settings []struct {
			Pass string `xml:"pass,attr"`
		} `xml:"settings"`
	}
	if err := xml.Unmarshal([]byte(s), &doc); err != nil || doc.XMLName.Local != "unattend" || len(doc.Settings) != 2 {
		t.Fatalf("kein gültiges XML: %v\n%s", err, s)
	}
	for _, want := range []string{"<ComputerName>PC-0815</ComputerName>", "<TimeZone>W. Europe Standard Time</TimeZone>", "<InputLocale>de-DE</InputLocale>",
		"<AccountData>QUJDREVGR0g=</AccountData>", "<Name>lokaladmin</Name>", "<PlainText>false</PlainText>", "NPPR9-FWDCX"} {
		if !strings.Contains(s, want) {
			t.Errorf("fehlt: %s", want)
		}
	}
	if strings.Contains(s, "Geh3im") {
		t.Fatal("Kennwort im Klartext")
	}
	// Kennwort-Kodierung wie von Windows erwartet
	i := strings.Index(s, "<Value>") + 7
	enc := s[i : i+strings.Index(s[i:], "<")]
	raw, _ := base64.StdEncoding.DecodeString(enc)
	u := make([]uint16, len(raw)/2)
	for k := range u {
		u[k] = uint16(raw[2*k]) | uint16(raw[2*k+1])<<8
	}
	if string(utf16.Decode(u)) != in.Password+"Password" {
		t.Errorf("Kennwort-Kodierung: %q", string(utf16.Decode(u)))
	}
	in.ODJ, in.Tpl.ProductKey = "", ""
	s, _ = in.Unattend()
	if strings.Contains(s, "UnattendedJoin") || strings.Contains(s, "ProductKey") {
		t.Error("optionale Abschnitte trotz leerer Werte")
	}
	in.Tpl.Timezone = "Mars/Olympus"
	if _, err := in.Unattend(); err == nil {
		t.Error("unbekannte Zeitzone angenommen")
	}
}

func TestSetupCompleteAndFinish(t *testing.T) {
	in := winInput()
	s, err := in.SetupComplete()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "ENROLLTOKEN=pt_abcDEF123-_x") || !strings.Contains(s, "BOOTSTRAP="+in.Bootstrap) || !strings.Contains(s, "\r\n") || !strings.Contains(s, `del /q "%~f0"`) {
		t.Errorf("%s", s)
	}
	if strings.Contains(s, "msiexec") && strings.Contains(strings.Split(s, "msiexec")[1], "/l*v") {
		t.Error("ausführliches MSI-Protokoll enthält das Registrierungstoken")
	}
	bad := in
	bad.EnrollToken = "x & calc.exe"
	if _, err := bad.SetupComplete(); err == nil {
		t.Error("cmd-Sonderzeichen angenommen")
	}
	f, err := in.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f, `'{"bootstrap":"`+in.Bootstrap+`","token":"pt_abcDEF123-_x"}'`) || !strings.Contains(f, "chroot \"$T\" dpkg -i") || !strings.Contains(f, "U='http://192.168.50.10:8090/osd/t/TOKEN_") {
		t.Errorf("%s", f)
	}
}

func TestLinuxAnswers(t *testing.T) {
	in := winInput()
	in.Tpl.OS, in.Hostname, in.AptProxy = "debian", "srv-01", "http://cache:3142"
	p, err := in.Preseed()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"d-i debian-installer/locale string de_DE.UTF-8", "d-i passwd/user-password-crypted password $6$rounds=100000$",
		"d-i mirror/http/proxy string http://cache:3142", "d-i netcfg/get_hostname string srv-01", in.TokenURL() + "/finish.sh"} {
		if !strings.Contains(p, want) {
			t.Errorf("Preseed fehlt: %s", want)
		}
	}
	if strings.Contains(p, "Geh3im") {
		t.Fatal("Kennwort im Klartext (Preseed)")
	}
	in.Tpl.OS = "ubuntu"
	u, err := in.UserData()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"#cloud-config", "autoinstall:", `hostname: "srv-01"`, `username: "lokaladmin"`, `password: "$6$rounds=100000$`, `proxy: "http://cache:3142"`, `layout: "de"`} {
		if !strings.Contains(u, want) {
			t.Errorf("user-data fehlt: %s", want)
		}
	}
	if strings.Contains(u, "Geh3im") {
		t.Fatal("Kennwort im Klartext (user-data)")
	}
	// Grub
	in.Medium = &Medium{Path: "linux/ubuntu-24.04", Kernel: "vmlinuz", Initrd: "initrd", ISO: "ubuntu-24.04.1-live-server-amd64.iso"}
	g, err := in.GrubConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g, "linux /linux/ubuntu-24.04/vmlinuz ip=dhcp url=http://192.168.50.10:8090/osd/boot/linux/ubuntu-24.04/ubuntu-24.04.1-live-server-amd64.iso autoinstall \"ds=nocloud;s="+in.TokenURL()+"/\"") ||
		!strings.Contains(g, "initrd /linux/ubuntu-24.04/initrd") {
		t.Errorf("%s", g)
	}
	in.BootPrefix = "/osd/boot"
	if g, _ := in.GrubConfig(); !strings.Contains(g, "linux /osd/boot/linux/ubuntu-24.04/vmlinuz") {
		t.Errorf("HTTP-Boot: %s", g)
	}
	in.Tpl.OS, in.BootPrefix = "debian", ""
	in.Medium = &Medium{Path: "linux/debian-12", Kernel: "linux", Initrd: "initrd.gz"}
	if g, _ := in.GrubConfig(); !strings.Contains(g, "auto=true priority=critical url="+in.TokenURL()+"/preseed.cfg hostname=srv-01") {
		t.Errorf("Debian: %s", g)
	}
}
