package dhcp

import (
	"bytes"
	"net"
	"testing"
)

// discover baut eine typische UEFI-PXE-DISCOVER-Nachricht.
func discover(t *testing.T, vc string, arch uint16, guid []byte) []byte {
	mac, _ := net.ParseMAC("00:15:5D:0A:0B:0C")
	p := &Packet{Op: 1, HType: 1, HLen: 6, XID: 0xdeadbeef, Flags: broadcastFlag, CHAddr: mac,
		Options: map[byte][]byte{OptMessageType: {Discover}, OptVendorClass: []byte(vc), OptClientArch: {byte(arch >> 8), byte(arch)},
			OptParamList: {1, 3, 43, 60, 66, 67, 97}}}
	if guid != nil {
		p.Options[OptClientGUID] = guid
	}
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAndIdentify(t *testing.T) {
	guid := append([]byte{0}, 0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00)
	p, err := Parse(discover(t, "PXEClient:Arch:00007:UNDI:003016", ArchEFIx64, guid))
	if err != nil {
		t.Fatal(err)
	}
	if p.MessageType() != Discover || !p.IsPXE() || p.IsHTTPBoot() || !p.UEFIx64() || p.MAC() != "00:15:5d:0a:0b:0c" {
		t.Fatalf("%+v", p)
	}
	if g := p.GUID(); g != "11223344-5566-7788-99AA-BBCCDDEEFF00" {
		t.Errorf("GUID %s", g)
	}
	// Architektur nur aus der Vendor-Class
	delete(p.Options, OptClientArch)
	if p.Arch() != ArchEFIx64 {
		t.Errorf("Arch aus Vendor-Class: %d", p.Arch())
	}
	bios, _ := Parse(discover(t, "PXEClient:Arch:00000:UNDI:002001", ArchBIOS, nil))
	if bios.UEFIx64() || bios.GUID() != "" {
		t.Error("BIOS als UEFI erkannt")
	}
	if _, err := Parse([]byte("kurz")); err == nil {
		t.Error("Unsinn geparst")
	}
	bad := discover(t, "x", 7, nil)
	bad[241] = 200 // Optionslänge über das Paketende
	if _, err := Parse(bad); err == nil {
		t.Error("abgeschnittene Option angenommen")
	}
}

func TestReply(t *testing.T) {
	guid := append([]byte{0}, bytes.Repeat([]byte{7}, 16)...)
	req, _ := Parse(discover(t, "PXEClient:Arch:00007:UNDI:003016", ArchEFIx64, guid))
	srv := net.ParseIP("192.168.50.10")
	r, err := Reply(req, Boot{ServerIP: srv, File: "winpe/win11/bootmgfw.efi", BCDPath: `winpe\win11\BCD`})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Marshal()
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if back.MessageType() != Offer || back.XID != 0xdeadbeef || !back.SIAddr.Equal(srv) || !back.YIAddr.Equal(net.IPv4zero) ||
		back.File != "winpe/win11/bootmgfw.efi" || back.VendorClass() != "PXEClient" || !bytes.Equal(back.Options[OptClientGUID], guid) ||
		string(back.Options[OptBCDPath]) != "winpe\\win11\\BCD\x00" || !bytes.Equal(back.Options[OptVendorSpec], []byte{6, 1, 8, 255}) ||
		!bytes.Equal(back.Options[OptServerID], srv.To4()) || back.CHAddr.String() != "00:15:5d:0a:0b:0c" {
		t.Fatalf("%+v", back)
	}
	if b[240] != OptMessageType {
		t.Error("Option 53 nicht zuerst")
	}
	// REQUEST an 4011 -> ACK
	req.Options[OptMessageType] = []byte{Request}
	if r, _ := Reply(req, Boot{ServerIP: srv, File: "x"}); r.MessageType() != Ack {
		t.Error("kein ACK")
	}
	// HTTP-Boot: URL als Bootdatei, Vendor-Class HTTPClient, keine PXE-Optionen
	hreq, _ := Parse(discover(t, "HTTPClient:Arch:00016:UNDI:003001", ArchEFIx64HTTP, nil))
	hr, _ := Reply(hreq, Boot{ServerIP: srv, File: "http://192.168.50.10:8090/osd/boot/linux/ubuntu/shimx64.efi"})
	if hr.VendorClass() != "HTTPClient" || hr.Options[OptVendorSpec] != nil || !hreq.UEFIx64() {
		t.Errorf("HTTP-Boot: %+v", hr)
	}
	// RELEASE o. ä. wird nicht beantwortet
	req.Options[OptMessageType] = []byte{7}
	if _, err := Reply(req, Boot{ServerIP: srv}); err == nil {
		t.Error("RELEASE beantwortet")
	}
	if _, err := (&Packet{File: string(bytes.Repeat([]byte("a"), 200))}).Marshal(); err == nil {
		t.Error("zu lange Bootdatei")
	}
}
