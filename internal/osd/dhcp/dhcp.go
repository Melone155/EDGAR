// Package dhcp implementiert den PXE-DHCP-Proxy (ProxyDHCP nach PXE 2.1 /
// UEFI-Spezifikation): Er vergibt KEINE Adressen – das macht der vorhandene
// DHCP-Server –, sondern nennt PXE-Clients nur Bootserver und Bootdatei.
package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Nachrichtentypen (Option 53).
const (
	Discover = 1
	Offer    = 2
	Request  = 3
	Ack      = 5
	Inform   = 8
)

// Optionen.
const (
	OptSubnetMask    = 1
	OptHostName      = 12
	OptVendorSpec    = 43
	OptRequestedIP   = 50
	OptMessageType   = 53
	OptServerID      = 54
	OptParamList     = 55
	OptMaxMsgSize    = 57
	OptVendorClass   = 60
	OptClientID      = 61
	OptTFTPServer    = 66
	OptBootFile      = 67
	OptUserClass     = 77
	OptClientArch    = 93
	OptClientNDI     = 94
	OptClientGUID    = 97
	OptBCDPath       = 252 // Microsoft: Pfad der BCD-Datei für bootmgfw.efi
	OptEnd           = 255
	OptPad           = 0
	magicCookie      = 0x63825363
	minPacketLen     = 240
	broadcastFlag    = 0x8000
	maxPacketLen     = 1500
	pxeDiscoveryCtrl = 6
)

// Architekturen (Option 93, RFC 4578 / IANA).
const (
	ArchBIOS        = 0
	ArchEFIIA32     = 6
	ArchEFIx64      = 7
	ArchEFIBC       = 9 // EFI Byte Code; von vielen x64-Firmwares gemeldet
	ArchEFIARM64    = 11
	ArchEFIx64HTTP  = 16
	ArchEFIARM64HTT = 19
)

// Packet ist eine DHCP-Nachricht (nur die für PXE nötigen Felder).
type Packet struct {
	Op      byte
	HType   byte
	HLen    byte
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  net.IP
	YIAddr  net.IP
	SIAddr  net.IP
	GIAddr  net.IP
	CHAddr  net.HardwareAddr
	SName   string
	File    string
	Options map[byte][]byte
}

var ErrNotDHCP = errors.New("kein DHCP-Paket")

// Parse liest ein DHCP-Paket.
func Parse(b []byte) (*Packet, error) {
	if len(b) < minPacketLen || binary.BigEndian.Uint32(b[236:240]) != magicCookie {
		return nil, ErrNotDHCP
	}
	p := &Packet{Op: b[0], HType: b[1], HLen: b[2], XID: binary.BigEndian.Uint32(b[4:8]), Secs: binary.BigEndian.Uint16(b[8:10]),
		Flags: binary.BigEndian.Uint16(b[10:12]), CIAddr: net.IP(append([]byte(nil), b[12:16]...)), YIAddr: net.IP(append([]byte(nil), b[16:20]...)),
		SIAddr: net.IP(append([]byte(nil), b[20:24]...)), GIAddr: net.IP(append([]byte(nil), b[24:28]...)), Options: map[byte][]byte{}}
	hl := int(p.HLen)
	if hl > 16 {
		return nil, errors.New("ungültige Hardware-Adresslänge")
	}
	p.CHAddr = net.HardwareAddr(append([]byte(nil), b[28:28+hl]...))
	p.SName = cstr(b[44:108])
	p.File = cstr(b[108:236])
	i := minPacketLen
	for i < len(b) {
		code := b[i]
		if code == OptPad {
			i++
			continue
		}
		if code == OptEnd {
			break
		}
		if i+1 >= len(b) {
			return nil, errors.New("Option abgeschnitten")
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			return nil, errors.New("Option abgeschnitten")
		}
		// mehrfach vorkommende Optionen werden verkettet (RFC 3396)
		p.Options[code] = append(p.Options[code], b[i+2:i+2+l]...)
		i += 2 + l
	}
	return p, nil
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// MessageType liefert Option 53 (0 = fehlt).
func (p *Packet) MessageType() byte {
	if v := p.Options[OptMessageType]; len(v) == 1 {
		return v[0]
	}
	return 0
}

// VendorClass: Option 60, z. B. "PXEClient:Arch:00007:UNDI:003016".
func (p *Packet) VendorClass() string { return string(p.Options[OptVendorClass]) }

// IsPXE: PXE- oder UEFI-HTTP-Boot-Client.
func (p *Packet) IsPXE() bool {
	vc := p.VendorClass()
	return strings.HasPrefix(vc, "PXEClient") || strings.HasPrefix(vc, "HTTPClient")
}

// IsHTTPBoot: UEFI-HTTP-Boot (Bootdatei ist eine URL).
func (p *Packet) IsHTTPBoot() bool { return strings.HasPrefix(p.VendorClass(), "HTTPClient") }

// Arch liefert Option 93 (ohne Option: aus der Vendor-Class, sonst BIOS).
func (p *Packet) Arch() int {
	if v := p.Options[OptClientArch]; len(v) >= 2 {
		return int(binary.BigEndian.Uint16(v[:2]))
	}
	var a int
	if _, err := fmt.Sscanf(strings.TrimPrefix(strings.TrimPrefix(p.VendorClass(), "PXEClient"), "HTTPClient"), ":Arch:%05d", &a); err == nil {
		return a
	}
	return ArchBIOS
}

// UEFIx64 meldet, ob die Firmware ein x64-UEFI ist (PXE oder HTTP).
func (p *Packet) UEFIx64() bool {
	a := p.Arch()
	return a == ArchEFIx64 || a == ArchEFIBC || a == ArchEFIx64HTTP
}

// GUID liefert die Geräte-UUID aus Option 97 (SMBIOS-UUID, Byte-Reihenfolge
// wie in der Firmware: die ersten drei Felder little-endian) in der üblichen
// Schreibweise, wie sie Windows/Linux (dmidecode) anzeigen.
func (p *Packet) GUID() string {
	v := p.Options[OptClientGUID]
	if len(v) != 17 || v[0] != 0 {
		return ""
	}
	g := v[1:]
	if bytes.Equal(g, make([]byte, 16)) || bytes.Equal(g, bytes.Repeat([]byte{0xff}, 16)) {
		return ""
	}
	return fmt.Sprintf("%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}

// MAC in Kleinbuchstaben mit Doppelpunkten.
func (p *Packet) MAC() string { return strings.ToLower(p.CHAddr.String()) }

// Marshal schreibt das Paket.
func (p *Packet) Marshal() ([]byte, error) {
	b := make([]byte, minPacketLen, maxPacketLen)
	b[0], b[1], b[2] = p.Op, p.HType, p.HLen
	binary.BigEndian.PutUint32(b[4:8], p.XID)
	binary.BigEndian.PutUint16(b[8:10], p.Secs)
	binary.BigEndian.PutUint16(b[10:12], p.Flags)
	copy(b[12:16], ip4(p.CIAddr))
	copy(b[16:20], ip4(p.YIAddr))
	copy(b[20:24], ip4(p.SIAddr))
	copy(b[24:28], ip4(p.GIAddr))
	copy(b[28:44], p.CHAddr)
	if len(p.SName) > 63 || len(p.File) > 127 {
		return nil, errors.New("Servername oder Bootdatei zu lang")
	}
	copy(b[44:108], p.SName)
	copy(b[108:236], p.File)
	binary.BigEndian.PutUint32(b[236:240], magicCookie)
	// Option 53 zuerst (manche Firmwares erwarten das)
	codes := []byte{OptMessageType}
	for c := range p.Options {
		if c != OptMessageType {
			codes = append(codes, c)
		}
	}
	sortBytes(codes[1:])
	for _, c := range codes {
		v, ok := p.Options[c]
		if !ok {
			continue
		}
		for len(v) > 255 { // lange Optionen aufteilen (RFC 3396)
			b = append(b, c, 255)
			b = append(b, v[:255]...)
			v = v[255:]
		}
		b = append(b, c, byte(len(v)))
		b = append(b, v...)
	}
	b = append(b, OptEnd)
	for len(b) < 300 { // Mindestgröße BOOTP
		b = append(b, OptPad)
	}
	if len(b) > maxPacketLen {
		return nil, errors.New("Antwort zu groß")
	}
	return b, nil
}

func sortBytes(s []byte) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func ip4(ip net.IP) []byte {
	if v := ip.To4(); v != nil {
		return v
	}
	return make([]byte, 4)
}

// Boot beschreibt die Antwort für einen PXE-Client.
type Boot struct {
	ServerIP net.IP // Bootserver (TFTP bzw. HTTP)
	File     string // TFTP-Pfad oder (HTTP-Boot) URL
	BCDPath  string // nur Windows-bootmgr: Pfad der BCD-Datei (Option 252)
}

// Reply baut die ProxyDHCP-Antwort: OFFER auf DISCOVER (Port 67) bzw. ACK
// auf REQUEST/INFORM (Port 4011). Ohne Adressvergabe (yiaddr = 0).
func Reply(req *Packet, b Boot) (*Packet, error) {
	var mt byte
	switch req.MessageType() {
	case Discover:
		mt = Offer
	case Request, Inform:
		mt = Ack
	default:
		return nil, fmt.Errorf("Nachrichtentyp %d wird nicht beantwortet", req.MessageType())
	}
	vc := "PXEClient"
	if req.IsHTTPBoot() {
		vc = "HTTPClient"
	}
	r := &Packet{Op: 2, HType: req.HType, HLen: req.HLen, XID: req.XID, Flags: req.Flags, CIAddr: req.CIAddr,
		YIAddr: net.IPv4zero, SIAddr: b.ServerIP, GIAddr: req.GIAddr, CHAddr: req.CHAddr, File: b.File,
		Options: map[byte][]byte{
			OptMessageType: {mt},
			OptServerID:    ip4(b.ServerIP),
			OptVendorClass: []byte(vc),
			OptBootFile:    []byte(b.File),
		}}
	if !req.IsHTTPBoot() {
		r.SName = b.ServerIP.String()
		r.Options[OptTFTPServer] = []byte(b.ServerIP.String())
		// PXE-Erkennung abschalten: Bootdatei direkt aus dieser Antwort verwenden.
		r.Options[OptVendorSpec] = []byte{pxeDiscoveryCtrl, 1, 8, OptEnd}
	}
	if g := req.Options[OptClientGUID]; len(g) > 0 {
		r.Options[OptClientGUID] = append([]byte(nil), g...) // UEFI verlangt das Echo
	}
	if b.BCDPath != "" {
		r.Options[OptBCDPath] = append([]byte(b.BCDPath), 0)
	}
	return r, nil
}
