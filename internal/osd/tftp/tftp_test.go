package tftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Testserver nur auf 127.0.0.1 mit zufälligem Port (kein Netzbetrieb).
func start(t *testing.T, files map[string][]byte) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Timeout: 300 * time.Millisecond, Open: func(_ *net.UDPAddr, p string) (*File, error) {
		b, ok := files[strings.ToLower(p)]
		if !ok {
			return nil, ErrFileNotFound
		}
		return &File{R: bytes.NewReader(b), Size: int64(len(b))}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, conn)
	return conn.LocalAddr().(*net.UDPAddr)
}

// get ist ein minimaler TFTP-Client. dropFirst verwirft das erste DATA-Paket (Verlust).
func get(t *testing.T, srv *net.UDPAddr, file string, opts map[string]string, dropFirst bool) ([]byte, map[string]string, error) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := append([]byte{0, opRRQ}, file...)
	req = append(append(req, 0), "octet\x00"...)
	for k, v := range opts {
		req = append(append(append(append(req, k...), 0), v...), 0)
	}
	if _, err := c.WriteToUDP(req, srv); err != nil {
		t.Fatal(err)
	}
	blk, window := 512, 1
	if v, ok := opts["blksize"]; ok {
		blk, _ = strconv.Atoi(v)
	}
	if v, ok := opts["windowsize"]; ok {
		window, _ = strconv.Atoi(v)
	}
	var out bytes.Buffer
	var peer *net.UDPAddr
	oack := map[string]string{}
	expect := uint16(1)
	inWindow := 0
	buf := make([]byte, 70000)
	dropped := false
	for {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return nil, nil, err
		}
		peer = from
		ack := func(b uint16) {
			p := []byte{0, opACK, 0, 0}
			binary.BigEndian.PutUint16(p[2:], b)
			_, _ = c.WriteToUDP(p, peer)
		}
		switch binary.BigEndian.Uint16(buf[:2]) {
		case opERROR:
			return nil, nil, fmt.Errorf("Fehler %d: %s", binary.BigEndian.Uint16(buf[2:4]), strings.TrimRight(string(buf[4:n]), "\x00"))
		case opOACK:
			f := strings.Split(strings.TrimRight(string(buf[2:n]), "\x00"), "\x00")
			for i := 0; i+1 < len(f); i += 2 {
				oack[f[i]] = f[i+1]
			}
			if v, ok := oack["blksize"]; ok {
				blk, _ = strconv.Atoi(v)
			}
			ack(0)
		case opDATA:
			b := binary.BigEndian.Uint16(buf[2:4])
			if dropFirst && !dropped {
				dropped = true
				continue // Paket „verloren“
			}
			if b != expect {
				ack(expect - 1) // Lücke: letzten guten Block bestätigen
				inWindow = 0
				continue
			}
			out.Write(buf[4:n])
			expect++
			inWindow++
			last := n-4 < blk
			if last || inWindow >= window {
				ack(b)
				inWindow = 0
			}
			if last {
				return out.Bytes(), oack, nil
			}
		}
	}
}

func TestTransfers(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	big := make([]byte, 100_003)
	r.Read(big)
	exact := bytes.Repeat([]byte{7}, 2048) // Vielfaches der Blockgröße -> leerer Schlussblock
	srv := start(t, map[string][]byte{"winpe/win11/boot.wim": big, "grub/grub.cfg": []byte("set timeout=1\n"), "exact.bin": exact})

	b, _, err := get(t, srv, "grub/grub.cfg", nil, false)
	if err != nil || string(b) != "set timeout=1\n" {
		t.Fatalf("einfach: %q %v", b, err)
	}
	// Windows-bootmgr: Backslashes, andere Schreibweise, Optionen
	b, oack, err := get(t, srv, `\WinPE\Win11\boot.wim`, map[string]string{"blksize": "1456", "tsize": "0", "windowsize": "8"}, false)
	if err != nil || !bytes.Equal(b, big) || oack["tsize"] != "100003" || oack["blksize"] != "1456" || oack["windowsize"] != "8" {
		t.Fatalf("mit Optionen: %d %v %v", len(b), oack, err)
	}
	// Paketverlust -> Wiederholung
	if b, _, err := get(t, srv, "winpe/win11/boot.wim", map[string]string{"blksize": "1024", "windowsize": "4"}, true); err != nil || !bytes.Equal(b, big) {
		t.Fatalf("Verlust: %d %v", len(b), err)
	}
	if b, _, err := get(t, srv, "exact.bin", nil, false); err != nil || !bytes.Equal(b, exact) {
		t.Fatalf("Vielfaches: %d %v", len(b), err)
	}
	if _, _, err := get(t, srv, "fehlt.efi", nil, false); err == nil || !strings.Contains(err.Error(), "Fehler 1") {
		t.Errorf("nicht gefunden: %v", err)
	}
	if _, _, err := get(t, srv, "../etc/passwd", nil, false); err == nil || !strings.Contains(err.Error(), "Fehler 2") {
		t.Errorf("Pfad außerhalb: %v", err)
	}
	// Schreiben ist verboten
	c, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer c.Close()
	_, _ = c.WriteToUDP([]byte("\x00\x02x\x00octet\x00"), srv)
	buf := make([]byte, 100)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || binary.BigEndian.Uint16(buf[:2]) != opERROR || binary.BigEndian.Uint16(buf[2:4]) != ErrAccess {
		t.Errorf("WRQ: %v %x", err, buf[:n])
	}
}

func TestBlockRollover(t *testing.T) {
	data := make([]byte, 8*70000+3) // > 65535 Blöcke à 8 Byte
	for i := range data {
		data[i] = byte(i * 7)
	}
	srv := start(t, map[string][]byte{"big": data})
	b, _, err := get(t, srv, "big", map[string]string{"blksize": "8", "windowsize": "64"}, false)
	if err != nil || !bytes.Equal(b, data) {
		t.Fatalf("Überlauf: %d/%d %v", len(b), len(data), err)
	}
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{`\Boot\BCD`: "Boot/BCD", "/grub//grub.cfg": "grub/grub.cfg", "./a/./b": "a/b", "grub/edgar-52:54:00:12:34:56.cfg": "grub/edgar-52:54:00:12:34:56.cfg"} {
		if got, ok := NormalizePath(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "/", "a/../../b", `..\x`, "c:/windows", "a\x00b"} {
		if _, ok := NormalizePath(bad); ok {
			t.Errorf("%q angenommen", bad)
		}
	}
	_ = errors.New
}
