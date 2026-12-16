// Package tftp ist ein schreibgeschützter TFTP-Server (RFC 1350) mit den
// Optionen blksize (RFC 2348), timeout/tsize (RFC 2349) und windowsize
// (RFC 7440) – genug für UEFI-Firmware, shim/GRUB und den Windows-bootmgr.
package tftp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	opRRQ   = 1
	opWRQ   = 2
	opDATA  = 3
	opACK   = 4
	opERROR = 5
	opOACK  = 6

	ErrNotDefined   = 0
	ErrNotFound     = 1
	ErrAccess       = 2
	ErrIllegalOp    = 4
	ErrOptionDenied = 8

	defaultBlock = 512
	maxBlock     = 65464
	maxWindow    = 64
)

// File ist eine auszuliefernde Datei.
type File struct {
	R     io.ReaderAt
	Size  int64
	Close func()
}

// ErrFileNotFound liefert Open für unbekannte Pfade.
var ErrFileNotFound = errors.New("Datei nicht gefunden")

// Server bedient Leseanfragen. Open entscheidet über den Inhalt (auch
// virtuelle Dateien, z. B. eine grub.cfg je Client).
type Server struct {
	Open    func(remote *net.UDPAddr, path string) (*File, error)
	Log     *slog.Logger
	Retries int           // Wiederholungen je Block (Standard 5)
	Timeout time.Duration // Standard 2 s (Client kann per Option ändern)
	// OnTransfer meldet abgeschlossene Übertragungen (optional, für Fortschritt/Statistik).
	OnTransfer func(remote *net.UDPAddr, path string, size int64, err error)
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// NormalizePath: Backslashes (Windows-bootmgr) zu Slashes, führende Trenner weg,
// keine Pfadanteile außerhalb des Wurzelverzeichnisses.
func NormalizePath(p string) (string, bool) {
	p = strings.ReplaceAll(p, `\`, "/")
	var parts []string
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", false
		}
		// keine Steuerzeichen, keine Laufwerksangabe (c:); Doppelpunkte sonst erlaubt (MAC in grub-Dateinamen)
		if strings.ContainsRune(seg, 0) || (len(parts) == 0 && len(seg) >= 2 && seg[1] == ':') {
			return "", false
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "/"), true
}

// Serve beantwortet Anfragen auf conn (Port 69), bis ctx endet.
func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error {
	go func() { <-ctx.Done(); conn.Close() }()
	local := conn.LocalAddr().(*net.UDPAddr)
	buf := make([]byte, 1500)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		raddr, ok := addr.(*net.UDPAddr)
		if !ok || n < 4 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.handle(ctx, local.IP, raddr, pkt)
	}
}

type request struct {
	file    string
	mode    string
	options map[string]string
}

func parseRequest(b []byte) (*request, error) {
	fields := strings.Split(string(b[2:]), "\x00")
	if len(fields) < 3 {
		return nil, errors.New("unvollständige Anfrage")
	}
	r := &request{file: fields[0], mode: strings.ToLower(fields[1]), options: map[string]string{}}
	for i := 2; i+1 < len(fields); i += 2 {
		if fields[i] != "" {
			r.options[strings.ToLower(fields[i])] = fields[i+1]
		}
	}
	return r, nil
}

func errPacket(code uint16, msg string) []byte {
	b := make([]byte, 4, 5+len(msg))
	binary.BigEndian.PutUint16(b, opERROR)
	binary.BigEndian.PutUint16(b[2:], code)
	return append(append(b, msg...), 0)
}

func (s *Server) handle(ctx context.Context, localIP net.IP, raddr *net.UDPAddr, pkt []byte) {
	op := binary.BigEndian.Uint16(pkt[:2])
	// Eigene Verbindung je Übertragung (eigener Port, wie vom Protokoll verlangt).
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP})
	if err != nil {
		s.log().Warn("TFTP: kein Port für Übertragung", "fehler", err)
		return
	}
	defer c.Close()
	switch op {
	case opRRQ:
	case opWRQ:
		_, _ = c.WriteToUDP(errPacket(ErrAccess, "nur lesen"), raddr)
		return
	default:
		_, _ = c.WriteToUDP(errPacket(ErrIllegalOp, "unerwartete Nachricht"), raddr)
		return
	}
	req, err := parseRequest(pkt)
	if err != nil || (req.mode != "octet" && req.mode != "netascii") {
		_, _ = c.WriteToUDP(errPacket(ErrIllegalOp, "ungültige Anfrage"), raddr)
		return
	}
	path, ok := NormalizePath(req.file)
	if !ok {
		_, _ = c.WriteToUDP(errPacket(ErrAccess, "ungültiger Pfad"), raddr)
		return
	}
	f, err := s.Open(raddr, path)
	if err != nil {
		code, msg := uint16(ErrNotFound), "nicht gefunden"
		if !errors.Is(err, ErrFileNotFound) {
			code, msg = ErrAccess, "nicht verfügbar"
		}
		s.log().Debug("TFTP: abgelehnt", "pfad", path, "client", raddr.IP.String(), "fehler", err)
		_, _ = c.WriteToUDP(errPacket(code, msg), raddr)
		return
	}
	if f.Close != nil {
		defer f.Close()
	}
	err = s.send(ctx, c, raddr, req, f)
	if s.OnTransfer != nil {
		s.OnTransfer(raddr, path, f.Size, err)
	}
	if err != nil {
		s.log().Debug("TFTP: Übertragung abgebrochen", "pfad", path, "client", raddr.IP.String(), "fehler", err)
	}
}

func (s *Server) send(ctx context.Context, c *net.UDPConn, raddr *net.UDPAddr, req *request, f *File) error {
	blk, window := defaultBlock, 1
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	retries := s.Retries
	if retries <= 0 {
		retries = 5
	}
	oack := map[string]string{}
	if v, ok := req.options["blksize"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 8 {
			blk = min(n, maxBlock)
			oack["blksize"] = strconv.Itoa(blk)
		}
	}
	if v, ok := req.options["windowsize"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			window = min(n, maxWindow)
			oack["windowsize"] = strconv.Itoa(window)
		}
	}
	if v, ok := req.options["timeout"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 255 {
			timeout = time.Duration(n) * time.Second
			oack["timeout"] = v
		}
	}
	if _, ok := req.options["tsize"]; ok {
		oack["tsize"] = strconv.FormatInt(f.Size, 10)
	}
	buf := make([]byte, 4+maxBlock)
	readAck := func() (uint16, error) {
		for {
			if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
				return 0, err
			}
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return 0, err
			}
			if !from.IP.Equal(raddr.IP) || from.Port != raddr.Port {
				_, _ = c.WriteToUDP(errPacket(5, "unbekannte Übertragung"), from)
				continue
			}
			if n < 4 {
				continue
			}
			switch binary.BigEndian.Uint16(buf[:2]) {
			case opACK:
				return binary.BigEndian.Uint16(buf[2:4]), nil
			case opERROR:
				return 0, fmt.Errorf("Client meldet Fehler %d: %s", binary.BigEndian.Uint16(buf[2:4]), strings.TrimRight(string(buf[4:n]), "\x00"))
			}
		}
	}
	// Optionen bestätigen
	if len(oack) > 0 {
		p := []byte{0, opOACK}
		for _, k := range []string{"blksize", "tsize", "timeout", "windowsize"} {
			if v, ok := oack[k]; ok {
				p = append(append(append(append(p, k...), 0), v...), 0)
			}
		}
		acked := false
		for try := 0; try <= retries && !acked; try++ {
			if _, err := c.WriteToUDP(p, raddr); err != nil {
				return err
			}
			n, err := readAck()
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				return err // z. B. Client lehnt Optionen ab (Fehler 8)
			}
			acked = n == 0
		}
		if !acked {
			return errors.New("keine Bestätigung der Optionen")
		}
	}
	total := f.Size/int64(blk) + 1 // letzter Block ist kürzer (ggf. leer)
	data := make([]byte, 4+blk)
	sendBlock := func(n int64) error {
		off := (n - 1) * int64(blk)
		m := 0
		if off < f.Size {
			var err error
			m, err = f.R.ReadAt(data[4:4+blk], off)
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
		binary.BigEndian.PutUint16(data[:2], opDATA)
		binary.BigEndian.PutUint16(data[2:4], uint16(n)) // Überlauf bei 65535 -> 0 (üblich)
		_, err := c.WriteToUDP(data[:4+m], raddr)
		return err
	}
	next := int64(1) // erster unbestätigter Block
	for next <= total {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last := min(next+int64(window)-1, total)
		ok := false
		for try := 0; try <= retries; try++ {
			for n := next; n <= last; n++ {
				if err := sendBlock(n); err != nil {
					return err
				}
			}
			// Auf eine Bestätigung mit Fortschritt warten. Doppelte/alte ACKs
			// werden ignoriert (sonst schaukeln sich Wiederholungen auf);
			// erneut gesendet wird erst nach Ablauf der Wartezeit.
			for !ok {
				a, err := readAck()
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						break
					}
					return err
				}
				// ACK-Nummer (16 Bit) auf den Fensterbereich abbilden
				for n := next; n <= last; n++ {
					if uint16(n) == a {
						next = n + 1
						ok = true
						break
					}
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			return fmt.Errorf("keine Bestätigung für Block %d", next)
		}
	}
	return nil
}
