package agentpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Slot markiert im MSI den Platz für die Registrierungsdaten: Kennung, danach
// Punkte als Füllzeichen (deploy/msi/agent.wxs, Eigenschaft EDGARPACKAGE).
const Slot = "EDGAR-PAKET:"

// Personalizable: Agent-Pakete bekommen Serveradresse und Schlüssel eingebaut.
func (p Package) Personalizable() bool { return p.Kind == "agent" }

// Path ist der Dateipfad des unveränderten Pakets.
func (p Package) Path() string { return p.path }

// Personalize liefert das Paket mit eingebauter Registrierung. bootstrapB64 ist
// die bootstrap.json in Base64.
func (p Package) Personalize(bootstrapB64, token string) ([]byte, error) {
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil, err
	}
	enroll, err := json.Marshal(map[string]string{"bootstrap": bootstrapB64, "token": token})
	if err != nil {
		return nil, err
	}
	if p.OS == "windows" {
		return data, fillMSI(data, base64.StdEncoding.EncodeToString(enroll))
	}
	return addToDeb(data, enroll)
}

// fillMSI schreibt payload an die markierte Stelle. Ein MSI ist ein
// Verbunddokument (CFB): Der Inhalt eines Datenstroms kann über die Datei
// verteilt liegen, deshalb wird über die Sektorkette geschrieben.
func fillMSI(f []byte, payload string) error {
	streams, err := cfbStreams(f)
	if err != nil {
		return fmt.Errorf("MSI: %w", err)
	}
	for _, st := range streams {
		if st.size > 4<<20 { // Zeichenketten-Tabelle ist klein; die CAB-Datei überspringen
			continue
		}
		content := st.read(f)
		i := bytes.Index(content, []byte(Slot+"...."))
		if i < 0 {
			continue
		}
		start := i + len(Slot)
		end := start
		for end < len(content) && content[end] == '.' {
			end++
		}
		if len(payload) > end-start {
			return fmt.Errorf("MSI: Registrierungsdaten zu lang (%d, Platz %d)", len(payload), end-start)
		}
		st.write(f, start, []byte(payload))
		return nil
	}
	return errors.New("MSI: Platz für Registrierungsdaten nicht gefunden")
}

type cfbStream struct {
	sectors []int64 // Dateiposition je Sektor
	secSize int64
	size    int64
}

func (s cfbStream) read(f []byte) []byte {
	out := make([]byte, 0, int64(len(s.sectors))*s.secSize)
	for _, o := range s.sectors {
		out = append(out, f[o:o+s.secSize]...)
	}
	return out[:min(int64(len(out)), s.size)]
}

func (s cfbStream) write(f []byte, pos int, b []byte) {
	for i, c := range b {
		p := int64(pos + i)
		f[s.sectors[p/s.secSize]+p%s.secSize] = c
	}
}

// cfbStreams listet die regulären Datenströme (ab 4096 Byte; kleinere liegen im
// Mini-Strom und werden hier nicht gebraucht).
func cfbStreams(f []byte) ([]cfbStream, error) {
	bad := errors.New("kein gültiges Verbunddokument")
	le := binary.LittleEndian
	if len(f) < 512 || !bytes.Equal(f[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return nil, bad
	}
	shift := le.Uint16(f[30:])
	if shift != 9 && shift != 12 {
		return nil, bad
	}
	sec := int64(1) << shift
	// at liefert den Sektor n (nil, wenn außerhalb der Datei).
	at := func(n uint32) []byte {
		o := (int64(n) + 1) * sec
		if o+sec > int64(len(f)) {
			return nil
		}
		return f[o : o+sec]
	}
	const maxReg = 0xFFFFFFFA // größere Werte: Kettenende, frei, FAT, DIFAT
	var fatSecs []uint32
	for i := 0; i < 109; i++ {
		if n := le.Uint32(f[76+4*i:]); n < maxReg {
			fatSecs = append(fatSecs, n)
		}
	}
	limit := len(f)/int(sec) + 1
	for n, i := le.Uint32(f[68:]), 0; n < maxReg; i++ {
		b := at(n)
		if b == nil || i > limit {
			return nil, bad
		}
		for j := int64(0); j < sec-4; j += 4 {
			if v := le.Uint32(b[j:]); v < maxReg {
				fatSecs = append(fatSecs, v)
			}
		}
		n = le.Uint32(b[sec-4:])
	}
	var fat []uint32
	for _, n := range fatSecs {
		b := at(n)
		if b == nil {
			return nil, bad
		}
		for j := int64(0); j < sec; j += 4 {
			fat = append(fat, le.Uint32(b[j:]))
		}
	}
	chain := func(n uint32) ([]int64, error) {
		var out []int64
		for n < maxReg {
			if at(n) == nil || int(n) >= len(fat) || len(out) > limit {
				return nil, bad
			}
			out = append(out, (int64(n)+1)*sec)
			n = fat[n]
		}
		return out, nil
	}
	dir, err := chain(le.Uint32(f[48:]))
	if err != nil {
		return nil, err
	}
	var out []cfbStream
	for _, o := range dir {
		for e := o; e < o+sec; e += 128 {
			size := int64(le.Uint64(f[e+120:]))
			if shift == 9 { // Version 3: obere 32 Bit sind nicht festgelegt
				size = int64(le.Uint32(f[e+120:]))
			}
			if f[e+66] != 2 || size < 4096 {
				continue
			}
			secs, err := chain(le.Uint32(f[e+116:]))
			if err != nil {
				return nil, err
			}
			if size > int64(len(secs))*sec {
				return nil, bad
			}
			out = append(out, cfbStream{sectors: secs, secSize: sec, size: size})
		}
	}
	return out, nil
}

// addToDeb ergänzt /etc/edgar-agent/enroll.json (nur root) im Datenteil.
func addToDeb(deb, enroll []byte) ([]byte, error) {
	const magic = "!<arch>\n"
	if !bytes.HasPrefix(deb, []byte(magic)) {
		return nil, errors.New(".deb: kein ar-Archiv")
	}
	var out bytes.Buffer
	out.WriteString(magic)
	found := false
	for rest := deb[len(magic):]; len(rest) >= 60; {
		hdr := rest[:60]
		n, err := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		if err != nil || n < 0 || 60+n > len(rest) {
			return nil, errors.New(".deb: beschädigt")
		}
		body := rest[60 : 60+n]
		rest = rest[min(len(rest), 60+n+n%2):]
		if strings.TrimRight(string(hdr[:16]), " /") == "data.tar.gz" {
			found = true
			if body, err = appendTar(body, enroll); err != nil {
				return nil, fmt.Errorf(".deb: %w", err)
			}
		}
		fmt.Fprintf(&out, "%s%-10d`\n", hdr[:48], len(body))
		out.Write(body)
		if len(body)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	if !found {
		return nil, errors.New(".deb: data.tar.gz fehlt")
	}
	return out.Bytes(), nil
}

func appendTar(gzData, enroll []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tr, tw := tar.NewReader(zr), tar.NewWriter(zw)
	dirs := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		dirs[h.Name] = true
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return nil, err
		}
	}
	now := time.Now().Truncate(time.Second)
	for _, d := range []struct {
		name string
		mode int64
	}{{"./etc/", 0o755}, {"./etc/edgar-agent/", 0o700}} {
		if dirs[d.name] {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d.name, Mode: d.mode, ModTime: now, Uname: "root", Gname: "root"}); err != nil {
			return nil, err
		}
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./etc/edgar-agent/enroll.json", Mode: 0o600, Size: int64(len(enroll)), ModTime: now, Uname: "root", Gname: "root"}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(enroll); err != nil {
		return nil, err
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
