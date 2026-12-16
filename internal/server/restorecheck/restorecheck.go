// Package restorecheck prüft nach einer Wiederherstellung (VM-Sicherung oder
// pg_restore), ob die Plattform vollständig und konsistent ist:
// Schema, Master-Key (alle verschlüsselten Daten lesbar), Audit-Kette und
// die Dateien im Datenverzeichnis. Die Prüfung ändert nichts und gibt
// keine Geheimnisse aus.
//
// Die Schlüsselzwecke und AAD-Werte müssen denen der jeweiligen Dienste
// entsprechen (pki, jobs, auth, security, osd). Der Test legt die Daten über
// diese Dienste an und fällt auf, wenn sie auseinanderlaufen.
package restorecheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Melone155/EDGAR/internal/server/audit"
	"github.com/Melone155/EDGAR/internal/server/crypt"
	"github.com/Melone155/EDGAR/internal/server/db"
)

// Level eines Prüfergebnisses.
type Level string

const (
	OK      Level = "OK"
	Warn    Level = "WARNUNG"
	Fail    Level = "FEHLER"
	Info    Level = "INFO"
	maxList       = 5 // höchstens so viele Einzelfunde je Prüfung nennen
)

// Item ist ein Prüfergebnis.
type Item struct {
	Level  Level
	Check  string
	Detail string
}

// Report sammelt die Ergebnisse.
type Report struct{ Items []Item }

func (r *Report) add(l Level, check, format string, a ...any) {
	r.Items = append(r.Items, Item{l, check, fmt.Sprintf(format, a...)})
}

// Failed: mindestens ein Fehler.
func (r *Report) Failed() bool {
	for _, it := range r.Items {
		if it.Level == Fail {
			return true
		}
	}
	return false
}

// Write gibt den Bericht als Text aus.
func (r *Report) Write(w io.Writer) {
	for _, it := range r.Items {
		fmt.Fprintf(w, "[%-7s] %-28s %s\n", it.Level, it.Check, it.Detail)
	}
	if r.Failed() {
		fmt.Fprintln(w, "\nERGEBNIS: Wiederherstellung NICHT in Ordnung (siehe FEHLER).")
	} else {
		fmt.Fprintln(w, "\nERGEBNIS: Wiederherstellung in Ordnung.")
	}
}

// Options steuern die Prüfung.
type Options struct {
	DataDir string // /var/lib/edgar
	Quick   bool   // Dateien nur auf Vorhandensein und Größe prüfen, nicht hashen
	Now     func() time.Time
}

// Run führt alle Prüfungen aus. Ein Fehler wird nur zurückgegeben, wenn
// die Datenbank gar nicht erreichbar ist; alles andere steht im Bericht.
func Run(ctx context.Context, pool *pgxpool.Pool, masterKey []byte, o Options) (*Report, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	r := &Report{}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("Datenbank nicht erreichbar: %w", err)
	}
	r.add(OK, "Datenbank", "erreichbar")
	schema(ctx, r, pool)
	stand(ctx, r, pool, o.Now())
	keys(ctx, r, pool, masterKey)
	auditChain(ctx, r, pool, masterKey)
	files(ctx, r, pool, o)
	return r, nil
}

func schema(ctx context.Context, r *Report, pool *pgxpool.Pool) {
	st, err := db.Status(ctx, pool)
	switch {
	case err != nil:
		r.add(Fail, "Schema", "nicht lesbar: %v", err)
	case len(st.Unknown) > 0:
		r.add(Fail, "Schema", "Datenbank ist neuer als dieses Programm (Migrationen %v) – dieselbe oder neuere Programmversion verwenden", st.Unknown)
	case len(st.Changed) > 0:
		r.add(Fail, "Schema", "Migrationsdateien verändert: %s", strings.Join(st.Changed, ", "))
	case len(st.Pending) > 0:
		r.add(Warn, "Schema", "Stand %d, %d Migration(en) offen (%s) – werden beim Start angewendet", st.Applied, len(st.Pending), strings.Join(st.Pending, ", "))
	default:
		r.add(OK, "Schema", "aktuell (Version %04d)", st.Latest)
	}
}

// stand nennt den Datenstand, damit der Prüfer ihn mit dem Sicherungszeitpunkt vergleichen kann.
func stand(ctx context.Context, r *Report, pool *pgxpool.Pool, now time.Time) {
	var admins, devices, tasks int
	var lastAudit, lastSeen *time.Time
	err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM admin_user WHERE is_active),
		(SELECT count(*) FROM device WHERE revoked_at IS NULL),
		(SELECT count(*) FROM task WHERE archived_at IS NULL),
		(SELECT max(ts) FROM audit_log),
		(SELECT max(last_seen_at) FROM device)`).Scan(&admins, &devices, &tasks, &lastAudit, &lastSeen)
	if err != nil {
		r.add(Fail, "Datenstand", "nicht lesbar: %v", err)
		return
	}
	if admins == 0 {
		r.add(Fail, "Administratoren", "kein aktiver Administrator – Anmeldung unmöglich")
	} else {
		r.add(OK, "Administratoren", "%d aktiv", admins)
	}
	r.add(Info, "Datenstand", "%d Geräte, %d Aufgaben; letzter Audit-Eintrag %s; letzter Gerätekontakt %s",
		devices, tasks, fmtTime(lastAudit, now), fmtTime(lastSeen, now))
}

func fmtTime(t *time.Time, now time.Time) string {
	if t == nil {
		return "–"
	}
	return fmt.Sprintf("%s (vor %s)", t.Local().Format("02.01.2006 15:04"), now.Sub(*t).Round(time.Minute))
}

// keys prüft, dass der Master-Key alle verschlüsselten Daten öffnet.
func keys(ctx context.Context, r *Report, pool *pgxpool.Pool, master []byte) {
	box := func(purpose string) *crypt.Box {
		b, err := crypt.NewBox(crypt.Derive(master, purpose))
		if err != nil {
			panic(err) // nur bei falscher Schlüssellänge, die config.Load schon ausschließt
		}
		return b
	}
	single := func(check, query, aad, purpose string) {
		var enc []byte
		err := pool.QueryRow(ctx, query).Scan(&enc)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			r.add(Warn, check, "nicht vorhanden – wird beim ersten Start neu erzeugt (bisherige Agenten verlieren dann das Vertrauen!)")
		case err != nil:
			r.add(Fail, check, "nicht lesbar: %v", err)
		default:
			if _, err := box(purpose).Open(enc, []byte(aad)); err != nil {
				r.add(Fail, check, "mit diesem Master-Key nicht entschlüsselbar – falscher Master-Key?")
			} else {
				r.add(OK, check, "entschlüsselbar")
			}
		}
	}
	single("CA-Schlüssel", "SELECT key_enc FROM pki_ca WHERE id = 1", "pki_ca", crypt.PurposeCAKey)
	single("Auftrags-Signaturschlüssel", "SELECT private_enc FROM job_signing_key WHERE id = 1", "job_signing_key", crypt.PurposeJobKey)

	// Zeilen mit (id, verschlüsselt) prüfen
	many := func(check, query, purpose string, open func(b *crypt.Box, id string, enc []byte) error) {
		b := box(purpose)
		rows, err := pool.Query(ctx, query)
		if err != nil {
			r.add(Fail, check, "nicht lesbar: %v", err)
			return
		}
		defer rows.Close()
		total, bad := 0, []string{}
		for rows.Next() {
			var id string
			var enc []byte
			if err := rows.Scan(&id, &enc); err != nil {
				r.add(Fail, check, "nicht lesbar: %v", err)
				return
			}
			total++
			if open(b, id, enc) != nil {
				bad = append(bad, id)
			}
		}
		if err := rows.Err(); err != nil {
			r.add(Fail, check, "nicht lesbar: %v", err)
			return
		}
		switch {
		case total == 0:
			r.add(OK, check, "keine vorhanden")
		case len(bad) > 0:
			r.add(Fail, check, "%d von %d nicht entschlüsselbar (z. B. %s)", len(bad), total, strings.Join(bad[:min(len(bad), maxList)], ", "))
		default:
			r.add(OK, check, "%d entschlüsselbar", total)
		}
	}
	plain := func(b *crypt.Box, id string, enc []byte) error { _, err := b.Open(enc, []byte(id)); return err }
	many("TOTP-Schlüssel", "SELECT id::text, totp_secret_enc FROM admin_user WHERE totp_secret_enc IS NOT NULL", crypt.PurposeTOTP, plain)
	many("OSD-Geheimnisse", "SELECT id::text, secrets_enc FROM osd_assignment", crypt.PurposeOSDSecrets, plain)
	// agentlose Geräte: aktueller und ggf. vorbereiteter neuer Schlüssel (AAD = Geräte-ID)
	many("SSH-Schlüssel (agentlos)", `SELECT device_id::text, key_enc FROM ssh_target WHERE key_enc IS NOT NULL
		UNION ALL SELECT device_id::text, next_key_enc FROM ssh_target WHERE next_key_enc IS NOT NULL`, crypt.PurposeSSHKey, plain)

	// BitLocker: Envelope – DEK mit dem KEK, Kennwort mit dem DEK (AAD Gerät|Schutzvorrichtung).
	kek := box(crypt.PurposeBitLockerKEK)
	rows, err := pool.Query(ctx, "SELECT id::text, device_id::text, protector_id, key_enc, dek_enc FROM bitlocker_key")
	if err != nil {
		r.add(Fail, "BitLocker-Schlüssel", "nicht lesbar: %v", err)
		return
	}
	defer rows.Close()
	total, bad := 0, []string{}
	for rows.Next() {
		var id, dev, pid string
		var keyEnc, dekEnc []byte
		if err := rows.Scan(&id, &dev, &pid, &keyEnc, &dekEnc); err != nil {
			r.add(Fail, "BitLocker-Schlüssel", "nicht lesbar: %v", err)
			return
		}
		total++
		ok := func() bool {
			dek, err := kek.Open(dekEnc, []byte(id))
			if err != nil {
				return false
			}
			defer clear(dek)
			b, err := crypt.NewBox(dek)
			if err != nil {
				return false
			}
			pw, err := b.Open(keyEnc, []byte(dev+"|"+pid))
			clear(pw)
			return err == nil
		}()
		if !ok {
			bad = append(bad, id)
		}
	}
	switch {
	case rows.Err() != nil:
		r.add(Fail, "BitLocker-Schlüssel", "nicht lesbar: %v", rows.Err())
	case total == 0:
		r.add(OK, "BitLocker-Schlüssel", "keine vorhanden")
	case len(bad) > 0:
		r.add(Fail, "BitLocker-Schlüssel", "%d von %d nicht entschlüsselbar (z. B. %s)", len(bad), total, strings.Join(bad[:min(len(bad), maxList)], ", "))
	default:
		r.add(OK, "BitLocker-Schlüssel", "%d entschlüsselbar", total)
	}
}

func auditChain(ctx context.Context, r *Report, pool *pgxpool.Pool, master []byte) {
	res, err := audit.New(pool, master).Verify(ctx)
	switch {
	case err != nil:
		r.add(Fail, "Audit-Kette", "nicht prüfbar: %v", err)
	case !res.OK:
		r.add(Fail, "Audit-Kette", "gebrochen bei Eintrag %d: %s (falscher Master-Key oder veränderte Daten)", res.BrokenAt, res.Reason)
	default:
		r.add(OK, "Audit-Kette", "%d Einträge lückenlos und unverändert", res.Entries)
	}
}

func files(ctx context.Context, r *Report, pool *pgxpool.Pool, o Options) {
	check := func(name, dir, query string, path func(sha, format string) string) {
		rows, err := pool.Query(ctx, query)
		if err != nil {
			r.add(Fail, name, "nicht lesbar: %v", err)
			return
		}
		type ref struct {
			sha, format string
			size        int64
		}
		var refs []ref
		for rows.Next() {
			var x ref
			if err := rows.Scan(&x.sha, &x.format, &x.size); err != nil {
				rows.Close()
				r.add(Fail, name, "nicht lesbar: %v", err)
				return
			}
			refs = append(refs, x)
		}
		rows.Close()
		var missing, wrong []string
		for _, x := range refs {
			p := filepath.Join(o.DataDir, dir, path(x.sha, x.format))
			fi, err := os.Stat(p)
			if err != nil {
				missing = append(missing, x.sha[:12])
				continue
			}
			if fi.Size() != x.size {
				wrong = append(wrong, x.sha[:12])
				continue
			}
			if !o.Quick {
				if sum, err := hashFile(p); err != nil || sum != x.sha {
					wrong = append(wrong, x.sha[:12])
				}
			}
		}
		how := "Prüfsumme geprüft"
		if o.Quick {
			how = "nur Größe geprüft"
		}
		switch {
		case len(missing)+len(wrong) > 0:
			msg := []string{}
			if len(missing) > 0 {
				msg = append(msg, fmt.Sprintf("%d fehlen (z. B. %s)", len(missing), strings.Join(missing[:min(len(missing), maxList)], ", ")))
			}
			if len(wrong) > 0 {
				msg = append(msg, fmt.Sprintf("%d beschädigt (z. B. %s)", len(wrong), strings.Join(wrong[:min(len(wrong), maxList)], ", ")))
			}
			r.add(Fail, name, "%d Dateien: %s – Datenvolume (%s) mit wiederherstellen", len(refs), strings.Join(msg, "; "), filepath.Join(o.DataDir, dir))
		case len(refs) == 0:
			r.add(OK, name, "keine Dateien")
		default:
			r.add(OK, name, "%d Dateien vorhanden (%s)", len(refs), how)
		}
	}
	check("Repository-Dateien", "repo", "SELECT sha256, '', size FROM repo_file", func(sha, _ string) string { return sha })
	check("Agent-Pakete", "releases", "SELECT DISTINCT sha256, format, size FROM agent_release", func(sha, f string) string { return sha + "." + f })
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
