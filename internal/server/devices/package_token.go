package devices

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Melone155/EDGAR/internal/server/audit"
)

// osdActor erzeugt die Einmal-Tokens des OS-Deployments.
const osdActor = "OS-Deployment"

// PackageToken liefert den Registrierungsschlüssel für die Installationspakete
// und legt ihn beim ersten Mal an. Er gilt ohne Ablauf, bis er mit
// RotatePackageToken gesperrt wird. Der Klartext wird nicht gespeichert,
// sondern aus Master-Key und Token-ID abgeleitet.
func (s *Service) PackageToken(ctx context.Context, actor audit.Actor, master []byte) (string, error) {
	if len(master) != 32 {
		return "", errors.New("Master-Key fehlt")
	}
	derive := func(id string) (string, error) {
		k, err := hkdf.Key(sha256.New, master, nil, "edgar/install-package/"+id, 32)
		return tokenPrefix + base64.RawURLEncoding.EncodeToString(k), err
	}
	var plain string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Gleichzeitige Downloads dürfen nicht zwei Schlüssel anlegen.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('edgar.package_token'))"); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, "SELECT id::text FROM enrollment_token WHERE package AND revoked_at IS NULL").Scan(&id)
		if err == nil {
			plain, err = derive(id)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&id); err != nil {
			return err
		}
		if plain, err = derive(id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO enrollment_token (id, token_hash, description, created_by, expires_at, max_uses, package)
			VALUES ($1::uuid,$2,'Installationspakete',$3,$4,$5,true)`,
			id, hashToken(plain), actor.Name, time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), math.MaxInt32); err != nil {
			return err
		}
		return s.audit.WriteTx(ctx, tx, actor, ActionTokenCreated, audit.Target{Type: "enrollment_token", ID: id},
			map[string]any{"beschreibung": "Installationspakete", "gueltig_bis": "unbegrenzt"})
	})
	if err != nil {
		return "", err
	}
	return plain, nil
}

// RotatePackageToken sperrt alle bisher heruntergeladenen Pakete (und von Hand
// erzeugte Tokens). Der nächste Download legt einen neuen Schlüssel an.
// Registrierte Geräte und laufende OS-Installationen sind nicht betroffen.
func (s *Service) RotatePackageToken(ctx context.Context, actor audit.Actor) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE enrollment_token SET revoked_at = now()
			WHERE revoked_at IS NULL AND expires_at > now() AND (package OR created_by <> $1) RETURNING id::text`, osdActor)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.audit.WriteTx(ctx, tx, actor, ActionTokenRevoked, audit.Target{Type: "enrollment_token", ID: id}, nil); err != nil {
				return err
			}
		}
		return nil
	})
}
