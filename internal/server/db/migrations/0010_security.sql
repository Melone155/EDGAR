-- Sicherheitsstatus (Defender, Verschlüsselung) und BitLocker-Schlüssel.

CREATE TABLE device_security (
    device_id     uuid PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE,
    collected_at  timestamptz NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    data          jsonb NOT NULL
);

-- Wiederherstellungsschlüssel: Envelope-Verschlüsselung.
-- key_enc = AES-256-GCM(DEK, Kennwort, AAD = Gerät|Schutzvorrichtung)
-- dek_enc = AES-256-GCM(aus dem Master-Key abgeleiteter Schlüssel, DEK, AAD = Datensatz-ID)
CREATE TABLE bitlocker_key (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- RESTRICT: ein Gerät mit hinterlegten Schlüsseln kann nicht versehentlich gelöscht werden
    device_id     uuid NOT NULL REFERENCES device(id) ON DELETE RESTRICT,
    mount         text NOT NULL,
    protector_id  text NOT NULL,                      -- GUID (Großbuchstaben, ohne Klammern)
    key_enc       bytea NOT NULL,
    dek_enc       bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- gesetzt, sobald das Gerät die Schutzvorrichtung nicht mehr meldet (z. B. nach Rotation)
    retired_at    timestamptz,
    revealed_count integer NOT NULL DEFAULT 0,
    last_revealed_at timestamptz,
    UNIQUE (device_id, protector_id)
);
CREATE INDEX bitlocker_key_protector_idx ON bitlocker_key (protector_id);

-- Aufträge aus Schnellaktionen (z. B. „Defender-Scan“ in den Gerätedetails):
-- ohne Aufgabe/Paket, Schritte stehen nur im signierten Manifest.
ALTER TABLE job DROP CONSTRAINT job_kind;
ALTER TABLE job ADD CONSTRAINT job_kind CHECK (
    ((task_version_id IS NULL) <> (bundle_id IS NULL))
    OR (source = 'action' AND task_version_id IS NULL AND bundle_id IS NULL));