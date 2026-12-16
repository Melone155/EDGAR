-- Agentlose Linux-Verwaltung über SSH.
--
-- Ein agentloses Gerät ist ein normaler Eintrag in device (mode = 'ssh'),
-- damit Inventar, Updates, Schwachstellen und Aufträge unverändert gelten.
-- Der Worker verbindet sich per SSH (Schlüssel je Gerät, Host-Key fest).

ALTER TABLE device ADD COLUMN mode text NOT NULL DEFAULT 'agent';
ALTER TABLE device ADD CONSTRAINT device_mode CHECK (mode IN ('agent','ssh'));

-- Abbruch laufender Ausführungen ohne Agent: der Worker prüft die Spalte.
ALTER TABLE execution ADD COLUMN cancel_requested_at timestamptz;

CREATE TABLE ssh_target (
    device_id        uuid PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE,
    address          text NOT NULL CHECK (length(address) BETWEEN 1 AND 255),
    port             integer NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    username         text NOT NULL CHECK (username ~ '^[a-z_][a-z0-9_.-]{0,31}$'),
    -- inventory: nur lesen (ohne Root); manage: Updates und Aufgaben (sudo bzw. root)
    level            text NOT NULL DEFAULT 'inventory' CHECK (level IN ('inventory','manage')),
    paused           boolean NOT NULL DEFAULT false,
    -- Ed25519-Seed des Client-Schlüssels: AES-256-GCM mit aus dem Master-Key
    -- abgeleitetem Schlüssel (Zweck ssh-client-key), AAD = device_id.
    -- NULL nach dem Sperren des Geräts.
    key_enc          bytea,
    public_key       text NOT NULL DEFAULT '',
    -- Schlüsselwechsel: neuer Schlüssel, bis er sich zum ersten Mal anmelden konnte
    next_key_enc     bytea,
    next_public_key  text NOT NULL DEFAULT '',
    -- Host-Key im authorized_keys-Format: bestätigt bzw. zuletzt gesehen (unbestätigt)
    host_key         text NOT NULL DEFAULT '',
    host_key_seen    text NOT NULL DEFAULT '',
    -- optional bei der Anlage angegebener Fingerabdruck (SHA256:…), bestätigt automatisch
    expected_fp      text NOT NULL DEFAULT '',
    tz_offset_min    integer NOT NULL DEFAULT 0,
    inventory_at     timestamptz,
    scan_at          timestamptz,
    inventory_requested boolean NOT NULL DEFAULT false,
    scan_requested   boolean NOT NULL DEFAULT false,
    last_window      text NOT NULL DEFAULT '',
    last_contact_at  timestamptz,
    last_error       text NOT NULL DEFAULT '',
    fail_count       integer NOT NULL DEFAULT 0,
    next_try_at      timestamptz,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
