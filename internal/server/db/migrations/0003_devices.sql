-- Geräte, Registrierung, Gerätezertifikate, Inventar.

-- Interne Geräte-CA (genau eine). Privater Schlüssel mit dem Master-Key
-- verschlüsselt.
CREATE TABLE pki_ca (
    id          integer PRIMARY KEY CHECK (id = 1),
    cert_pem    text NOT NULL,
    key_enc     bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Registrierungstokens: in der DB nur der SHA-256 des Tokens.
CREATE TABLE enrollment_token (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash   bytea NOT NULL UNIQUE,
    description  text NOT NULL DEFAULT '',
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    max_uses     integer NOT NULL CHECK (max_uses > 0),
    uses         integer NOT NULL DEFAULT 0,
    revoked_at   timestamptz
);

CREATE TABLE device (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname         text NOT NULL,
    os_family        text NOT NULL,
    os_name          text NOT NULL DEFAULT '',
    os_version       text NOT NULL DEFAULT '',
    arch             text NOT NULL DEFAULT '',
    agent_version    text NOT NULL DEFAULT '',
    machine_id       text NOT NULL DEFAULT '',
    enrolled_at      timestamptz NOT NULL DEFAULT now(),
    enrolled_token   uuid REFERENCES enrollment_token(id) ON DELETE SET NULL,
    last_seen_at     timestamptz,
    last_ip          text NOT NULL DEFAULT '',
    -- Widerrufen: Gerät darf sich nicht mehr verbinden.
    revoked_at       timestamptz,
    CONSTRAINT device_os_family CHECK (os_family IN ('windows','linux','darwin'))
);
CREATE INDEX device_hostname_idx ON device (lower(hostname));
CREATE INDEX device_machine_idx ON device (machine_id) WHERE machine_id <> '';

CREATE TABLE device_cert (
    serial       text PRIMARY KEY,           -- hex
    device_id    uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    revoked_at   timestamptz
);
CREATE INDEX device_cert_device_idx ON device_cert (device_id);

-- Aktuelles Inventar je Gerät (Historie folgt bei Bedarf).
CREATE TABLE device_inventory (
    device_id     uuid PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE,
    collected_at  timestamptz NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    data          jsonb NOT NULL
);
