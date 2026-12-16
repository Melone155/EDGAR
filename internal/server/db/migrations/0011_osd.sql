-- OS-Deployment: Rollout-Vorlagen, Zuweisungen (MAC/UUID), Ereignisse,
-- gesehene PXE-Clients, Status des OSD-Dienstes.

CREATE TABLE osd_template (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    os               text NOT NULL CHECK (os IN ('windows','ubuntu','debian')),
    boot_media       text NOT NULL,                 -- winpe/<name> bzw. linux/<name>
    image_media      text NOT NULL DEFAULT '',      -- windows/<name> (install.wim/esd); Linux leer
    image_index      integer NOT NULL DEFAULT 1 CHECK (image_index BETWEEN 1 AND 99),
    locale           text NOT NULL DEFAULT 'de-DE',
    keyboard         text NOT NULL DEFAULT 'de',
    timezone         text NOT NULL DEFAULT 'Europe/Berlin',
    admin_user       text NOT NULL DEFAULT 'lokaladmin',
    install_drivers  boolean NOT NULL DEFAULT true,  -- Windows: Treiber je Modell aus drivers/
    product_key      text NOT NULL DEFAULT '',      -- Windows: optional (z. B. KMS-Client-Schlüssel)
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE osd_assignment (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    mac              text NOT NULL DEFAULT '',      -- aa:bb:cc:dd:ee:ff
    uuid             text NOT NULL DEFAULT '',      -- SMBIOS-UUID (Großbuchstaben)
    hostname         text NOT NULL CHECK (length(hostname) BETWEEN 1 AND 63),
    template_id      uuid NOT NULL REFERENCES osd_template(id),
    state            text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','booting','installing','finalizing','done','failed','canceled')),
    progress         integer NOT NULL DEFAULT 0,
    message          text NOT NULL DEFAULT '',
    token_hash       bytea NOT NULL UNIQUE,         -- SHA-256 des Installations-Tokens
    secrets_enc      bytea NOT NULL,                -- verschlüsselt: Token, Kennwort, Registrierungstoken, ODJ
    answer_fetches   integer NOT NULL DEFAULT 0,
    client_ip        text NOT NULL DEFAULT '',
    enroll_token_id  uuid REFERENCES enrollment_token(id) ON DELETE SET NULL,
    device_id        uuid REFERENCES device(id) ON DELETE SET NULL,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    expires_at       timestamptz NOT NULL,
    CHECK (mac <> '' OR uuid <> '')
);
-- je MAC bzw. UUID höchstens eine offene Zuweisung
CREATE UNIQUE INDEX osd_assignment_mac_open ON osd_assignment (mac) WHERE mac <> '' AND state IN ('pending','booting','installing','finalizing');
CREATE UNIQUE INDEX osd_assignment_uuid_open ON osd_assignment (uuid) WHERE uuid <> '' AND state IN ('pending','booting','installing','finalizing');

CREATE TABLE osd_event (
    id             bigserial PRIMARY KEY,
    assignment_id  uuid NOT NULL REFERENCES osd_assignment(id) ON DELETE CASCADE,
    at             timestamptz NOT NULL DEFAULT now(),
    stage          text NOT NULL,
    message        text NOT NULL DEFAULT ''
);
CREATE INDEX osd_event_assignment_idx ON osd_event (assignment_id, id);

-- PXE-Clients ohne Zuweisung (zum Übernehmen in eine Zuweisung)
CREATE TABLE osd_seen (
    mac        text PRIMARY KEY,
    uuid       text NOT NULL DEFAULT '',
    arch       integer NOT NULL DEFAULT 0,
    vendor     text NOT NULL DEFAULT '',
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    count      integer NOT NULL DEFAULT 1
);
