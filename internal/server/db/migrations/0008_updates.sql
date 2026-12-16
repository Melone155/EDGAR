-- Update-Management: Freigaberinge, Update-Katalog, Freigaben je Ring,
-- Zustand je Gerät. Quelle der Dateien bleibt Microsoft/WSUS bzw. apt.

CREATE TABLE patch_ring (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
    sort            integer NOT NULL DEFAULT 0,
    is_default      boolean NOT NULL DEFAULT false,       -- Geräte ohne Zuordnung
    auto_rules      jsonb NOT NULL DEFAULT '[]',          -- [{classifications:[...], delayDays:n}]
    maint_window    jsonb NOT NULL DEFAULT '{}',          -- Wartungsfenster {days:[1..7], start:"HH:MM", hours:n}
    reboot          text NOT NULL DEFAULT 'none' CHECK (reboot IN ('none','auto')),
    reboot_delay_min integer NOT NULL DEFAULT 15 CHECK (reboot_delay_min BETWEEN 0 AND 1440),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX patch_ring_name_uq ON patch_ring (lower(name));
CREATE UNIQUE INDEX patch_ring_default_uq ON patch_ring (is_default) WHERE is_default;

-- Standard-Ringe: Test -> Server -> Alle
INSERT INTO patch_ring (name, sort, is_default, auto_rules, maint_window, reboot) VALUES
 ('Test',   10, false, '[{"classifications":["Security","Critical","Definition"],"delayDays":0}]', '{"days":[1,2,3,4,5],"start":"12:00","hours":2}', 'auto'),
 ('Server', 20, false, '[{"classifications":["Security","Critical","Definition"],"delayDays":3}]', '{"days":[6],"start":"22:00","hours":4}', 'auto'),
 ('Alle',   30, true,  '[{"classifications":["Security","Critical","Definition"],"delayDays":7}]', '{"days":[1,2,3,4,5],"start":"12:00","hours":2}', 'none');

ALTER TABLE device ADD COLUMN patch_ring_id uuid REFERENCES patch_ring(id) ON DELETE SET NULL;

-- Katalog: ein Eintrag je Update (Windows: UpdateID) bzw. Paketversion (Linux).
CREATE TABLE update_item (
    id              text PRIMARY KEY,                    -- windows:<UpdateID> | linux:<paket>=<version>
    platform        text NOT NULL CHECK (platform IN ('windows','linux','darwin')),
    title           text NOT NULL,
    kb              text NOT NULL DEFAULT '',
    classification  text NOT NULL DEFAULT 'Update',      -- Security | Critical | Definition | Driver | Feature | Update | Upgrade
    severity        text NOT NULL DEFAULT '',
    size_bytes      bigint NOT NULL DEFAULT 0,
    released_at     timestamptz,
    first_seen      timestamptz NOT NULL DEFAULT now(),
    declined_at     timestamptz,
    declined_by     text
);
CREATE INDEX update_item_platform_idx ON update_item (platform, first_seen);

CREATE TABLE update_approval (
    update_id    text NOT NULL REFERENCES update_item(id) ON DELETE CASCADE,
    ring_id      uuid NOT NULL REFERENCES patch_ring(id) ON DELETE CASCADE,
    approved_by  text NOT NULL,                          -- Admin-Name oder "Regel"
    approved_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (update_id, ring_id)
);

-- Zustand je Gerät und Update.
CREATE TABLE device_update (
    device_id    uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    update_id    text NOT NULL REFERENCES update_item(id) ON DELETE CASCADE,
    state        text NOT NULL CHECK (state IN ('missing','installed','failed')),
    message      text NOT NULL DEFAULT '',
    last_seen    timestamptz NOT NULL DEFAULT now(),
    changed_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, update_id)
);
CREATE INDEX device_update_update_idx ON device_update (update_id, state);

-- Letzte Update-Suche je Gerät.
CREATE TABLE device_update_scan (
    device_id       uuid PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE,
    scanned_at      timestamptz NOT NULL,
    source          text NOT NULL DEFAULT '',             -- z. B. "Microsoft Update", "WSUS http://…", "apt"
    reboot_pending  boolean NOT NULL DEFAULT false,
    error           text NOT NULL DEFAULT ''
);
