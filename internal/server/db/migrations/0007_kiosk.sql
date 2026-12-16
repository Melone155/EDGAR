-- Software-Kiosk: Kategorien und Einträge. Ein Eintrag verweist auf eine
-- Aufgabe; ausgeführt wird immer deren aktuell freigegebene Version.
-- Branding liegt in setting (key 'kiosk.branding').

CREATE TABLE kiosk_category (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name_de     text NOT NULL CHECK (length(name_de) BETWEEN 1 AND 100),
    name_en     text NOT NULL DEFAULT '' CHECK (length(name_en) <= 100),
    sort        integer NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE kiosk_item (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    category_id     uuid NOT NULL REFERENCES kiosk_category(id) ON DELETE RESTRICT,
    task_id         uuid NOT NULL REFERENCES task(id),
    name_de         text NOT NULL CHECK (length(name_de) BETWEEN 1 AND 100),
    name_en         text NOT NULL DEFAULT '' CHECK (length(name_en) <= 100),
    description_de  text NOT NULL DEFAULT '' CHECK (length(description_de) <= 1000),
    description_en  text NOT NULL DEFAULT '' CHECK (length(description_en) <= 1000),
    icon            text NOT NULL DEFAULT 'box' CHECK (length(icon) <= 140000),  -- eingebautes Symbol oder data:image/...
    params          jsonb NOT NULL DEFAULT '{}',
    sort            integer NOT NULL DEFAULT 0,
    enabled         boolean NOT NULL DEFAULT true,
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX kiosk_item_category_idx ON kiosk_item (category_id);

-- Herkunft der Kiosk-Aufträge (welcher Eintrag, welcher Benutzer).
ALTER TABLE job ADD COLUMN kiosk_item_id uuid REFERENCES kiosk_item(id) ON DELETE SET NULL;
ALTER TABLE job ADD COLUMN kiosk_user text NOT NULL DEFAULT '';
CREATE INDEX job_source_idx ON job (source, created_at);
