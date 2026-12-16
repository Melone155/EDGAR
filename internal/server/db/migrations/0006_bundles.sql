-- Aufgabenpakete (Ersatz für Job Collections) und allgemeinere Aufträge.

CREATE TABLE task_bundle (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL,
    folder       text NOT NULL DEFAULT '',
    description  text NOT NULL DEFAULT '',
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    archived_at  timestamptz
);
CREATE UNIQUE INDEX task_bundle_name_uq ON task_bundle (lower(name)) WHERE archived_at IS NULL;

CREATE TABLE task_bundle_item (
    bundle_id          uuid NOT NULL REFERENCES task_bundle(id) ON DELETE CASCADE,
    pos                integer NOT NULL,
    task_id            uuid NOT NULL REFERENCES task(id),
    params             jsonb NOT NULL DEFAULT '{}',
    continue_on_error  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (bundle_id, pos)
);

-- Aufträge: Name, Bezeichnung und benötigte Dateien direkt am Auftrag,
-- damit Einzelaufgaben und Pakete gleich behandelt werden.
ALTER TABLE job
    ALTER COLUMN task_version_id DROP NOT NULL,
    ADD COLUMN bundle_id uuid REFERENCES task_bundle(id),
    ADD COLUMN name      text NOT NULL DEFAULT '',
    ADD COLUMN label     text NOT NULL DEFAULT '',
    ADD COLUMN stage     text NOT NULL DEFAULT 'released',
    ADD COLUMN files     text[] NOT NULL DEFAULT '{}';

UPDATE job j SET name = t.name, label = 'v' || v.version, stage = v.status, files = v.files
FROM task_version v JOIN task t ON t.id = v.task_id WHERE v.id = j.task_version_id;

ALTER TABLE job ADD CONSTRAINT job_kind CHECK ((task_version_id IS NULL) <> (bundle_id IS NULL));
