-- Aufgaben (Ersatz für Client Commands), Repository, Aufträge und Ausführungen.

-- Repository: inhaltsadressierte Dateien (Datei liegt unter data/repo/<sha256>).
CREATE TABLE repo_file (
    sha256       text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    name         text NOT NULL,
    folder       text NOT NULL DEFAULT '',
    size         bigint NOT NULL,
    description  text NOT NULL DEFAULT '',
    uploaded_by  text NOT NULL,
    uploaded_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE task (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL,
    folder       text NOT NULL DEFAULT '',
    description  text NOT NULL DEFAULT '',
    platforms    text[] NOT NULL,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    archived_at  timestamptz
);
CREATE UNIQUE INDEX task_name_uq ON task (lower(name)) WHERE archived_at IS NULL;

-- Versionen: draft (in Bearbeitung) -> test (nur Testgeräte) -> released.
-- Höchstens ein Entwurf, eine Testversion und eine freigegebene Version je Aufgabe.
CREATE TABLE task_version (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id      uuid NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    version      integer NOT NULL,
    status       text NOT NULL CHECK (status IN ('draft','test','released','archived')),
    steps        jsonb NOT NULL,
    files        text[] NOT NULL DEFAULT '{}',
    comment      text NOT NULL DEFAULT '',
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    test_by      text,
    test_at      timestamptz,
    released_by  text,
    released_at  timestamptz,
    UNIQUE (task_id, version)
);
CREATE UNIQUE INDEX task_version_one_draft    ON task_version (task_id) WHERE status = 'draft';
CREATE UNIQUE INDEX task_version_one_test     ON task_version (task_id) WHERE status = 'test';
CREATE UNIQUE INDEX task_version_one_released ON task_version (task_id) WHERE status = 'released';

-- Schlüssel, mit dem der Server Aufträge signiert (privat: Master-Key-verschlüsselt).
CREATE TABLE job_signing_key (
    id          integer PRIMARY KEY CHECK (id = 1),
    public_key  bytea NOT NULL,
    private_enc bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Ein Auftrag = Aufgabenversion auf eine Menge Geräte.
CREATE TABLE job (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_version_id  uuid NOT NULL REFERENCES task_version(id),
    params           jsonb NOT NULL DEFAULT '{}',
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    source           text NOT NULL DEFAULT 'admin'   -- admin | kiosk (später)
);

CREATE TABLE execution (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id         uuid NOT NULL REFERENCES job(id) ON DELETE CASCADE,
    device_id      uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    status         text NOT NULL CHECK (status IN ('pending','delivered','running','succeeded','failed','skipped','canceled','expired')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    delivered_at   timestamptz,
    started_at     timestamptz,
    finished_at    timestamptz,
    expires_at     timestamptz NOT NULL,
    message        text NOT NULL DEFAULT '',
    payload        text NOT NULL,   -- signiertes Auftragsmanifest (Base64)
    signature      text NOT NULL
);
CREATE INDEX execution_device_open_idx ON execution (device_id) WHERE status IN ('pending','delivered','running');
CREATE INDEX execution_job_idx ON execution (job_id);
CREATE INDEX execution_created_idx ON execution (created_at);

CREATE TABLE execution_log (
    execution_id  uuid NOT NULL REFERENCES execution(id) ON DELETE CASCADE,
    seq           integer NOT NULL,
    ts            timestamptz NOT NULL,
    step_id       text NOT NULL DEFAULT '',
    kind          text NOT NULL,          -- step.start | step.end | output | info | error | var
    status        text NOT NULL DEFAULT '',
    message       text NOT NULL DEFAULT '',
    data          jsonb,
    PRIMARY KEY (execution_id, seq)
);
