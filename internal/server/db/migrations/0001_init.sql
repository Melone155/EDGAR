-- Grundschema: Administratoren, Sitzungen, Audit-Log, Einstellungen.

CREATE TABLE admin_user (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username         text NOT NULL,
    display_name     text NOT NULL DEFAULT '',
    email            text NOT NULL DEFAULT '',
    -- Lokale Anmeldung: Argon2id-Hash im PHC-Format. NULL = nur SSO.
    password_hash    text,
    -- TOTP-Schlüssel, mit dem Master-Key verschlüsselt (AES-256-GCM).
    totp_secret_enc  bytea,
    totp_enabled     boolean NOT NULL DEFAULT false,
    -- SSO (OIDC): eindeutige Zuordnung über Aussteller + Subject.
    oidc_issuer      text,
    oidc_subject     text,
    is_active        boolean NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_login_at    timestamptz,
    CONSTRAINT admin_user_username_len CHECK (char_length(username) BETWEEN 2 AND 64),
    CONSTRAINT admin_user_oidc_pair CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL))
);
CREATE UNIQUE INDEX admin_user_username_uq ON admin_user (lower(username));
CREATE UNIQUE INDEX admin_user_oidc_uq ON admin_user (oidc_issuer, oidc_subject) WHERE oidc_issuer IS NOT NULL;

-- Sitzungen: Im Cookie steht ein zufälliger Wert, in der Datenbank nur
-- dessen SHA-256 (ein Datenbank-Leck verrät keine gültigen Sitzungen).
CREATE TABLE admin_session (
    id_hash        bytea PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES admin_user(id) ON DELETE CASCADE,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    -- false = Passwort korrekt, zweiter Faktor steht noch aus.
    mfa_passed     boolean NOT NULL DEFAULT false,
    auth_method    text NOT NULL,             -- 'local' | 'oidc'
    csrf_token     text NOT NULL,
    client_ip      text NOT NULL DEFAULT '',
    user_agent     text NOT NULL DEFAULT ''
);
CREATE INDEX admin_session_user_idx ON admin_session (user_id);
CREATE INDEX admin_session_expires_idx ON admin_session (expires_at);

-- Audit-Log: nur anhängen. Jeder Eintrag enthält den Hash des vorherigen
-- (Hash-Kette); nachträgliche Änderungen oder Löschungen werden erkennbar.
CREATE TABLE audit_log (
    seq          bigint PRIMARY KEY,
    ts           timestamptz NOT NULL,
    actor_type   text NOT NULL,              -- 'admin' | 'system' | 'agent'
    actor_id     text NOT NULL DEFAULT '',
    actor_name   text NOT NULL DEFAULT '',
    action       text NOT NULL,
    target_type  text NOT NULL DEFAULT '',
    target_id    text NOT NULL DEFAULT '',
    details      jsonb NOT NULL DEFAULT '{}'::jsonb,
    client_ip    text NOT NULL DEFAULT '',
    prev_hash    bytea NOT NULL,
    hash         bytea NOT NULL
);
CREATE INDEX audit_log_ts_idx ON audit_log (ts);
CREATE INDEX audit_log_actor_idx ON audit_log (actor_id, ts);

-- Änderungen und Löschungen am Audit-Log auf Datenbankebene verhindern.
-- (Löschen alter Einträge nach Aufbewahrungsfrist erfolgt später über eine
-- eigene, protokollierte Funktion mit Sicherungspunkt der Kette.)
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log ist unveränderlich';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

CREATE TABLE setting (
    key         text PRIMARY KEY,
    value       jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text NOT NULL DEFAULT ''
);
