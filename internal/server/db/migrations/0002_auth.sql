-- Anmeldung: Schutz gegen Passwort-Raten und TOTP-Wiederverwendung,
-- ausstehende TOTP-Einrichtung.

ALTER TABLE admin_user
    ADD COLUMN failed_logins    integer NOT NULL DEFAULT 0,
    ADD COLUMN locked_until     timestamptz,
    -- zuletzt akzeptierter TOTP-Zeitschritt (Codes <= diesem Wert werden abgelehnt)
    ADD COLUMN totp_last_step   bigint NOT NULL DEFAULT 0,
    -- TOTP-Schlüssel während der Einrichtung, bis der erste Code bestätigt ist
    ADD COLUMN totp_pending_enc bytea,
    -- true: Benutzer muss beim nächsten Login sein Passwort ändern
    ADD COLUMN must_change_password boolean NOT NULL DEFAULT false;
