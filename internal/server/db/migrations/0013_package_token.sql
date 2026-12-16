-- Registrierungsschlüssel der Installationspakete (MSI/.deb mit eingebauter
-- Registrierung). Höchstens einer ist gültig.
ALTER TABLE enrollment_token ADD COLUMN package boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX enrollment_token_package_idx ON enrollment_token (package) WHERE package AND revoked_at IS NULL;
