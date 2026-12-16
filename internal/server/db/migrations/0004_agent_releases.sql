-- Signierte Agent-Versionen und stufenweise Freigabe.

CREATE TABLE agent_release (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version            text NOT NULL,
    os                 text NOT NULL,
    arch               text NOT NULL,
    format             text NOT NULL,
    file_name          text NOT NULL,
    sha256             text NOT NULL,
    size               bigint NOT NULL,
    -- exakt die signierten Bytes (Base64) und die Signatur, unverändert an
    -- die Agenten weitergegeben; die Agenten prüfen selbst.
    signed_payload     text NOT NULL,
    signature          text NOT NULL,
    key_id             text NOT NULL,
    uploaded_by        text NOT NULL,
    uploaded_at        timestamptz NOT NULL DEFAULT now(),
    -- none = nicht verteilt, test = nur Ring "test", all = alle Geräte
    rollout            text NOT NULL DEFAULT 'none' CHECK (rollout IN ('none','test','all')),
    rollout_changed_at timestamptz,
    UNIQUE (os, arch, version)
);

ALTER TABLE device
    ADD COLUMN update_ring text NOT NULL DEFAULT 'standard' CHECK (update_ring IN ('standard','test'));
