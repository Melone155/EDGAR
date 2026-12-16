-- Vom Administrator gesperrt (im Unterschied zu "ersetzt" nach einer
-- Neuinstallation): Das Gerät darf sich mit den allgemeinen
-- Installationspaketen nicht wieder anmelden.
ALTER TABLE device ADD COLUMN blocked boolean NOT NULL DEFAULT false;
UPDATE device d SET blocked = true WHERE revoked_at IS NOT NULL
    AND EXISTS (SELECT 1 FROM audit_log a WHERE a.action = 'device.revoked' AND a.target_id = d.id::text);

-- OS-Deployment: Adresse, an die die Antwortdateien ausgeliefert wurden.
ALTER TABLE osd_assignment ADD COLUMN answer_ip text NOT NULL DEFAULT '';
