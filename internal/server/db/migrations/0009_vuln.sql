-- Schwachstellenmanagement: Schwachstellen aus Feeds (OSV, MSRC, NVD),
-- betroffene Pakete/KBs/CPE-Bereiche, Zuordnung zu Geräten.

CREATE TABLE vuln (
    id          text PRIMARY KEY,                 -- CVE-…; sonst Advisory-ID
    aliases     text[] NOT NULL DEFAULT '{}',
    summary     text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT 'unknown' CHECK (severity IN ('critical','high','medium','low','unknown')),
    cvss        numeric(3,1),
    published   timestamptz,
    modified    timestamptz,
    url         text NOT NULL DEFAULT ''
);

-- Linux: betroffene Quellpakete je Distribution (OSV), Bereiche [introduced, fixed)
CREATE TABLE vuln_pkg (
    vuln_id     text NOT NULL REFERENCES vuln(id) ON DELETE CASCADE,
    ecosystem   text NOT NULL,                    -- z. B. Debian:12, Ubuntu:24.04
    package     text NOT NULL,                    -- Quellpaket
    introduced  text NOT NULL DEFAULT '0',
    fixed       text NOT NULL DEFAULT '',         -- leer = (noch) kein Fix
    source      text NOT NULL,                    -- osv-debian | osv-ubuntu
    PRIMARY KEY (vuln_id, ecosystem, package, introduced, fixed)
);
CREATE INDEX vuln_pkg_lookup_idx ON vuln_pkg (ecosystem, package);

-- Windows: Schwachstelle behoben durch KB (MSRC)
CREATE TABLE vuln_kb (
    vuln_id     text NOT NULL REFERENCES vuln(id) ON DELETE CASCADE,
    kb          text NOT NULL,                    -- KB5050001
    PRIMARY KEY (vuln_id, kb)
);
CREATE INDEX vuln_kb_kb_idx ON vuln_kb (kb);

-- Drittsoftware: CPE-Bereiche (NVD)
CREATE TABLE vuln_cpe (
    vuln_id     text NOT NULL REFERENCES vuln(id) ON DELETE CASCADE,
    vendor      text NOT NULL,
    product     text NOT NULL,
    version     text NOT NULL DEFAULT '',         -- exakte Version (wenn kein Bereich)
    start_incl  text NOT NULL DEFAULT '',
    start_excl  text NOT NULL DEFAULT '',
    end_incl    text NOT NULL DEFAULT '',
    end_excl    text NOT NULL DEFAULT '',
    PRIMARY KEY (vuln_id, vendor, product, version, start_incl, start_excl, end_incl, end_excl)
);
CREATE INDEX vuln_cpe_product_idx ON vuln_cpe (vendor, product);

-- Zuordnung Softwarename -> CPE (für Drittsoftware; Vorgaben + eigene)
CREATE TABLE software_cpe (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    pattern     text NOT NULL CHECK (length(pattern) BETWEEN 1 AND 200),  -- regulärer Ausdruck, Groß/Klein egal
    vendor      text NOT NULL CHECK (length(vendor) BETWEEN 1 AND 100),
    product     text NOT NULL CHECK (length(product) BETWEEN 1 AND 100),
    builtin     boolean NOT NULL DEFAULT false,
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX software_cpe_uq ON software_cpe (lower(pattern), vendor, product);

INSERT INTO software_cpe (pattern, vendor, product, builtin) VALUES
 ('^7-Zip',                        '7-zip',              '7-zip',               true),
 ('^Notepad\+\+',                  'notepad-plus-plus',  'notepad\+\+',         true),
 ('^Google Chrome$',               'google',             'chrome',              true),
 ('^Microsoft Edge$',              'microsoft',          'edge_chromium',       true),
 ('^Mozilla Firefox',              'mozilla',            'firefox',             true),
 ('^Mozilla Thunderbird',          'mozilla',            'thunderbird',         true),
 ('^VLC media player',             'videolan',           'vlc_media_player',    true),
 ('^PuTTY',                        'putty',              'putty',               true),
 ('^WinRAR',                       'rarlab',             'winrar',              true),
 ('^KeePass Password Safe',        'keepass',            'keepass',             true),
 ('^FileZilla',                    'filezilla-project',  'filezilla_client',    true),
 ('^Wireshark',                    'wireshark',          'wireshark',           true),
 ('^LibreOffice',                  'libreoffice',        'libreoffice',         true),
 ('^Git$|^Git version',            'git-scm',            'git',                 true),
 ('^TeamViewer',                   'teamviewer',         'teamviewer',          true),
 ('^Foxit PDF Reader',             'foxit',              'pdf_reader',          true),
 ('^Adobe Acrobat Reader',         'adobe',              'acrobat_reader_dc',   true),
 ('^VMware Tools',                 'vmware',             'tools',               true),
 ('^WinSCP',                       'winscp',             'winscp',              true),
 ('^Zoom Workplace|^Zoom$',        'zoom',               'workplace',           true);

-- Stand der Feeds
CREATE TABLE vuln_feed (
    feed         text PRIMARY KEY,                -- osv-debian | osv-ubuntu | msrc | nvd
    last_run     timestamptz,
    last_success timestamptz,
    last_error   text NOT NULL DEFAULT '',
    items        integer NOT NULL DEFAULT 0,
    cursor       text NOT NULL DEFAULT ''         -- z. B. Stand je CPE (NVD)
);

-- Befunde je Gerät (wird beim Abgleich vollständig neu berechnet)
CREATE TABLE device_vuln (
    device_id    uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    vuln_id      text NOT NULL REFERENCES vuln(id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN ('package','kb','cpe')),
    confidence   text NOT NULL CHECK (confidence IN ('sicher','wahrscheinlich')),
    item         text NOT NULL,                   -- Paket, KB oder Softwarename
    installed    text NOT NULL DEFAULT '',        -- installierte Version
    fixed_by     text NOT NULL DEFAULT '',        -- Version bzw. KB; leer = kein Fix bekannt
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, vuln_id, item)
);
CREATE INDEX device_vuln_vuln_idx ON device_vuln (vuln_id);
