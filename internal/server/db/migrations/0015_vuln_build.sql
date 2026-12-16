-- Windows: Build, ab dem eine Schwachstelle behoben ist (MSRC). Windows meldet als
-- fehlend nur das neueste kumulative Update; erst der Vergleich mit dem installierten
-- Build zeigt auch die Schwachstellen der übersprungenen Monate.
CREATE TABLE vuln_build (
    vuln_id    text NOT NULL REFERENCES vuln(id) ON DELETE CASCADE,
    build      integer NOT NULL,             -- z. B. 26100
    server     boolean NOT NULL,             -- Windows Server oder Client (gleiche Build-Nummer)
    fixed_rev  integer NOT NULL,             -- behoben ab 26100.<fixed_rev>
    kb         text NOT NULL,
    PRIMARY KEY (vuln_id, build, server)
);
CREATE INDEX vuln_build_lookup_idx ON vuln_build (build, server, fixed_rev);

-- Microsoft-Daten beim nächsten Durchlauf neu laden, damit die Tabelle gefüllt wird.
UPDATE vuln_feed SET last_run = NULL WHERE feed = 'msrc';
