-- A test page checks the page route from the detector to the provider without a
-- case. It goes through this outbox like every page, but it has no incident,
-- so incident_id becomes optional for the kind 'test' only. SQLite cannot
-- change a column constraint in place, so the table is copied.
CREATE TABLE deliveries_new (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER REFERENCES incidents (id),
    update_no    INTEGER NOT NULL,
    destination  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'failed')),
    severity     TEXT NOT NULL,
    symptom      TEXT NOT NULL,
    observed_at  TEXT NOT NULL,
    case_link    TEXT NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    next_try     TEXT NOT NULL,
    last_error   TEXT NOT NULL DEFAULT '',
    provider     TEXT NOT NULL DEFAULT '',
    provider_ref TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    kind         TEXT NOT NULL DEFAULT 'page' CHECK (kind IN ('page', 'export', 'test')),
    payload      BLOB,
    CHECK ((kind = 'test') = (incident_id IS NULL)),
    UNIQUE (incident_id, update_no, destination)
);

INSERT INTO deliveries_new (id, incident_id, update_no, destination, status, severity, symptom, observed_at,
    case_link, attempts, next_try, last_error, provider, provider_ref, created_at, updated_at, kind, payload)
SELECT id, incident_id, update_no, destination, status, severity, symptom, observed_at,
    case_link, attempts, next_try, last_error, provider, provider_ref, created_at, updated_at, kind, payload
FROM deliveries;

DROP TABLE deliveries;
ALTER TABLE deliveries_new RENAME TO deliveries;
CREATE INDEX deliveries_due ON deliveries (next_try) WHERE status = 'pending';
