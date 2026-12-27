-- Times are UTC text in the fixed-width form 2006-01-02T15:04:05.000Z, so
-- text order is time order.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;
-- The installation ID prefixes every delivery key, so two databases never
-- send the notifier the same key.
INSERT INTO meta (key, value) VALUES ('installation_id', lower(hex(randomblob(16))));

CREATE TABLE events (
    id              INTEGER PRIMARY KEY,
    source          TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    observed_at     TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    request_ref     TEXT NOT NULL,
    region_ref      TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    UNIQUE (source, event_id)
);
CREATE INDEX events_received_at ON events (received_at);

-- Latest heartbeat per collector, by server clock.
CREATE TABLE collectors (
    source            TEXT PRIMARY KEY,
    last_heartbeat_at TEXT NOT NULL
);

-- pending is 1 until the rules have seen the window's latest count. A late
-- event sets it back to 1.
CREATE TABLE windows (
    id              INTEGER PRIMARY KEY,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    minute_start    TEXT NOT NULL,
    reads           INTEGER NOT NULL,
    pending         INTEGER NOT NULL DEFAULT 1,
    UNIQUE (service, environment, integration_ref, credential_ref, minute_start)
);
CREATE INDEX windows_pending ON windows (minute_start) WHERE pending = 1;

-- Credentials that produced windows but have no baseline. first_seen and
-- last_seen are window minute starts.
CREATE TABLE coverage_warnings (
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    evaluations     INTEGER NOT NULL,
    PRIMARY KEY (service, environment, integration_ref, credential_ref)
) WITHOUT ROWID;

CREATE TABLE window_regions (
    window_id  INTEGER NOT NULL REFERENCES windows (id),
    region_ref TEXT NOT NULL,
    PRIMARY KEY (window_id, region_ref)
) WITHOUT ROWID;

-- id is the number in the case ID, as in NW-42.
CREATE TABLE incidents (
    id              INTEGER PRIMARY KEY,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    signal          TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'moderate')),
    state           TEXT NOT NULL CHECK (state IN ('detected', 'triaging', 'investigating', 'reported', 'needs_human', 'resolved')),
    version         INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    opened_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
-- The fingerprint: one active incident per credential and signal family.
CREATE UNIQUE INDEX incidents_active_fingerprint
    ON incidents (service, environment, integration_ref, credential_ref, signal)
    WHERE state <> 'resolved';

CREATE TABLE incident_windows (
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    window_id   INTEGER NOT NULL REFERENCES windows (id),
    PRIMARY KEY (incident_id, window_id)
) WITHOUT ROWID;

CREATE TABLE jobs (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    step        TEXT NOT NULL CHECK (step IN ('triage', 'investigate')),
    status      TEXT NOT NULL DEFAULT 'pending',
    created_at  TEXT NOT NULL
);
CREATE INDEX jobs_pending ON jobs (created_at) WHERE status = 'pending';

-- The outbox. The message fields are fixed when the delivery is queued, so
-- every retry sends the same message.
CREATE TABLE deliveries (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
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
    UNIQUE (incident_id, update_no, destination)
);
CREATE INDEX deliveries_due ON deliveries (next_try) WHERE status = 'pending';

CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY,
    at       TEXT NOT NULL,
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT NOT NULL,
    result   TEXT NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;
