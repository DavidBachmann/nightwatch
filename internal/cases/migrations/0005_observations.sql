-- Live observations from a paired log feed: one completed request each.
-- The collector writes them; the watch rules read them in id order. Columns
-- mirror observe.Observation. Times are UTC text, so text order is time
-- order. record_refs is a JSON array, or NULL when not recorded.
CREATE TABLE observations (
    id              INTEGER PRIMARY KEY,
    feed            TEXT NOT NULL,
    key             TEXT NOT NULL,
    source          TEXT NOT NULL,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    completed_at    TEXT NOT NULL,
    arrived_at      TEXT,
    received_at     TEXT NOT NULL,
    request_id      TEXT NOT NULL,
    id_scope        TEXT NOT NULL,
    operation       TEXT NOT NULL,
    status          INTEGER NOT NULL,
    outcome         TEXT NOT NULL,
    region          TEXT NOT NULL,
    instance        TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    tenant_ref      TEXT NOT NULL,
    rows            INTEGER,
    record_refs     TEXT,
    UNIQUE (feed, key)
);
CREATE INDEX observations_completed_at ON observations (completed_at);
