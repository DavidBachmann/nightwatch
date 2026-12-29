-- The sessions that an application started, from its own session records.
-- A session ref is opaque: "sess-" and 16 lowercase hex characters. The
-- account ref is the application's opaque ref of the account that signed
-- in. The request ref names the sign-in request, and region refs and
-- request refs are private: only the operator projection shows them.
-- A repeat of the same sign-in request is a duplicate.
CREATE TABLE sessions (
    id          INTEGER PRIMARY KEY,
    source      TEXT NOT NULL,
    session_ref TEXT NOT NULL UNIQUE,
    account_ref TEXT NOT NULL,
    request_ref TEXT NOT NULL,
    region_ref  TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    received_at TEXT NOT NULL,
    UNIQUE (source, request_ref)
);
CREATE INDEX sessions_started ON sessions (started_at);
CREATE INDEX sessions_account ON sessions (source, account_ref, started_at);

-- One request that named a session, also one that the application refused
-- because the session had expired or was invalidated. Operations are
-- private: only the operator projection shows them.
CREATE TABLE session_requests (
    id             INTEGER PRIMARY KEY,
    source         TEXT    NOT NULL,
    session_ref    TEXT    NOT NULL,
    request_ref    TEXT    NOT NULL,
    operation      TEXT    NOT NULL,
    status         INTEGER NOT NULL,
    outcome        TEXT    NOT NULL,
    observed_at    TEXT    NOT NULL,
    row_count      INTEGER NOT NULL,
    -- 0 when the application could not list the records it returned.
    records_listed INTEGER NOT NULL CHECK (records_listed IN (0, 1)),
    received_at    TEXT    NOT NULL,
    UNIQUE (source, request_ref)
);
CREATE INDEX session_requests_session ON session_requests (source, session_ref, observed_at);

CREATE TABLE session_request_records (
    session_request_id INTEGER NOT NULL REFERENCES session_requests (id),
    record_ref         TEXT    NOT NULL
);
CREATE INDEX session_request_records_request ON session_request_records (session_request_id);
