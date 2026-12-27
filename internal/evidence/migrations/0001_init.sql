-- Times are TEXT in a fixed-width UTC layout, so text order is time order.

CREATE TABLE response_receipts (
    id              INTEGER PRIMARY KEY,
    source          TEXT    NOT NULL,
    request_ref     TEXT    NOT NULL,
    credential_ref  TEXT    NOT NULL,
    integration_ref TEXT    NOT NULL,
    region_ref      TEXT    NOT NULL,
    observed_at     TEXT    NOT NULL,
    outcome         TEXT    NOT NULL,
    -- 0 when the collector could not list the records it returned.
    records_listed  INTEGER NOT NULL CHECK (records_listed IN (0, 1)),
    row_count       INTEGER,
    received_at     TEXT    NOT NULL,
    UNIQUE (source, request_ref)
);
CREATE INDEX response_receipts_credential_time ON response_receipts (credential_ref, observed_at);
CREATE INDEX response_receipts_request ON response_receipts (request_ref);

CREATE TABLE response_records (
    receipt_id INTEGER NOT NULL REFERENCES response_receipts (id),
    record_ref TEXT    NOT NULL
);
CREATE INDEX response_records_receipt ON response_records (receipt_id);

-- Only receipts with a verified signature reach this table.
CREATE TABLE job_receipts (
    id               INTEGER PRIMARY KEY,
    job_id           TEXT NOT NULL UNIQUE,
    job_kind         TEXT NOT NULL,
    approved_by      TEXT NOT NULL,
    credential_ref   TEXT NOT NULL,
    dataset_scope    TEXT NOT NULL,
    window_start     TEXT NOT NULL,
    window_end       TEXT NOT NULL,
    coverage_through TEXT NOT NULL,
    signed_at        TEXT NOT NULL,
    canonical        BLOB NOT NULL,
    signature        TEXT NOT NULL,
    received_at      TEXT NOT NULL
);

CREATE TABLE job_receipt_requests (
    job_receipt_id INTEGER NOT NULL REFERENCES job_receipts (id),
    request_ref    TEXT    NOT NULL,
    PRIMARY KEY (job_receipt_id, request_ref)
) WITHOUT ROWID;
CREATE INDEX job_receipt_requests_request ON job_receipt_requests (request_ref);

CREATE TABLE advisories (
    advisory_ref     TEXT PRIMARY KEY,
    provider         TEXT NOT NULL,
    product          TEXT NOT NULL,
    integration_refs TEXT NOT NULL, -- JSON array of strings
    window_start     TEXT NOT NULL,
    window_end       TEXT NOT NULL,
    issued_at        TEXT NOT NULL,
    title            TEXT NOT NULL,
    body             TEXT NOT NULL,
    loaded_at        TEXT NOT NULL
);

-- The first signal for a case fixes the credential the case is about.
CREATE TABLE cases (
    case_id         TEXT PRIMARY KEY,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE evidence (
    case_id      TEXT    NOT NULL,
    seq          INTEGER NOT NULL,
    kind         TEXT    NOT NULL,
    tool         TEXT    NOT NULL,
    status       TEXT    NOT NULL,
    coverage     TEXT    NOT NULL,
    truncated    INTEGER NOT NULL,
    error_code   TEXT    NOT NULL,
    gaps         TEXT    NOT NULL,
    request      TEXT    NOT NULL,
    strict       TEXT    NOT NULL,
    operator     TEXT    NOT NULL,
    grant_jti    TEXT    NOT NULL,
    collected_at TEXT    NOT NULL,
    PRIMARY KEY (case_id, seq)
);
CREATE INDEX evidence_grant ON evidence (grant_jti);

CREATE TABLE signals (
    case_id      TEXT    NOT NULL,
    window_start TEXT    NOT NULL,
    window_end   TEXT    NOT NULL,
    seq          INTEGER NOT NULL,
    payload      TEXT    NOT NULL, -- the strict projection, to spot a changed repeat
    PRIMARY KEY (case_id, window_start, window_end),
    FOREIGN KEY (case_id, seq) REFERENCES evidence (case_id, seq)
);

CREATE TABLE opaque_refs (
    case_id TEXT NOT NULL,
    kind    TEXT NOT NULL,
    value   TEXT NOT NULL,
    ref     TEXT NOT NULL,
    PRIMARY KEY (case_id, kind, value),
    UNIQUE (case_id, ref)
);

-- The last number minted per case and kind, so minting never counts rows.
CREATE TABLE opaque_ref_counters (
    case_id TEXT    NOT NULL,
    kind    TEXT    NOT NULL,
    last    INTEGER NOT NULL,
    PRIMARY KEY (case_id, kind)
);

CREATE TABLE audit (
    id             INTEGER PRIMARY KEY,
    at             TEXT    NOT NULL,
    action         TEXT    NOT NULL,
    actor          TEXT    NOT NULL,
    case_id        TEXT    NOT NULL,
    tool           TEXT    NOT NULL,
    role           TEXT    NOT NULL,
    status         TEXT    NOT NULL,
    evidence_id    TEXT    NOT NULL,
    fields         TEXT    NOT NULL, -- JSON array of strict field names returned
    response_bytes INTEGER NOT NULL,
    grant_jti      TEXT    NOT NULL,
    detail         TEXT    NOT NULL  -- JSON object
);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit rows are append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit rows are append-only'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only'); END;
