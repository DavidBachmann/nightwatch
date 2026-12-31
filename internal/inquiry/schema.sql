-- Times are TEXT in a fixed-width UTC layout, so text order is time order.
-- Every table is append-only. Triggers refuse updates and deletes, and a seal
-- row closes a snapshot or a subset to further inserts.

-- A snapshot keeps the identity rule and the reader's line counts.
-- owner_confirmed_unique is the owner's confirmation that request IDs are
-- unique. An observation names one unique request only when it has a
-- request ID and no ID scope, so a count is in requests only when the owner
-- confirmed uniqueness and every observation in its scope names a unique
-- request.
CREATE TABLE snapshots (
    snapshot_id            INTEGER PRIMARY KEY,
    source                 TEXT    NOT NULL,
    imported_at            TEXT    NOT NULL,
    owner_confirmed_unique INTEGER NOT NULL CHECK (owner_confirmed_unique IN (0, 1)),
    lines                  INTEGER NOT NULL,
    completions            INTEGER NOT NULL,
    accepted               INTEGER NOT NULL,
    ignored                INTEGER NOT NULL,
    rejected               INTEGER NOT NULL,
    duplicates             INTEGER NOT NULL,
    conflicts              INTEGER NOT NULL,
    possible_overlaps      INTEGER NOT NULL
);

-- A snapshot of a live feed's store says what the feed observed: every
-- completion in the span except in the gaps. It replaces the export edges.
-- Both rows go in before the seal.
CREATE TABLE snapshot_feeds (
    snapshot_id INTEGER PRIMARY KEY REFERENCES snapshots (snapshot_id),
    span_start  TEXT NOT NULL,
    span_end    TEXT NOT NULL
);

CREATE TABLE snapshot_gaps (
    snapshot_id INTEGER NOT NULL REFERENCES snapshot_feeds (snapshot_id),
    gap_start   TEXT NOT NULL,
    gap_end     TEXT NOT NULL
);

-- An exception is an observation that an earlier case already holds. A
-- prior window with an exception of a subset does not set its surge
-- baseline.
--
-- An unapproved observation is on a route that the owner has not approved.
-- No watch matches it, so a case led by it proposes none.
CREATE TABLE observations (
    snapshot_id     INTEGER NOT NULL REFERENCES snapshots (snapshot_id),
    seq             INTEGER NOT NULL,
    service         TEXT    NOT NULL,
    environment     TEXT    NOT NULL,
    time            TEXT    NOT NULL,
    arrived         TEXT,
    request_id      TEXT    NOT NULL,
    id_scope        TEXT    NOT NULL,
    operation       TEXT    NOT NULL,
    status          INTEGER NOT NULL,
    outcome         TEXT    NOT NULL CHECK (outcome IN ('success', 'denied', 'client_error', 'server_error')),
    region          TEXT    NOT NULL,
    instance        TEXT    NOT NULL,
    credential_ref  TEXT    NOT NULL,
    integration_ref TEXT    NOT NULL,
    tenant_ref      TEXT    NOT NULL,
    row_count       INTEGER,
    -- 0 when the source did not record which records the response held.
    records_listed  INTEGER NOT NULL CHECK (records_listed IN (0, 1)),
    exception       INTEGER NOT NULL DEFAULT 0 CHECK (exception IN (0, 1)),
    unapproved      INTEGER NOT NULL DEFAULT 0 CHECK (unapproved IN (0, 1)),
    PRIMARY KEY (snapshot_id, seq),
    UNIQUE (snapshot_id, id_scope, request_id)
) WITHOUT ROWID;
CREATE INDEX observations_time ON observations (snapshot_id, time);

CREATE TABLE observation_records (
    snapshot_id INTEGER NOT NULL,
    seq         INTEGER NOT NULL,
    record_ref  TEXT    NOT NULL,
    FOREIGN KEY (snapshot_id, seq) REFERENCES observations (snapshot_id, seq)
);
CREATE INDEX observation_records_observation ON observation_records (snapshot_id, seq);

CREATE TABLE snapshot_seals (
    snapshot_id  INTEGER PRIMARY KEY REFERENCES snapshots (snapshot_id),
    observations INTEGER NOT NULL
);

-- A focus can name one credential on its operation, so a case can lead with
-- the credential that a case led by the whole operation found on it.
--
-- A case compares its window with the windows one period, two periods and
-- so on earlier. A day gives the same clock interval on earlier dates. A
-- breadth rule compares the distinct records that a subset read with the
-- ordinary prior windows. A surge or breadth rule with a zero factor is off.
--
-- A case can lead with one named break of its window. An empty lead_kind
-- means the first break in rank order.
CREATE TABLE cases (
    case_id            TEXT    PRIMARY KEY,
    snapshot_id        INTEGER NOT NULL REFERENCES snapshot_seals (snapshot_id),
    source             TEXT    NOT NULL,
    service            TEXT    NOT NULL,
    environment        TEXT    NOT NULL,
    window_start       TEXT    NOT NULL,
    window_end         TEXT    NOT NULL,
    period_seconds     INTEGER NOT NULL DEFAULT 86400,
    surge_factor       INTEGER NOT NULL DEFAULT 0,
    surge_floor        INTEGER NOT NULL DEFAULT 0,
    breadth_factor     INTEGER NOT NULL DEFAULT 0,
    breadth_floor      INTEGER NOT NULL DEFAULT 0,
    lead_kind          TEXT    NOT NULL DEFAULT '',
    lead_operation     TEXT    NOT NULL DEFAULT '',
    lead_credential    TEXT    NOT NULL DEFAULT '',
    lead_no_credential INTEGER NOT NULL DEFAULT 0 CHECK (lead_no_credential IN (0, 1)),
    focus              TEXT    NOT NULL,
    focus_credential   TEXT    NOT NULL DEFAULT '',
    operator           TEXT    NOT NULL,
    rules              TEXT    NOT NULL, -- JSON array of approved watch rules
    created_at         TEXT    NOT NULL
);

-- Members go in first and the subset row last, in one transaction. The
-- subset row seals the membership. A NULL filter means no filter. A subset
-- with no_credential selects only the completions that name no credential.
CREATE TABLE subset_members (
    case_id TEXT    NOT NULL,
    ref     TEXT    NOT NULL,
    seq     INTEGER NOT NULL,
    PRIMARY KEY (case_id, ref, seq)
) WITHOUT ROWID;

CREATE TABLE subsets (
    case_id        TEXT    NOT NULL REFERENCES cases (case_id),
    ref            TEXT    NOT NULL,
    snapshot_id    INTEGER NOT NULL,
    window_start   TEXT    NOT NULL,
    window_end     TEXT    NOT NULL,
    operation      TEXT,
    credential_ref TEXT,
    no_credential  INTEGER NOT NULL DEFAULT 0 CHECK (no_credential IN (0, 1)),
    tenant_ref     TEXT,
    region         TEXT,
    members        INTEGER NOT NULL,
    PRIMARY KEY (case_id, ref)
);

-- A snapshot fact has no subset and no window.
CREATE TABLE evidence (
    case_id      TEXT    NOT NULL REFERENCES cases (case_id),
    evidence_id  TEXT    NOT NULL,
    snapshot_id  INTEGER NOT NULL,
    subset_ref   TEXT,
    metric       TEXT    NOT NULL,
    unit         TEXT    NOT NULL,
    window_start TEXT,
    window_end   TEXT,
    coverage     TEXT    NOT NULL,
    value        INTEGER,
    PRIMARY KEY (case_id, evidence_id),
    FOREIGN KEY (case_id, subset_ref) REFERENCES subsets (case_id, ref)
);

CREATE TRIGGER observations_sealed BEFORE INSERT ON observations
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER observation_records_sealed BEFORE INSERT ON observation_records
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER snapshot_feeds_sealed BEFORE INSERT ON snapshot_feeds
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER snapshot_gaps_sealed BEFORE INSERT ON snapshot_gaps
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER subset_members_sealed BEFORE INSERT ON subset_members
WHEN EXISTS (SELECT 1 FROM subsets WHERE case_id = NEW.case_id AND ref = NEW.ref)
BEGIN SELECT RAISE(ABORT, 'subset is sealed'); END;

CREATE TRIGGER snapshots_no_update BEFORE UPDATE ON snapshots BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshots_no_delete BEFORE DELETE ON snapshots BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER observations_no_update BEFORE UPDATE ON observations BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TRIGGER observations_no_delete BEFORE DELETE ON observations BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TRIGGER observation_records_no_update BEFORE UPDATE ON observation_records BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TRIGGER observation_records_no_delete BEFORE DELETE ON observation_records BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TRIGGER snapshot_feeds_no_update BEFORE UPDATE ON snapshot_feeds BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_feeds_no_delete BEFORE DELETE ON snapshot_feeds BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_gaps_no_update BEFORE UPDATE ON snapshot_gaps BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_gaps_no_delete BEFORE DELETE ON snapshot_gaps BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_seals_no_update BEFORE UPDATE ON snapshot_seals BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_seals_no_delete BEFORE DELETE ON snapshot_seals BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER cases_no_update BEFORE UPDATE ON cases BEGIN SELECT RAISE(ABORT, 'cases are immutable'); END;
CREATE TRIGGER cases_no_delete BEFORE DELETE ON cases BEGIN SELECT RAISE(ABORT, 'cases are immutable'); END;
CREATE TRIGGER subset_members_no_update BEFORE UPDATE ON subset_members BEGIN SELECT RAISE(ABORT, 'subsets are immutable'); END;
CREATE TRIGGER subset_members_no_delete BEFORE DELETE ON subset_members BEGIN SELECT RAISE(ABORT, 'subsets are immutable'); END;
CREATE TRIGGER subsets_no_update BEFORE UPDATE ON subsets BEGIN SELECT RAISE(ABORT, 'subsets are immutable'); END;
CREATE TRIGGER subsets_no_delete BEFORE DELETE ON subsets BEGIN SELECT RAISE(ABORT, 'subsets are immutable'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END;
