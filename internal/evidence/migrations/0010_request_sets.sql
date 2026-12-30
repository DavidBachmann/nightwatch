-- The frozen copy of requests that a watch case answers from. A case has one
-- copy, and it never changes.
CREATE TABLE request_sets (
    case_id     TEXT PRIMARY KEY REFERENCES cases (case_id),
    digest      TEXT NOT NULL,
    body        TEXT NOT NULL, -- the encoded set; it holds real callers and record refs
    received_at TEXT NOT NULL
);

CREATE TRIGGER request_sets_no_update BEFORE UPDATE ON request_sets
BEGIN SELECT RAISE(ABORT, 'request sets do not change'); END;
CREATE TRIGGER request_sets_no_delete BEFORE DELETE ON request_sets
BEGIN SELECT RAISE(ABORT, 'request sets do not change'); END;
