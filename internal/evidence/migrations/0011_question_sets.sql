-- The copy of requests that one question about a case is answered from. It
-- can be much larger than the copy of a watch case, and the detector checks
-- the answer at once, so the service deletes it after an hour.
CREATE TABLE question_sets (
    case_id     TEXT PRIMARY KEY REFERENCES cases (case_id),
    digest      TEXT NOT NULL,
    body        TEXT NOT NULL,
    received_at TEXT NOT NULL
);
