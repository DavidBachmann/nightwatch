-- The triage hold. The first page of a critical case waits in the outbox
-- while the detector checks the investigator's answer, and at most until
-- triage_until. triage_hold is '' for a page that never entered the hold,
-- 'held' while it waits, 'released' once it may go out and 'dropped' when
-- the detector's checks found that approved, signed work accounts for every
-- request. A dropped page keeps status 'failed', because the status
-- constraint cannot change without a copy of the table. triage_hold tells it
-- apart from a page that failed. triage_reason is the fixed code of the
-- decision, triage_decided_at its time and triage_evidence the JSON list of
-- the evidence IDs behind a drop. A watch's approval hold is independent:
-- a page that both hold goes out only when both release it.
ALTER TABLE deliveries ADD COLUMN triage_hold TEXT NOT NULL DEFAULT ''
    CHECK (triage_hold IN ('', 'held', 'released', 'dropped'));
ALTER TABLE deliveries ADD COLUMN triage_until TEXT NOT NULL DEFAULT '';
ALTER TABLE deliveries ADD COLUMN triage_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE deliveries ADD COLUMN triage_decided_at TEXT NOT NULL DEFAULT '';
ALTER TABLE deliveries ADD COLUMN triage_evidence TEXT NOT NULL DEFAULT '[]';
CREATE INDEX deliveries_triage_due ON deliveries (triage_until) WHERE triage_hold = 'held';

-- The detector's own scheduler checks of a case. The detector sends the request
-- refs of the case's reads, as its own events list them, to the evidence
-- service, which counts the requests with a response receipt and those
-- that a signed job receipt covers. The detector checks at detection, before
-- the investigator wakes, and again when the investigator's attempt ends
-- (stage decision). It keeps the first check of each stage. A check
-- accounts for the case when its status is ok, its coverage is complete
-- and every request has a response receipt and a signed job receipt. A
-- fixed rule would page unless the check accounts for the case. The rule
-- never decides a page in the default mode; the case view shows both
-- checks next to the detector's decision, so a receipt that arrived during the
-- wait counts for the rule. status is 'ok', or 'no_answer' when the
-- evidence service sent no usable answer.
-- The requests are the distinct request refs of the successful reads in
-- every window linked to the case; reads is the read count of those
-- windows, and version the incident version that the check saw. A check
-- with fewer requests than reads accounts for nothing, and a drop needs
-- the incident to keep the version of its check.
CREATE TABLE scheduler_checks (
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
    stage        TEXT NOT NULL CHECK (stage IN ('detection', 'decision')),
    checked_at   TEXT NOT NULL,
    evidence_id  TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL,
    coverage     TEXT NOT NULL DEFAULT '',
    requests     INTEGER NOT NULL DEFAULT 0,
    reads        INTEGER NOT NULL DEFAULT 0,
    with_receipt INTEGER NOT NULL DEFAULT 0,
    signed       INTEGER NOT NULL DEFAULT 0,
    version      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (incident_id, stage)
) WITHOUT ROWID;

-- The case requests come from the events of the case's windows.
CREATE INDEX events_credential_time ON events (credential_ref, observed_at);
