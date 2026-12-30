-- Job leases. A job is due when its status is pending and lease_until is not
-- in the future. A claim moves lease_until to the end of the lease and sets
-- leased, and a failed attempt moves lease_until to the next try. fence
-- counts claims: only the claim that holds the current fence can record a
-- result. last_sent_at is when the detector last sent the job to the
-- investigator, which may still run it. status is pending, done, failed or
-- cancelled.
ALTER TABLE jobs ADD COLUMN lease_until TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN leased INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN fence INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN last_sent_at TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';
CREATE INDEX jobs_due ON jobs (lease_until) WHERE status = 'pending';

-- The signal of a job: the window that opened the incident, with its counts
-- and the baseline's expected counts when the job was queued. Late events
-- and config changes can still change them, but the evidence service
-- refuses a second, different signal for the same window, so every attempt
-- must send the same counts. Jobs from before this migration expect 0.
ALTER TABLE jobs ADD COLUMN window_id INTEGER REFERENCES windows (id);
ALTER TABLE jobs ADD COLUMN signal_reads INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN signal_regions INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN signal_expected_requests INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN signal_expected_regions INTEGER NOT NULL DEFAULT 0;
UPDATE jobs SET window_id = (SELECT MIN(window_id) FROM incident_windows WHERE incident_id = jobs.incident_id);
UPDATE jobs SET
    signal_reads = COALESCE((SELECT reads FROM windows WHERE id = jobs.window_id), 0),
    signal_regions = (SELECT COUNT(*) FROM window_regions WHERE window_id = jobs.window_id);

-- The investigator's answer that the detector accepted for a job, at most one per
-- job. report, triage, trace and usage hold the answer as received.
-- displayed_report is the report operators see: the received one, or the
-- deterministic one when the detector rejected it. problems lists the fields
-- that failed the detector's check.
CREATE TABLE job_results (
    id               INTEGER PRIMARY KEY,
    job_id           INTEGER NOT NULL UNIQUE REFERENCES jobs (id),
    attempt          INTEGER NOT NULL,
    status           TEXT NOT NULL,
    report           TEXT NOT NULL DEFAULT '',
    triage           TEXT NOT NULL DEFAULT '',
    trace            TEXT NOT NULL DEFAULT '',
    usage            TEXT NOT NULL DEFAULT '',
    verification     TEXT NOT NULL CHECK (verification IN ('verified', 'rejected', 'unverified')),
    problems         TEXT NOT NULL DEFAULT '[]',
    displayed_report TEXT NOT NULL DEFAULT '',
    received_at      TEXT NOT NULL
);

ALTER TABLE incidents ADD COLUMN assessment TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN acknowledged_at TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN acknowledged_by TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN resolved_at TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN resolved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN resolution TEXT NOT NULL DEFAULT '';

-- A page goes to POST /v1/deliver, an export to POST /v1/export.
ALTER TABLE deliveries ADD COLUMN kind TEXT NOT NULL DEFAULT 'page' CHECK (kind IN ('page', 'export'));
