-- What opens a case of a watch. outcome is the outcome of the requests that
-- count, or any. trigger_count of them must complete within trigger_minutes,
-- which is 0 for a single request.
DROP INDEX watches_connected_rule;
ALTER TABLE watches DROP COLUMN outcome;
ALTER TABLE watches ADD COLUMN outcome TEXT NOT NULL DEFAULT 'success'
    CHECK (outcome IN ('success', 'denied', 'client_error', 'server_error', 'any'));
ALTER TABLE watches ADD COLUMN trigger_count INTEGER NOT NULL DEFAULT 1 CHECK (trigger_count BETWEEN 1 AND 1000);
ALTER TABLE watches ADD COLUMN trigger_minutes INTEGER NOT NULL DEFAULT 0 CHECK (trigger_minutes BETWEEN 0 AND 60);
-- Two connected watches never match the same request. The index cannot see
-- that any covers every outcome, so the code that adds a watch checks that.
CREATE UNIQUE INDEX watches_connected_rule
    ON watches (source, service, environment, operation, credential_ref, outcome)
    WHERE disconnected_at = '';

-- A watch reads the requests that can match it by completion time, each time
-- that a new one arrives.
CREATE INDEX observations_matchable
    ON observations (source, service, environment, operation, outcome, completed_at, credential_ref)
    WHERE conflict = 0 AND history_id IS NULL AND unapproved = 0;
