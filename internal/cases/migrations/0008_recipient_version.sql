-- Every notifier receipt names the route that sent the message, slack or
-- resend, and the recipient version of that route: an HMAC of its
-- recipients with a key that only the notifier holds. The version changes
-- when the recipients change, and it never shows who they are. route and
-- recipient_version hold them. Receipts from before this migration have
-- neither, so both stay empty.
--
-- A notice is a fixed-text message to the primary route that names the
-- watches that need a new test page. Like a test page, it belongs to no
-- incident. Its payload holds the watch IDs as a JSON list. SQLite cannot
-- change a column constraint in place, so the table is copied. The only
-- references to deliveries are the test pages of watches. Foreign keys stay
-- on during a migration, so those references are set aside during the copy.
CREATE TEMP TABLE watch_test_pages AS SELECT id, test_page_id, enabled_test_page_id FROM watches;
UPDATE watches SET test_page_id = NULL, enabled_test_page_id = NULL;

CREATE TABLE deliveries_new (
    id                INTEGER PRIMARY KEY,
    incident_id       INTEGER REFERENCES incidents (id),
    update_no         INTEGER NOT NULL,
    destination       TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'failed')),
    severity          TEXT NOT NULL,
    symptom           TEXT NOT NULL,
    observed_at       TEXT NOT NULL,
    case_link         TEXT NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_try          TEXT NOT NULL,
    last_error        TEXT NOT NULL DEFAULT '',
    provider          TEXT NOT NULL DEFAULT '',
    provider_ref      TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    kind              TEXT NOT NULL DEFAULT 'page' CHECK (kind IN ('page', 'export', 'test', 'notice')),
    payload           BLOB,
    route             TEXT NOT NULL DEFAULT '',
    recipient_version TEXT NOT NULL DEFAULT '',
    CHECK ((kind IN ('test', 'notice')) = (incident_id IS NULL)),
    UNIQUE (incident_id, update_no, destination)
);

INSERT INTO deliveries_new (id, incident_id, update_no, destination, status, severity, symptom, observed_at,
    case_link, attempts, next_try, last_error, provider, provider_ref, created_at, updated_at, kind, payload)
SELECT id, incident_id, update_no, destination, status, severity, symptom, observed_at,
    case_link, attempts, next_try, last_error, provider, provider_ref, created_at, updated_at, kind, payload
FROM deliveries;

DROP TABLE deliveries;
ALTER TABLE deliveries_new RENAME TO deliveries;
CREATE INDEX deliveries_due ON deliveries (next_try) WHERE status = 'pending';

UPDATE watches SET
    test_page_id = (SELECT t.test_page_id FROM watch_test_pages t WHERE t.id = watches.id),
    enabled_test_page_id = (SELECT t.enabled_test_page_id FROM watch_test_pages t WHERE t.id = watches.id);
DROP TABLE watch_test_pages;

-- approved_route and approved_version come from the accepted test page
-- that allowed the latest enabling. Every page of the watch names them, and
-- so does the case file of a watch case when the route is resend. The
-- notifier sends them only while the route's recipients still have that
-- version. approval_refused holds the fixed code of a refusal, until an
-- operator enables the watch again after a new test page. The outbox holds
-- the watch's pages and case files while a refusal is stored, or while
-- approved_version is empty for a watch that was enabled. So a watch that
-- was enabled before this migration pages only after a new test page and
-- enabling. A watch that was never enabled holds nothing. hold_noticed is
-- the hold, as code and version, that the latest notice named for the
-- watch, so each new hold gets one notice.
ALTER TABLE watches ADD COLUMN approved_route TEXT NOT NULL DEFAULT '';
ALTER TABLE watches ADD COLUMN approved_version TEXT NOT NULL DEFAULT '';
ALTER TABLE watches ADD COLUMN approval_refused TEXT NOT NULL DEFAULT '';
ALTER TABLE watches ADD COLUMN hold_noticed TEXT NOT NULL DEFAULT '';
