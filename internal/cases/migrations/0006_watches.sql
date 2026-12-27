-- Exact-operation watches that an operator added. A watch matches a
-- successful completion of one operation in one app and environment, by
-- one credential, or by any caller when credential_ref is empty. This
-- table holds explicit watches only. Learned suggestions get a table of
-- their own, and a suggestion becomes a watch only when an operator adds
-- it.
--
-- mode is observe_only, enabled or paused. start_after is the highest
-- observation ID when the watch was added or last changed mode: the watch
-- evaluates only later observations, so history never pages. A mode change
-- first applies the old mode to the observations up to that ID. pages_after is the
-- highest observation ID when the watch was last enabled: only a later
-- match may page, so a match stored before the operator's consent stays
-- observe-only, even when the evaluation reads it late. test_page_id is
-- the latest test page that an operator sent for the watch, and
-- enabled_test_page_id is the accepted test page that allowed enabling.
-- last_in_scope_at is the completion time of the latest observation from
-- the watch's app and environment, of any operation. A disconnected watch
-- keeps its row, so its cases keep their scope.
CREATE TABLE watches (
    id                   INTEGER PRIMARY KEY,
    source               TEXT NOT NULL,
    service              TEXT NOT NULL,
    environment          TEXT NOT NULL,
    operation            TEXT NOT NULL,
    credential_ref       TEXT NOT NULL,
    outcome              TEXT NOT NULL CHECK (outcome = 'success'),
    mapping_version      INTEGER NOT NULL,
    mode                 TEXT NOT NULL CHECK (mode IN ('observe_only', 'enabled', 'paused')),
    start_after          INTEGER NOT NULL,
    pages_after          INTEGER NOT NULL DEFAULT 0,
    created_by          TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    test_page_id         INTEGER REFERENCES deliveries (id),
    enabled_test_page_id INTEGER REFERENCES deliveries (id),
    enabled_by           TEXT NOT NULL DEFAULT '',
    enabled_at           TEXT NOT NULL DEFAULT '',
    last_in_scope_at     TEXT NOT NULL DEFAULT '',
    disconnected_by      TEXT NOT NULL DEFAULT '',
    disconnected_at      TEXT NOT NULL DEFAULT '',
    updated_at           TEXT NOT NULL
);
-- Two connected watches never hold the same rule, so one match never opens
-- two cases.
CREATE UNIQUE INDEX watches_connected_rule
    ON watches (source, service, environment, operation, credential_ref)
    WHERE disconnected_at = '';

-- The ID of the last observation that the watch evaluation read. It moves
-- in the transaction that records the matches, so a restart neither
-- repeats nor skips an observation.
CREATE TABLE watch_cursor (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    observation_id INTEGER NOT NULL
);
INSERT INTO watch_cursor (id, observation_id) VALUES (1, (SELECT COALESCE(MAX(id), 0) FROM observations));

-- A watch case belongs to one watch, and one case per watch is active at a
-- time. watch_matches counts its matching observations, and first_seen and
-- last_seen hold the completion times of its first and last match.
ALTER TABLE incidents ADD COLUMN watch_id INTEGER REFERENCES watches (id);
ALTER TABLE incidents ADD COLUMN watch_matches INTEGER NOT NULL DEFAULT 0;
DROP INDEX incidents_active_fingerprint;
CREATE UNIQUE INDEX incidents_active_fingerprint
    ON incidents (service, environment, integration_ref, credential_ref, signal)
    WHERE state <> 'resolved' AND watch_id IS NULL;
CREATE UNIQUE INDEX incidents_active_watch
    ON incidents (watch_id)
    WHERE state <> 'resolved' AND watch_id IS NOT NULL;

-- The observations that a watch case matched. The key stops one
-- observation from counting twice in a case. A match whose observation
-- later turns out to conflict stays here, so the case can show it, and
-- leaves the case's definitive count.
CREATE TABLE incident_observations (
    incident_id    INTEGER NOT NULL REFERENCES incidents (id),
    observation_id INTEGER NOT NULL REFERENCES observations (id),
    PRIMARY KEY (incident_id, observation_id)
) WITHOUT ROWID;
CREATE INDEX incident_observations_observation ON incident_observations (observation_id);

-- The watch preview lists the apps and operations that the feeds
-- delivered, and the watch list counts conflicts in a watch's scope.
CREATE INDEX observations_scope ON observations (source, service, environment, operation);
CREATE INDEX observations_conflicted ON observations (id) WHERE conflict = 1;
