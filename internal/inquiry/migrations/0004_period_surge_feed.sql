-- A case compares its window with the windows one period, two periods and
-- so on earlier. A day gives the same clock interval on earlier dates. A
-- surge rule with a zero factor is off.
ALTER TABLE cases ADD COLUMN period_seconds INTEGER NOT NULL DEFAULT 86400;
ALTER TABLE cases ADD COLUMN surge_factor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cases ADD COLUMN surge_floor INTEGER NOT NULL DEFAULT 0;

-- A case can lead with one named break of its window. Empty means the
-- first break in rank order.
ALTER TABLE cases ADD COLUMN lead_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE cases ADD COLUMN lead_operation TEXT NOT NULL DEFAULT '';
ALTER TABLE cases ADD COLUMN lead_credential TEXT NOT NULL DEFAULT '';
ALTER TABLE cases ADD COLUMN lead_no_credential INTEGER NOT NULL DEFAULT 0 CHECK (lead_no_credential IN (0, 1));

-- A subset with no_credential selects only the completions that name no
-- credential.
ALTER TABLE subsets ADD COLUMN no_credential INTEGER NOT NULL DEFAULT 0 CHECK (no_credential IN (0, 1));

-- An exception is an observation that an earlier case already holds. A
-- prior window with an exception of a subset does not set its surge
-- baseline.
ALTER TABLE observations ADD COLUMN exception INTEGER NOT NULL DEFAULT 0 CHECK (exception IN (0, 1));

-- An unapproved observation is on a route that the owner has not approved.
-- No watch matches it, so a case led by it proposes none.
ALTER TABLE observations ADD COLUMN unapproved INTEGER NOT NULL DEFAULT 0 CHECK (unapproved IN (0, 1));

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

CREATE TRIGGER snapshot_feeds_sealed BEFORE INSERT ON snapshot_feeds
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER snapshot_gaps_sealed BEFORE INSERT ON snapshot_gaps
WHEN EXISTS (SELECT 1 FROM snapshot_seals WHERE snapshot_id = NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'snapshot is sealed'); END;

CREATE TRIGGER snapshot_feeds_no_update BEFORE UPDATE ON snapshot_feeds BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_feeds_no_delete BEFORE DELETE ON snapshot_feeds BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_gaps_no_update BEFORE UPDATE ON snapshot_gaps BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
CREATE TRIGGER snapshot_gaps_no_delete BEFORE DELETE ON snapshot_gaps BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
