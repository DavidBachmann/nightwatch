-- Coverage of each paired live feed. The collector writes it and the
-- operator view reads it. Times are UTC text; NULL means never. A request
-- is verified once it was stored and read back for the paired app and
-- environment. binding is a digest of the bound mapping and its routes; a
-- new binding starts the record again. The counts add up the lines since
-- the feed was paired. The last valid observation and completion are not
-- stored here: readers compute them from the feed's observations that are
-- no conflict, so a later conflict takes them back.
CREATE TABLE feeds (
    name                 TEXT PRIMARY KEY,
    fly_app              TEXT NOT NULL,
    environment          TEXT NOT NULL,
    binding              TEXT NOT NULL,
    paired_at            TEXT NOT NULL,
    connected            INTEGER NOT NULL DEFAULT 0,
    last_check_at        TEXT,
    last_message_at      TEXT,
    first_verified_at    TEXT,
    last_field_reject_at TEXT,
    last_evidence_ack_at TEXT,
    last_error           TEXT NOT NULL DEFAULT '',
    messages             INTEGER NOT NULL DEFAULT 0,
    stored               INTEGER NOT NULL DEFAULT 0,
    duplicates           INTEGER NOT NULL DEFAULT 0,
    conflicts            INTEGER NOT NULL DEFAULT 0,
    ignored              INTEGER NOT NULL DEFAULT 0,
    rejected             INTEGER NOT NULL DEFAULT 0,
    field_rejects        INTEGER NOT NULL DEFAULT 0,
    other_apps           INTEGER NOT NULL DEFAULT 0,
    dropped              INTEGER NOT NULL DEFAULT 0
);

-- Periods in which a feed may have lost lines: a disconnect, a stopped
-- collector, a full queue or a failed write. ended_at stays NULL until the
-- feed recovers, and the row stays after that. The collector updates a gap
-- by its id. lost counts the lines known to be lost, and is NULL when
-- nobody can know, as after a disconnect.
CREATE TABLE feed_gaps (
    id         INTEGER PRIMARY KEY,
    feed       TEXT NOT NULL REFERENCES feeds (name),
    reason     TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at   TEXT,
    lost       INTEGER
);
CREATE INDEX feed_gaps_open ON feed_gaps (feed, ended_at);

-- The coverage reads walk these backwards from the newest row of a feed
-- and stop at the first one that is no conflict.
CREATE INDEX observations_feed_received ON observations (feed, received_at);
CREATE INDEX observations_feed_completed ON observations (feed, completed_at);
