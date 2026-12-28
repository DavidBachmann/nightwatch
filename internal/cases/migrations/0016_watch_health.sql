-- The evidence monitor of the watches. For each connected watch in
-- observe-only or enabled mode, each condition of the monitor reads the
-- watch's successful completions in ID order and records what it found.
-- state is unknown before the first such completion, then ok or degraded.
-- recent is the window: one character per completion, oldest first, '1'
-- when the completion fails the condition and '0' when it passes, for at
-- most the configured number of latest completions. since is the
-- completion time of the completion at which the condition found its
-- state. gap_start and gap_end bound the latest degraded episode, and
-- gap_end stays '' while it lasts. gaps counts the episodes. cursor is the
-- ID of the last observation that the condition read. noticed is 1 while
-- the degraded notice of the current episode is queued, so an episode gets
-- one notice and one recovery notice. The reading, the record and any
-- notice commit together, so a restart neither repeats nor loses a notice.
CREATE TABLE watch_health (
    watch_id   INTEGER NOT NULL REFERENCES watches (id),
    condition  TEXT NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('unknown', 'ok', 'degraded')),
    recent     TEXT NOT NULL DEFAULT '',
    since      TEXT NOT NULL DEFAULT '',
    gap_start  TEXT NOT NULL DEFAULT '',
    gap_end    TEXT NOT NULL DEFAULT '',
    gaps       INTEGER NOT NULL DEFAULT 0,
    cursor     INTEGER NOT NULL,
    noticed    INTEGER NOT NULL DEFAULT 0 CHECK (noticed IN (0, 1)),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (watch_id, condition)
) WITHOUT ROWID;

-- watch_id names the watch of a notice about that one watch. Such a notice
-- carries the watch's page approval in approved_route and approved_version,
-- and the outbox holds it while it holds the watch's pages. Every other
-- notice, page and case file leaves it NULL: the page or case file of a
-- watch case finds its watch through its incident.
ALTER TABLE deliveries ADD COLUMN watch_id INTEGER REFERENCES watches (id);
CREATE INDEX deliveries_watch ON deliveries (watch_id) WHERE watch_id IS NOT NULL;
