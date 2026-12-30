-- A history import holds approved observations that an operator read from
-- a log export on their own computer, as the earlier traffic of a paired
-- feed. They count for baselines only: they never open a case, never match
-- a watch and never verify a feed. binding is the digest of the feed's
-- pairing when it was imported; a baseline reads only imports of the
-- current pairing. first_at and last_at are the completion times of the
-- first and last stored observation. skipped counts the observations that
-- completed at or after the pairing's first live observation, which the
-- live feed covers.
CREATE TABLE history_imports (
    id          INTEGER PRIMARY KEY,
    feed        TEXT NOT NULL,
    binding     TEXT NOT NULL,
    first_at    TEXT NOT NULL,
    last_at     TEXT NOT NULL,
    lines       INTEGER NOT NULL,
    stored      INTEGER NOT NULL,
    duplicates  INTEGER NOT NULL,
    conflicts   INTEGER NOT NULL,
    skipped     INTEGER NOT NULL,
    imported_by TEXT NOT NULL,
    imported_at TEXT NOT NULL
);
CREATE INDEX history_imports_feed ON history_imports (feed, binding, first_at);

-- The stretches of an import that hold lines. A time between two lines
-- further apart than the baseline window is a hole: the export may miss
-- it, so it is not observed. A completion that the store already held is
-- a hole too, because the current pairing may not read it.
CREATE TABLE history_spans (
    import_id INTEGER NOT NULL REFERENCES history_imports (id),
    start_at  TEXT NOT NULL,
    end_at    TEXT NOT NULL
);
CREATE INDEX history_spans_import ON history_spans (import_id, start_at);

-- history_id is the import of a history observation, and NULL for a live
-- one. unapproved is 1 for a valid route template outside the feed's
-- approved routes, which only a feed that opts in to new routes stores: the
-- baseline sees it, and no watch matches it.
ALTER TABLE observations ADD COLUMN history_id INTEGER REFERENCES history_imports (id);
ALTER TABLE observations ADD COLUMN unapproved INTEGER NOT NULL DEFAULT 0 CHECK (unapproved IN (0, 1));

-- excluded counts the completions on a route outside the binding, which a
-- feed counts and never stores.
ALTER TABLE feeds ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0;

-- Where the baseline evaluation of each feed stands. window_end is the end
-- of the last evaluated window, where the next one starts. The evaluation
-- of a window and the move of its cursor commit together, so a restart
-- neither repeats nor skips a window. The last_ columns describe the last
-- evaluated window: its start, its first headline kind, how many prior
-- windows were fully observed and how many ordinary, whether a gap
-- overlapped it, why it opened nothing when it could not be checked, and
-- the counts whose surge baseline was still learning, as JSON. failed
-- counts the windows whose case failed its check, and skipped the windows
-- with more rows than the evaluation may copy, which it counted in SQL
-- instead. truncated counts the windows with more breaks than one window
-- opens cases for, and last_dropped the breaks that the last window
-- dropped.
CREATE TABLE baseline_cursor (
    feed            TEXT PRIMARY KEY,
    window_end      TEXT NOT NULL,
    last_start      TEXT,
    last_kind       TEXT NOT NULL DEFAULT '',
    last_full       INTEGER NOT NULL DEFAULT 0,
    last_ordinary   INTEGER NOT NULL DEFAULT 0,
    last_partial    INTEGER NOT NULL DEFAULT 0,
    last_reason     TEXT NOT NULL DEFAULT '',
    last_learning   TEXT NOT NULL DEFAULT '[]',
    failed_windows  INTEGER NOT NULL DEFAULT 0,
    last_failed_at  TEXT,
    skipped_windows INTEGER NOT NULL DEFAULT 0,
    last_skipped_at TEXT,
    truncated_windows INTEGER NOT NULL DEFAULT 0,
    last_truncated_at TEXT,
    last_dropped    INTEGER NOT NULL DEFAULT 0,
    evaluated_at    TEXT,
    started_at      TEXT NOT NULL
);

-- Each pairing of a feed that the baseline saw: its binding, its lineage
-- (the digest of the app, the environment and the mapping, without the
-- routes), its approved routes as a sorted JSON list, and when it started.
-- A pairing that keeps the lineage and only adds routes extends the
-- pairing before it, so the routes that were approved already keep their
-- earlier windows.
CREATE TABLE baseline_pairings (
    feed      TEXT NOT NULL,
    binding   TEXT NOT NULL,
    lineage   TEXT NOT NULL,
    routes    TEXT NOT NULL,
    paired_at TEXT NOT NULL,
    PRIMARY KEY (feed, binding, paired_at)
);

-- A baseline case belongs to one feed and one break: its signal, its
-- operation and its credential. no_credential marks a break of the
-- operation's completions that name no credential. It is detected and
-- waits for triage: no job and no page belong to it.
ALTER TABLE incidents ADD COLUMN baseline_feed TEXT;
ALTER TABLE incidents ADD COLUMN operation TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN no_credential INTEGER NOT NULL DEFAULT 0 CHECK (no_credential IN (0, 1));
DROP INDEX incidents_active_fingerprint;
CREATE UNIQUE INDEX incidents_active_fingerprint
    ON incidents (service, environment, integration_ref, credential_ref, signal)
    WHERE state <> 'resolved' AND watch_id IS NULL AND baseline_feed IS NULL;
-- One open case per break. A volume surge is an event, so a surge that
-- does not continue from a recent surge window opens a case of its own.
CREATE UNIQUE INDEX incidents_active_baseline
    ON incidents (baseline_feed, signal, operation, credential_ref)
    WHERE state <> 'resolved' AND baseline_feed IS NOT NULL AND signal <> 'baseline_volume_surge';

-- Each window that a baseline case holds, with its verified case as JSON
-- and as text. members counts the case's observations from this window.
-- counted marks a window with more rows than one evaluation may copy:
-- The detector counted it in SQL, so no verified case stands behind it.
CREATE TABLE baseline_findings (
    id             INTEGER PRIMARY KEY,
    incident_id    INTEGER NOT NULL REFERENCES incidents (id),
    window_start   TEXT NOT NULL,
    window_end     TEXT NOT NULL,
    period_seconds INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    partial        INTEGER NOT NULL CHECK (partial IN (0, 1)),
    counted        INTEGER NOT NULL DEFAULT 0 CHECK (counted IN (0, 1)),
    members        INTEGER NOT NULL,
    case_json      TEXT NOT NULL,
    case_text      TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    UNIQUE (incident_id, window_start)
);
