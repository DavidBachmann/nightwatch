-- The copy of each case in the archive, and of the weekly report, which has
-- the incident_id 0. A case gets a row at its first
-- change while archiving is on, so older cases stay out until they change.
-- revision counts the changes, and stored_revision is the one that the
-- archive holds. pressing is 1 when a change since the last claim should
-- not wait for the slow pace. not_before is the earliest next upload, and
-- due_at the planned one. handle is the notifier's name for the file, and
-- label the storage that holds it. effect is the last known effect of the
-- case's containment action, and effect_due the time to look again. NULL
-- means never: the effect is final or the action is old.
CREATE TABLE case_archive (
    incident_id     INTEGER PRIMARY KEY,
    handle          TEXT NOT NULL DEFAULT '',
    label           TEXT NOT NULL DEFAULT '',
    link            TEXT NOT NULL DEFAULT '',
    name            TEXT NOT NULL DEFAULT '',
    revision        INTEGER NOT NULL DEFAULT 1,
    stored_revision INTEGER NOT NULL DEFAULT 0,
    pressing        INTEGER NOT NULL DEFAULT 1 CHECK (pressing IN (0, 1)),
    not_before      TEXT NOT NULL,
    due_at          TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    effect          TEXT NOT NULL DEFAULT 'pending',
    effect_due      TEXT DEFAULT ''
);
CREATE INDEX case_archive_due ON case_archive (due_at) WHERE revision > stored_revision;

-- What a page or a case file says about the archive, fixed at its first
-- attempt while archiving is on. link is 0 for one that had an attempt
-- before that: a provider refuses a repeated key with another text.
CREATE TABLE delivery_archive (
    delivery_id INTEGER PRIMARY KEY REFERENCES deliveries (id),
    link        INTEGER NOT NULL CHECK (link IN (0, 1)),
    handle      TEXT NOT NULL
);
