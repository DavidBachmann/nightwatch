-- The operator's words for a watch, beside its rule. name is a short name,
-- or ''. question is what the investigator answers when the watch opens a
-- case, or '' for a watch that opens cases without an investigation. route
-- is the notifier route of a test page when the operator names none, or ''
-- for the primary route. It approves nothing: the approval still comes from
-- the receipt of a test page.
CREATE TABLE watch_questions (
    watch_id   INTEGER PRIMARY KEY REFERENCES watches (id),
    name       TEXT NOT NULL DEFAULT '',
    question   TEXT NOT NULL DEFAULT '',
    route      TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- question is the watch's question when its case opened, and '' for every
-- other job. The daily limit of a watch counts the jobs that hold one.
ALTER TABLE jobs ADD COLUMN question TEXT NOT NULL DEFAULT '';

-- The copy of requests that the investigation of a watch case works from,
-- as encoded JSON. The first attempt of the job writes it. Later attempts
-- and the detector's check read it, so all of them see the same requests.
CREATE TABLE job_request_sets (
    job_id    INTEGER PRIMARY KEY REFERENCES jobs (id),
    body      TEXT NOT NULL,
    frozen_at TEXT NOT NULL
);
