-- The questions that people asked about a case in its chat thread. A
-- question goes in before any work on it, so a restart never answers one
-- twice. question_id is the ID of the chat message, and IDs sort by time.
-- text is untrusted, and "" for a question that was too long. state is
-- asked until answer holds the text of the reply, then answered until the
-- chat has it, and then posted, or dropped when it could not be posted.
-- counted is 0 for a question that got a fixed reply at once, so it does not
-- count against the limit of a day. attempts counts the investigations, and
-- posts the failed tries to post the reply.
CREATE TABLE case_questions (
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    question_id TEXT NOT NULL,
    text        TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('asked', 'answered', 'posted', 'dropped')),
    counted     INTEGER NOT NULL CHECK (counted IN (0, 1)),
    answer      TEXT NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    posts       INTEGER NOT NULL DEFAULT 0,
    next_try    TEXT NOT NULL,
    asked_at    TEXT NOT NULL,
    answered_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (incident_id, question_id)
) WITHOUT ROWID;
CREATE INDEX case_questions_due ON case_questions (next_try) WHERE state IN ('asked', 'answered');
