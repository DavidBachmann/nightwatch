-- The delivery marks of the session sources. A source that sends a batch
-- with delivered_from F and delivered_through T says that it has sent every
-- session record from F up to T, in that batch or an earlier one. One row
-- is one unbroken run: a source starts a new run, with a new
-- delivered_from, when it starts or loses records. A time range is fully
-- delivered only when one run covers all of it.
CREATE TABLE session_deliveries (
    source            TEXT NOT NULL,
    delivered_from    TEXT NOT NULL,
    delivered_through TEXT NOT NULL,
    received_at       TEXT NOT NULL,
    PRIMARY KEY (source, delivered_from)
);

-- The session tools read the sessions of one source.
CREATE INDEX sessions_source_started ON sessions (source, started_at);
