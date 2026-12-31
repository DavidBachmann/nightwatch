-- The first schema that this release can open. Each later change is a file
-- of its own with the next number.
--
-- Times are UTC text in the fixed-width form 2006-01-02T15:04:05.000Z, so
-- text order is time order.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;
-- The installation ID prefixes every delivery key, so two databases never
-- send the notifier the same key.
INSERT INTO meta (key, value) VALUES ('installation_id', lower(hex(randomblob(16))));

-- operation is the route of a read, when its collector names one. A case
-- with exactly one read that names its operation gets the access
-- investigation, which links that one request to the job and upload that
-- made it.
CREATE TABLE events (
    id              INTEGER PRIMARY KEY,
    source          TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    observed_at     TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    request_ref     TEXT NOT NULL,
    region_ref      TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    operation       TEXT NOT NULL DEFAULT '',
    UNIQUE (source, event_id)
);
CREATE INDEX events_received_at ON events (received_at);
-- The case requests come from the events of the case's windows.
CREATE INDEX events_credential_time ON events (credential_ref, observed_at);

-- Latest heartbeat per collector, by server clock.
CREATE TABLE collectors (
    source            TEXT PRIMARY KEY,
    last_heartbeat_at TEXT NOT NULL
);

-- pending is 1 until the rules have seen the window's latest count. A late
-- event sets it back to 1.
CREATE TABLE windows (
    id              INTEGER PRIMARY KEY,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    minute_start    TEXT NOT NULL,
    reads           INTEGER NOT NULL,
    pending         INTEGER NOT NULL DEFAULT 1,
    UNIQUE (service, environment, integration_ref, credential_ref, minute_start)
);
CREATE INDEX windows_pending ON windows (minute_start) WHERE pending = 1;

CREATE TABLE window_regions (
    window_id  INTEGER NOT NULL REFERENCES windows (id),
    region_ref TEXT NOT NULL,
    PRIMARY KEY (window_id, region_ref)
) WITHOUT ROWID;

-- Credentials that produced windows but have no baseline. first_seen and
-- last_seen are window minute starts.
CREATE TABLE coverage_warnings (
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    evaluations     INTEGER NOT NULL,
    PRIMARY KEY (service, environment, integration_ref, credential_ref)
) WITHOUT ROWID;

-- id is the number in the case ID, as in NW-42.
--
-- A watch case belongs to one watch. watch_matches counts its matching
-- observations, and first_seen and last_seen hold the completion times of
-- its first and last match.
--
-- A baseline case belongs to one feed and one break: its signal, its
-- operation and its credential. no_credential marks a break of the
-- operation's completions that name no credential.
CREATE TABLE incidents (
    id              INTEGER PRIMARY KEY,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    signal          TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'moderate')),
    state           TEXT NOT NULL CHECK (state IN ('detected', 'triaging', 'investigating', 'reported', 'needs_human', 'resolved')),
    version         INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    opened_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    assessment      TEXT NOT NULL DEFAULT '',
    acknowledged_at TEXT NOT NULL DEFAULT '',
    acknowledged_by TEXT NOT NULL DEFAULT '',
    resolved_at     TEXT NOT NULL DEFAULT '',
    resolved_by     TEXT NOT NULL DEFAULT '',
    resolution      TEXT NOT NULL DEFAULT '',
    watch_id        INTEGER REFERENCES watches (id),
    watch_matches   INTEGER NOT NULL DEFAULT 0,
    baseline_feed   TEXT,
    operation       TEXT NOT NULL DEFAULT '',
    no_credential   INTEGER NOT NULL DEFAULT 0 CHECK (no_credential IN (0, 1))
);
-- The fingerprint: one active incident per credential and signal family.
CREATE UNIQUE INDEX incidents_active_fingerprint
    ON incidents (service, environment, integration_ref, credential_ref, signal)
    WHERE state <> 'resolved' AND watch_id IS NULL AND baseline_feed IS NULL;
-- One case per watch is active at a time.
CREATE UNIQUE INDEX incidents_active_watch
    ON incidents (watch_id)
    WHERE state <> 'resolved' AND watch_id IS NOT NULL;
-- One open case per break. A surge of volume or of failed sign-ins is an
-- event: a surge that does not continue from a recent surge window opens a
-- case of its own, while an earlier one may still be open.
CREATE UNIQUE INDEX incidents_active_baseline
    ON incidents (baseline_feed, signal, operation, credential_ref)
    WHERE state <> 'resolved' AND baseline_feed IS NOT NULL
      AND signal NOT IN ('baseline_volume_surge', 'baseline_sign_in_failures');

CREATE TABLE incident_windows (
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    window_id   INTEGER NOT NULL REFERENCES windows (id),
    PRIMARY KEY (incident_id, window_id)
) WITHOUT ROWID;

-- Job leases. A job is due when its status is pending and lease_until is not
-- in the future. A claim moves lease_until to the end of the lease and sets
-- leased, and a failed attempt moves lease_until to the next try. fence
-- counts claims: only the claim that holds the current fence can record a
-- result. last_sent_at is when the detector last sent the job to the
-- investigator, which may still run it. status is pending, done, failed or
-- cancelled.
--
-- The signal of a job: the window that opened the incident, with its counts
-- and the baseline's expected counts when the job was queued. Late events
-- and config changes can still change them, but the evidence service
-- refuses a second, different signal for the same window, so every attempt
-- must send the same counts.
--
-- A job of a baseline case has no window row: it freezes the baseline
-- window that opened the case. signal_window_start is the start of that
-- window, signal_window_seconds its length and signal_operation the
-- operation of the break. The counts go in the signal_ columns, from the
-- checked case of the window. A job of a built-in rule keeps the defaults
-- and reads its minute from its window row.
--
-- The first attempt of a job chooses its recipe and the request that its
-- signal names, and every later attempt reuses them: a read that joins the
-- case between two attempts changes neither the signal that the detector
-- registers nor the recipe. recipe is '' until the first attempt chooses.
-- subject_request_ref and subject_operation are '' when the signal names
-- no request.
--
-- In agent mode, the detector's fixed rule decides the first page of a case
-- under the triage hold, and the investigator works during the hold.
-- rule_decides is 1 once the investigator's attempt for the held page
-- ended, with a recorded answer or with a failure. Every later claim of the
-- job runs only the rule's check until the rule drops or releases the
-- page, so a restart never wakes the investigator twice for the hold.
--
-- question is the watch's question when its case opened, and '' for every
-- other job. The daily limit of a watch counts the jobs that hold one.
CREATE TABLE jobs (
    id                       INTEGER PRIMARY KEY,
    incident_id              INTEGER NOT NULL REFERENCES incidents (id),
    step                     TEXT NOT NULL CHECK (step IN ('triage', 'investigate')),
    status                   TEXT NOT NULL DEFAULT 'pending',
    created_at               TEXT NOT NULL,
    lease_until              TEXT NOT NULL DEFAULT '',
    leased                   INTEGER NOT NULL DEFAULT 0,
    attempts                 INTEGER NOT NULL DEFAULT 0,
    fence                    INTEGER NOT NULL DEFAULT 0,
    last_sent_at             TEXT NOT NULL DEFAULT '',
    last_error               TEXT NOT NULL DEFAULT '',
    updated_at               TEXT NOT NULL DEFAULT '',
    window_id                INTEGER REFERENCES windows (id),
    signal_reads             INTEGER NOT NULL DEFAULT 0,
    signal_regions           INTEGER NOT NULL DEFAULT 0,
    signal_expected_requests INTEGER NOT NULL DEFAULT 0,
    signal_expected_regions  INTEGER NOT NULL DEFAULT 0,
    signal_window_start      TEXT NOT NULL DEFAULT '',
    signal_window_seconds    INTEGER NOT NULL DEFAULT 0,
    signal_operation         TEXT NOT NULL DEFAULT '',
    recipe                   TEXT NOT NULL DEFAULT '',
    subject_request_ref      TEXT NOT NULL DEFAULT '',
    subject_operation        TEXT NOT NULL DEFAULT '',
    rule_decides             INTEGER NOT NULL DEFAULT 0 CHECK (rule_decides IN (0, 1)),
    question                 TEXT NOT NULL DEFAULT ''
);
CREATE INDEX jobs_pending ON jobs (created_at) WHERE status = 'pending';
CREATE INDEX jobs_due ON jobs (lease_until) WHERE status = 'pending';

-- The copy of requests that the investigation of a watch case works from,
-- as encoded JSON. The first attempt of the job writes it. Later attempts
-- and the detector's check read it, so all of them see the same requests.
CREATE TABLE job_request_sets (
    job_id    INTEGER PRIMARY KEY REFERENCES jobs (id),
    body      TEXT NOT NULL,
    frozen_at TEXT NOT NULL
);

-- The investigator's answer that the detector accepted for a job, at most one per
-- job. report, triage, trace and usage hold the answer as received.
-- displayed_report is the report operators see: the received one, or the
-- deterministic one when the detector rejected it. problems lists the fields
-- that failed the detector's check.
--
-- confidence is the level that the detector computed for the displayed
-- report when it checked the answer, and confidence_reasons its fixed
-- reasons as a JSON list. confidence is empty for a triage and for an
-- answer that the detector could not check.
--
-- response_model is the model that wrote the answer, as the provider named
-- it in the response whose submission the investigator accepted. The
-- detector stores it only after its own check of the name: a short ID of
-- plain characters. It is empty for a rule-based answer and for a name that
-- failed the check.
CREATE TABLE job_results (
    id                 INTEGER PRIMARY KEY,
    job_id             INTEGER NOT NULL UNIQUE REFERENCES jobs (id),
    attempt            INTEGER NOT NULL,
    status             TEXT NOT NULL,
    report             TEXT NOT NULL DEFAULT '',
    triage             TEXT NOT NULL DEFAULT '',
    trace              TEXT NOT NULL DEFAULT '',
    usage              TEXT NOT NULL DEFAULT '',
    verification       TEXT NOT NULL CHECK (verification IN ('verified', 'rejected', 'unverified')),
    problems           TEXT NOT NULL DEFAULT '[]',
    displayed_report   TEXT NOT NULL DEFAULT '',
    received_at        TEXT NOT NULL,
    confidence         TEXT NOT NULL DEFAULT '' CHECK (confidence IN ('', 'high', 'medium', 'low')),
    confidence_reasons TEXT NOT NULL DEFAULT '[]',
    response_model     TEXT NOT NULL DEFAULT ''
);

-- The detector's own scheduler checks of a case. The detector sends the request
-- refs of the case's reads, as its own events list them, to the evidence
-- service, which counts the requests with a response receipt and those
-- that a signed job receipt covers. The detector checks at detection, before
-- the investigator wakes, and again when the investigator's attempt ends
-- (stage decision). It keeps the first check of each stage. A check
-- accounts for the case when its status is ok, its coverage is complete
-- and every request has a response receipt and a signed job receipt. A
-- fixed rule would page unless the check accounts for the case. The rule
-- never decides a page in the default mode; the case view shows both
-- checks next to the detector's decision, so a receipt that arrived during the
-- wait counts for the rule. status is 'ok', or 'no_answer' when the
-- evidence service sent no usable answer.
-- The requests are the distinct request refs of the successful reads in
-- every window linked to the case; reads is the read count of those
-- windows, and version the incident version that the check saw. A check
-- with fewer requests than reads accounts for nothing, and a drop needs
-- the incident to keep the version of its check.
CREATE TABLE scheduler_checks (
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
    stage        TEXT NOT NULL CHECK (stage IN ('detection', 'decision')),
    checked_at   TEXT NOT NULL,
    evidence_id  TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL,
    coverage     TEXT NOT NULL DEFAULT '',
    requests     INTEGER NOT NULL DEFAULT 0,
    reads        INTEGER NOT NULL DEFAULT 0,
    with_receipt INTEGER NOT NULL DEFAULT 0,
    signed       INTEGER NOT NULL DEFAULT 0,
    version      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (incident_id, stage)
) WITHOUT ROWID;

-- The outbox. The message fields are fixed when the delivery is queued, so
-- every retry sends the same message.
--
-- A page goes to POST /v1/deliver, an export to POST /v1/export. A test
-- page checks the page route from the detector to the provider without a
-- case. A notice is a fixed-text message without case data. A test page and
-- a notice belong to no incident.
--
-- payload is the case file of an export, rendered once at the first
-- attempt. Every retry sends these bytes, so the provider sees one payload
-- per idempotency key. It is NULL until the first attempt stores it, and
-- for pages. The payload of a notice holds its content as JSON.
--
-- Every notifier receipt names the route that sent the message and the
-- recipient version of that route: an HMAC of its recipients with a key
-- that only the notifier holds. The version changes when the recipients
-- change, and it never shows who they are. route and recipient_version
-- hold them.
--
-- A page or a case file of a watch case carries the approval that was in
-- force when the detector queued it: approved_route and approved_version. It
-- names that approval to the notifier, and it goes out only while that
-- approval is the watch's current, unrefused approval of its kind. So when
-- an operator approves new recipients, older pages and case files stay
-- private until the operator releases them. A test page keeps in
-- approved_route the route that it asks for, or '' for the primary route.
--
-- The triage hold. The first page of a critical case waits in the outbox
-- while the detector checks the investigator's answer, and at most until
-- triage_until. triage_hold is '' for a page that never entered the hold,
-- 'held' while it waits, 'released' once it may go out and 'dropped' when
-- the detector's checks found that approved, signed work accounts for every
-- request. A dropped page has status 'failed', and triage_hold tells it
-- apart from a page that failed. triage_reason is the fixed code of the
-- decision, triage_decided_at its time and triage_evidence the JSON list of
-- the evidence IDs behind a drop. A watch's approval hold is independent:
-- a page that both hold goes out only when both release it.
--
-- notice_key makes a notice unique: a baseline window that may hold a
-- break that no checked case covers gets one notice per window and reason.
-- It is '' for every other delivery.
--
-- watch_id names the watch of a notice about that one watch. Such a notice
-- carries the watch's page approval in approved_route and approved_version,
-- and the outbox holds it while it holds the watch's pages. Every other
-- notice, page and case file leaves it NULL: the page or case file of a
-- watch case finds its watch through its incident.
CREATE TABLE deliveries (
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
    approved_route    TEXT NOT NULL DEFAULT '',
    approved_version  TEXT NOT NULL DEFAULT '',
    triage_hold       TEXT NOT NULL DEFAULT '' CHECK (triage_hold IN ('', 'held', 'released', 'dropped')),
    triage_until      TEXT NOT NULL DEFAULT '',
    triage_reason     TEXT NOT NULL DEFAULT '',
    triage_decided_at TEXT NOT NULL DEFAULT '',
    triage_evidence   TEXT NOT NULL DEFAULT '[]',
    notice_key        TEXT NOT NULL DEFAULT '',
    watch_id          INTEGER REFERENCES watches (id),
    CHECK ((kind IN ('test', 'notice')) = (incident_id IS NULL)),
    UNIQUE (incident_id, update_no, destination)
);
CREATE INDEX deliveries_due ON deliveries (next_try) WHERE status = 'pending';
CREATE INDEX deliveries_triage_due ON deliveries (triage_until) WHERE triage_hold = 'held';
CREATE UNIQUE INDEX deliveries_notice_key ON deliveries (notice_key) WHERE notice_key <> '';
CREATE INDEX deliveries_watch ON deliveries (watch_id) WHERE watch_id IS NOT NULL;

CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY,
    at       TEXT NOT NULL,
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT NOT NULL,
    result   TEXT NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;

-- Coverage of each paired live feed. The collector writes it and the
-- operator view reads it. NULL means never. A request is verified once it
-- was stored and read back for the paired app and environment. binding is a
-- digest of the bound mapping and its routes; a new binding starts the
-- record again. The counts add up the lines since the feed was paired.
-- excluded counts the completions on a route outside the binding, which a
-- feed counts and never stores. The last valid observation and completion
-- are not stored here: readers compute them from the feed's observations
-- that are no conflict, so a later conflict takes them back.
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
    dropped              INTEGER NOT NULL DEFAULT 0,
    excluded             INTEGER NOT NULL DEFAULT 0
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

-- Observations from a paired log feed: one completed request each. The
-- collector writes them; the watch rules read them in id order. Columns
-- mirror observe.Observation. record_refs is a JSON array, or NULL when not
-- recorded.
--
-- conflict is 1 when another delivery used the same key with different
-- values. Such an observation is excluded from definitive counts until a
-- person reconciles it.
--
-- history_id is the import of a history observation, and NULL for a live
-- one. unapproved is 1 for a valid route template outside the feed's
-- approved routes, which only a feed that opts in to new routes stores: the
-- baseline sees it, and no watch matches it.
CREATE TABLE observations (
    id              INTEGER PRIMARY KEY,
    feed            TEXT NOT NULL,
    key             TEXT NOT NULL,
    source          TEXT NOT NULL,
    service         TEXT NOT NULL,
    environment     TEXT NOT NULL,
    completed_at    TEXT NOT NULL,
    arrived_at      TEXT,
    received_at     TEXT NOT NULL,
    request_id      TEXT NOT NULL,
    id_scope        TEXT NOT NULL,
    operation       TEXT NOT NULL,
    status          INTEGER NOT NULL,
    outcome         TEXT NOT NULL,
    region          TEXT NOT NULL,
    instance        TEXT NOT NULL,
    credential_ref  TEXT NOT NULL,
    integration_ref TEXT NOT NULL,
    tenant_ref      TEXT NOT NULL,
    rows            INTEGER,
    record_refs     TEXT,
    conflict        INTEGER NOT NULL DEFAULT 0 CHECK (conflict IN (0, 1)),
    history_id      INTEGER REFERENCES history_imports (id),
    unapproved      INTEGER NOT NULL DEFAULT 0 CHECK (unapproved IN (0, 1)),
    UNIQUE (feed, key)
);
CREATE INDEX observations_completed_at ON observations (completed_at);
-- The coverage reads walk these backwards from the newest row of a feed
-- and stop at the first one that is no conflict.
CREATE INDEX observations_feed_received ON observations (feed, received_at);
CREATE INDEX observations_feed_completed ON observations (feed, completed_at);
-- The watch preview lists the apps and operations that the feeds
-- delivered, and the watch list counts conflicts in a watch's scope.
CREATE INDEX observations_scope ON observations (source, service, environment, operation);
CREATE INDEX observations_conflicted ON observations (id) WHERE conflict = 1;
-- A watch reads the requests that can match it by completion time, each time
-- that a new one arrives.
CREATE INDEX observations_matchable
    ON observations (source, service, environment, operation, outcome, completed_at, credential_ref)
    WHERE conflict = 0 AND history_id IS NULL AND unapproved = 0;

-- The conflicting deliveries themselves: when and what operation, never
-- other values.
CREATE TABLE observation_conflicts (
    id           INTEGER PRIMARY KEY,
    feed         TEXT NOT NULL,
    key          TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    operation    TEXT NOT NULL,
    received_at  TEXT NOT NULL
);
CREATE INDEX observation_conflicts_key ON observation_conflicts (feed, key);

-- Exact-operation watches that an operator added. A watch matches the
-- completions of one operation in one app and environment, by one
-- credential, or by any caller when credential_ref is empty. outcome is the
-- outcome of the requests that count, or any. trigger_count of them must
-- complete within trigger_minutes, which is 0 for a single request. This
-- table holds explicit watches only. A suggestion becomes a watch only when
-- an operator adds it.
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
--
-- approved_route and approved_version come from the accepted test page
-- that allowed the latest enabling. Every page of the watch names them, and
-- so does the case file of a watch case when the route is resend. The
-- notifier sends them only while the route's recipients still have that
-- version. approval_refused holds the fixed code of a refusal, until an
-- operator enables the watch again after a new test page. The outbox holds
-- the watch's pages and case files while a refusal is stored, or while
-- approved_version is empty for a watch that was enabled. A watch that was
-- never enabled holds nothing. hold_noticed is the hold, as code and
-- version, that the latest notice named for the watch, so each new hold
-- gets one notice. held_since is when the watch stopped paging because its
-- approval was refused or missing, or ''.
--
-- A case file goes by email to the Resend recipients. A watch case's case
-- file goes out only under the watch's case-file approval: an accepted test
-- page on route resend that an operator approved for the watch's case
-- files. Enabling a watch with a test page on route resend approves its
-- case files too. files_refused holds the fixed code with which the
-- notifier refused that approval.
CREATE TABLE watches (
    id                   INTEGER PRIMARY KEY,
    source               TEXT NOT NULL,
    service              TEXT NOT NULL,
    environment          TEXT NOT NULL,
    operation            TEXT NOT NULL,
    credential_ref       TEXT NOT NULL,
    outcome              TEXT NOT NULL DEFAULT 'success'
        CHECK (outcome IN ('success', 'denied', 'client_error', 'server_error', 'any')),
    trigger_count        INTEGER NOT NULL DEFAULT 1 CHECK (trigger_count BETWEEN 1 AND 1000),
    trigger_minutes      INTEGER NOT NULL DEFAULT 0 CHECK (trigger_minutes BETWEEN 0 AND 60),
    mapping_version      INTEGER NOT NULL,
    mode                 TEXT NOT NULL CHECK (mode IN ('observe_only', 'enabled', 'paused')),
    start_after          INTEGER NOT NULL,
    pages_after          INTEGER NOT NULL DEFAULT 0,
    created_by           TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    test_page_id         INTEGER REFERENCES deliveries (id),
    enabled_test_page_id INTEGER REFERENCES deliveries (id),
    enabled_by           TEXT NOT NULL DEFAULT '',
    enabled_at           TEXT NOT NULL DEFAULT '',
    last_in_scope_at     TEXT NOT NULL DEFAULT '',
    disconnected_by      TEXT NOT NULL DEFAULT '',
    disconnected_at      TEXT NOT NULL DEFAULT '',
    updated_at           TEXT NOT NULL,
    approved_route       TEXT NOT NULL DEFAULT '',
    approved_version     TEXT NOT NULL DEFAULT '',
    approval_refused     TEXT NOT NULL DEFAULT '',
    hold_noticed         TEXT NOT NULL DEFAULT '',
    files_test_page_id   INTEGER REFERENCES deliveries (id),
    files_version        TEXT NOT NULL DEFAULT '',
    files_refused        TEXT NOT NULL DEFAULT '',
    held_since           TEXT NOT NULL DEFAULT ''
);
-- Two connected watches never match the same request. The index cannot see
-- that any covers every outcome, so the code that adds a watch checks that.
CREATE UNIQUE INDEX watches_connected_rule
    ON watches (source, service, environment, operation, credential_ref, outcome)
    WHERE disconnected_at = '';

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

-- The ID of the last observation that the watch evaluation read. It moves
-- in the transaction that records the matches, so a restart neither
-- repeats nor skips an observation.
CREATE TABLE watch_cursor (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    observation_id INTEGER NOT NULL
);
INSERT INTO watch_cursor (id, observation_id) VALUES (1, 0);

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

-- The evidence monitor of the watches. For each connected watch in
-- observe-only or enabled mode, each condition of the monitor reads the
-- watch's completions in ID order and records what it found.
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
--
-- The gap of a watch that needs the evidence of a condition, such as a
-- watch that names a credential. A gap lasts while the window holds at
-- least one completion that fails the condition. It shows from that first
-- completion, long before the degraded count, and it sends no notice.
-- missing_start is the completion time of the completion that opened the
-- latest gap. missing_end is the completion time at which the window held
-- no such completion again, or '' while the gap lasts. A closed gap stays
-- until the next one opens. gap_missing counts the completions that failed
-- the condition in the latest gap. Later completions never lower it: the
-- earlier ones stay unattributed. A route-only watch needs no caller
-- identity, so its caller identity record keeps both times ''.
--
-- The approval boundary of the evidence notices. shown_after is the highest
-- observation ID when an approval of new recipients kept the backlog
-- private, or 0 when no such boundary holds. A notice under that approval
-- counts only the completions after it, and it shows no time from before
-- it. shown counts the latest completions of the window after shown_after,
-- at most the whole window. since_id is the observation ID of the
-- completion at which the condition found its state, so a notice can tell
-- whether that time is after the boundary.
CREATE TABLE watch_health (
    watch_id      INTEGER NOT NULL REFERENCES watches (id),
    condition     TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('unknown', 'ok', 'degraded')),
    recent        TEXT NOT NULL DEFAULT '',
    since         TEXT NOT NULL DEFAULT '',
    gap_start     TEXT NOT NULL DEFAULT '',
    gap_end       TEXT NOT NULL DEFAULT '',
    gaps          INTEGER NOT NULL DEFAULT 0,
    cursor        INTEGER NOT NULL,
    noticed       INTEGER NOT NULL DEFAULT 0 CHECK (noticed IN (0, 1)),
    updated_at    TEXT NOT NULL,
    missing_start TEXT NOT NULL DEFAULT '',
    missing_end   TEXT NOT NULL DEFAULT '',
    shown_after   INTEGER NOT NULL DEFAULT 0,
    shown         INTEGER NOT NULL DEFAULT 0,
    since_id      INTEGER NOT NULL DEFAULT 0,
    gap_missing   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (watch_id, condition)
) WITHOUT ROWID;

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
--
-- last_unknown_breadth is the last window in which the breadth rule could
-- not compare one operation and credential, because some completions carry
-- no record refs: a JSON object with the window, the pair and the count of
-- completions without refs, or NULL when there was none. It holds counts
-- only, never a record ref.
CREATE TABLE baseline_cursor (
    feed                 TEXT PRIMARY KEY,
    window_end           TEXT NOT NULL,
    last_start           TEXT,
    last_kind            TEXT NOT NULL DEFAULT '',
    last_full            INTEGER NOT NULL DEFAULT 0,
    last_ordinary        INTEGER NOT NULL DEFAULT 0,
    last_partial         INTEGER NOT NULL DEFAULT 0,
    last_reason          TEXT NOT NULL DEFAULT '',
    last_learning        TEXT NOT NULL DEFAULT '[]',
    failed_windows       INTEGER NOT NULL DEFAULT 0,
    last_failed_at       TEXT,
    skipped_windows      INTEGER NOT NULL DEFAULT 0,
    last_skipped_at      TEXT,
    truncated_windows    INTEGER NOT NULL DEFAULT 0,
    last_truncated_at    TEXT,
    last_dropped         INTEGER NOT NULL DEFAULT 0,
    evaluated_at         TEXT,
    started_at           TEXT NOT NULL,
    last_unknown_breadth TEXT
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

-- Assisted containment: at most one action per case. The detector offers it
-- after a checked report recommends it, a person approves it, and the
-- responder carries it out. state 'none' records that the detector evaluated
-- the case up to job result basis_result and offered nothing. Every change
-- also writes an audit row, which keeps the history of earlier approvals.
--
-- kind is the action:
-- * revoke_credential revokes the integration credential that the case
--   names, in credential_ref.
-- * invalidate_session ends the one session that a sign-in failure case's
--   checked report names. credential_ref holds the session ref and
--   account_ref its account.
-- * reset_account ends every session of the account and refuses the old
--   password until the account sets a new one. credential_ref and
--   account_ref both hold the account ref, and session_ref holds the
--   session that the report names.
-- For the last two, operation is the operation that was new for the account.
CREATE TABLE containment (
    incident_id    INTEGER PRIMARY KEY REFERENCES incidents (id),
    state          TEXT NOT NULL CHECK (state IN ('none', 'proposed', 'approved', 'cancelled', 'running', 'done', 'failed')),
    basis_result   INTEGER NOT NULL DEFAULT 0,
    app            TEXT NOT NULL DEFAULT '',
    kind           TEXT NOT NULL DEFAULT 'revoke_credential'
        CHECK (kind IN ('revoke_credential', 'invalidate_session', 'reset_account')),
    credential_ref TEXT NOT NULL DEFAULT '',
    account_ref    TEXT NOT NULL DEFAULT '',
    session_ref    TEXT NOT NULL DEFAULT '',
    operation      TEXT NOT NULL DEFAULT '',
    target_name    TEXT NOT NULL DEFAULT '',
    proposed_by    TEXT NOT NULL DEFAULT '' CHECK (proposed_by IN ('', 'model', 'rule')),
    model          TEXT NOT NULL DEFAULT '',
    proposed_at    TEXT,
    approval_id    TEXT,
    approved_by    TEXT NOT NULL DEFAULT '',
    approved_at    TEXT,
    case_version   INTEGER NOT NULL DEFAULT 0,
    expires_at     TEXT,
    cancelled_by   TEXT NOT NULL DEFAULT '',
    cancelled_at   TEXT,
    executed_at    TEXT,
    finished_at    TEXT,
    result         TEXT NOT NULL DEFAULT '',
    app_status     INTEGER NOT NULL DEFAULT 0,
    outcome        TEXT NOT NULL DEFAULT '',
    error_code     TEXT NOT NULL DEFAULT '',
    revoked_at     TEXT,
    state_read     INTEGER NOT NULL DEFAULT 0 CHECK (state_read IN (0, 1)),
    attempts       INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX containment_approval ON containment (approval_id) WHERE approval_id IS NOT NULL;
CREATE INDEX containment_state ON containment (state);
