-- Assisted containment: at most one action per case, the revoke of the
-- integration credential that the case names. The detector offers it after a
-- checked report recommends it, a person approves it, and the responder
-- carries it out. state 'none' records that the detector evaluated the case up
-- to job result basis_result and offered nothing. Every change also writes
-- an audit row, which keeps the history of earlier approvals.
CREATE TABLE containment (
    incident_id    INTEGER PRIMARY KEY REFERENCES incidents(id),
    state          TEXT NOT NULL CHECK (state IN ('none', 'proposed', 'approved', 'cancelled', 'running', 'done', 'failed')),
    basis_result   INTEGER NOT NULL DEFAULT 0,
    app            TEXT NOT NULL DEFAULT '',
    credential_ref TEXT NOT NULL DEFAULT '',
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
