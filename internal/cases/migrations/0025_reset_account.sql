-- A containment action may also reset an account: it ends every session of
-- the account and refuses the old password until the account sets a new
-- one. For a reset, credential_ref and account_ref both hold the account
-- ref, and session_ref holds the session that the sign-in failure case's
-- checked report names, with operation the operation that was new for the
-- account. Earlier rows keep an empty session_ref; for an invalidation the
-- session stays in credential_ref.
--
-- SQLite cannot change a column constraint in place, so the table is
-- copied. No table refers to containment.
CREATE TABLE containment_new (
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
    attempts       INTEGER NOT NULL DEFAULT 0,
    kind           TEXT NOT NULL DEFAULT 'revoke_credential'
        CHECK (kind IN ('revoke_credential', 'invalidate_session', 'reset_account')),
    account_ref    TEXT NOT NULL DEFAULT '',
    operation      TEXT NOT NULL DEFAULT '',
    session_ref    TEXT NOT NULL DEFAULT ''
);

INSERT INTO containment_new (incident_id, state, basis_result, app, credential_ref, target_name, proposed_by, model,
    proposed_at, approval_id, approved_by, approved_at, case_version, expires_at, cancelled_by, cancelled_at, executed_at,
    finished_at, result, app_status, outcome, error_code, revoked_at, state_read, attempts, kind, account_ref, operation)
SELECT incident_id, state, basis_result, app, credential_ref, target_name, proposed_by, model,
    proposed_at, approval_id, approved_by, approved_at, case_version, expires_at, cancelled_by, cancelled_at, executed_at,
    finished_at, result, app_status, outcome, error_code, revoked_at, state_read, attempts, kind, account_ref, operation
FROM containment;

DROP TABLE containment;
ALTER TABLE containment_new RENAME TO containment;
CREATE UNIQUE INDEX containment_approval ON containment (approval_id) WHERE approval_id IS NOT NULL;
CREATE INDEX containment_state ON containment (state);
