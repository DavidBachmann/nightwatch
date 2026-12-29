-- A containment action has a kind: the revoke of the integration credential
-- that the case names, or the invalidation of one session that a sign-in
-- failure case's checked report names. For a session, credential_ref holds
-- the session ref, account_ref its account, and operation the operation
-- that was new for that account. Earlier rows are revokes.
ALTER TABLE containment ADD COLUMN kind TEXT NOT NULL DEFAULT 'revoke_credential'
    CHECK (kind IN ('revoke_credential', 'invalidate_session'));
ALTER TABLE containment ADD COLUMN account_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE containment ADD COLUMN operation TEXT NOT NULL DEFAULT '';
