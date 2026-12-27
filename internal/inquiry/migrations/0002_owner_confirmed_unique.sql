-- The snapshot keeps the owner's confirmation that request IDs are unique.
-- An observation names one unique request only when it has a request ID and
-- no ID scope, so a count is in requests only when the owner confirmed
-- uniqueness and every observation in its scope names a unique request.
ALTER TABLE snapshots RENAME COLUMN request_ids_unique TO owner_confirmed_unique;
