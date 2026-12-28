-- Only change records with a verified signature from the change source
-- reach this table. The same statement signed again is a duplicate and
-- keeps its first signature. Owners and regions are private: only the
-- operator projection shows them. The issuer numbers each credential's
-- records from 1, and a record's coverage counts only when every record
-- before it has arrived.
CREATE TABLE change_records (
    id               INTEGER PRIMARY KEY,
    installation     TEXT NOT NULL,
    environment      TEXT NOT NULL,
    credential_ref   TEXT NOT NULL,
    sequence         INTEGER NOT NULL,
    change_ref       TEXT NOT NULL,
    kind             TEXT NOT NULL, -- handover, release or checkpoint
    effective_at     TEXT NOT NULL,
    coverage_through TEXT NOT NULL,
    from_owner       TEXT NOT NULL, -- '' unless kind is handover
    to_owner         TEXT NOT NULL, -- '' unless kind is handover
    region           TEXT NOT NULL, -- '' unless kind is release
    signed_at        TEXT NOT NULL,
    canonical        BLOB NOT NULL UNIQUE,
    signature        TEXT NOT NULL,
    received_at      TEXT NOT NULL
);
CREATE INDEX change_records_credential ON change_records (credential_ref, kind, effective_at);
CREATE INDEX change_records_sequence ON change_records (credential_ref, sequence);
