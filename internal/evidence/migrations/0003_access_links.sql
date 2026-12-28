-- The request that a signal is about, when it is about one. These values
-- are private: only the operator projection shows them. link_request links
-- only this request.
ALTER TABLE signals ADD COLUMN request_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE signals ADD COLUMN operation TEXT NOT NULL DEFAULT '';

-- The API gateway's record of one request: the credential and principal
-- that authenticated, and the job reference that the gateway attached from
-- its own state. A repeat of the same record is a duplicate. A different
-- record for the same request is stored too, and link_request then reports
-- a conflict instead of choosing one.
CREATE TABLE gateway_records (
    id             INTEGER PRIMARY KEY,
    installation   TEXT NOT NULL,
    environment    TEXT NOT NULL,
    service        TEXT NOT NULL,
    request_ref    TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    principal_ref  TEXT NOT NULL,
    job_ref        TEXT NOT NULL, -- '' when the request carried no job
    operation      TEXT NOT NULL,
    observed_at    TEXT NOT NULL,
    received_at    TEXT NOT NULL,
    UNIQUE (installation, environment, service, request_ref, credential_ref, principal_ref, job_ref, operation, observed_at)
);
CREATE INDEX gateway_records_request ON gateway_records (request_ref);
CREATE INDEX gateway_records_job ON gateway_records (job_ref, observed_at);

-- Only job records with a verified signature reach this table. The same
-- statement signed again is a duplicate and keeps its first signature. A
-- different record for the same job is stored too, and link_request then
-- reports a conflict.
CREATE TABLE job_records (
    id            INTEGER PRIMARY KEY,
    installation  TEXT NOT NULL,
    environment   TEXT NOT NULL,
    service       TEXT NOT NULL,
    job_ref       TEXT NOT NULL,
    principal_ref TEXT NOT NULL,
    upload_ref    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    signed_at     TEXT NOT NULL,
    canonical     BLOB NOT NULL,
    signature     TEXT NOT NULL,
    received_at   TEXT NOT NULL,
    UNIQUE (installation, environment, service, job_ref, principal_ref, upload_ref, created_at)
);
CREATE INDEX job_records_job ON job_records (job_ref);
