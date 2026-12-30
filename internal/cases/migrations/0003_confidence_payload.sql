-- The confidence level that the detector computed for the displayed report when
-- it checked the answer, with its fixed reasons as a JSON list. It is empty
-- for a triage, for an answer that the detector could not check, and for results
-- from before this migration.
ALTER TABLE job_results ADD COLUMN confidence TEXT NOT NULL DEFAULT ''
    CHECK (confidence IN ('', 'high', 'medium', 'low'));
ALTER TABLE job_results ADD COLUMN confidence_reasons TEXT NOT NULL DEFAULT '[]';

-- The case file of an export, rendered once at the first attempt. Every
-- retry sends these bytes, so the provider sees one payload per idempotency
-- key. It is NULL until the first attempt stores it, and for pages.
ALTER TABLE deliveries ADD COLUMN payload BLOB;
