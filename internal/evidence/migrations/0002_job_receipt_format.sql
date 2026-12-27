-- The format in which a job receipt arrived. With 'dsse', the signature
-- covers the DSSE pre-authentication encoding of canonical. With
-- 'receipt_json', it covers canonical itself. A receipt that arrives again
-- in the other format is a duplicate and keeps its first format.
ALTER TABLE job_receipts ADD COLUMN format TEXT NOT NULL DEFAULT 'receipt_json'
    CHECK (format IN ('receipt_json', 'dsse'));
