-- The model that wrote the investigator's answer, as the provider named it
-- in the response whose submission the investigator accepted. The detector
-- stores it only after its own check of the name: a short ID of plain
-- characters. It is empty for a rule-based answer, for a name that failed
-- the check, and for results from before this migration.
ALTER TABLE job_results ADD COLUMN response_model TEXT NOT NULL DEFAULT '';
