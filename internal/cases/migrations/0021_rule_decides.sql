-- In agent mode, the detector's fixed rule decides the first page of a case
-- under the triage hold, and the investigator works during the hold.
-- rule_decides is 1 once the investigator's attempt for the held page
-- ended, with a recorded answer or with a failure. Every later claim of the
-- job runs only the rule's check until the rule drops or releases the
-- page, so a restart never wakes the investigator twice for the hold.
ALTER TABLE jobs ADD COLUMN rule_decides INTEGER NOT NULL DEFAULT 0 CHECK (rule_decides IN (0, 1));
