-- A focus can name one credential on its operation, so a case can lead with
-- the credential that a case led by the whole operation found on it.
ALTER TABLE cases ADD COLUMN focus_credential TEXT NOT NULL DEFAULT '';
