-- The route of a read, when its collector names one. A case with exactly
-- one read that names its operation gets the access investigation, which
-- links that one request to the job and upload that made it.
ALTER TABLE events ADD COLUMN operation TEXT NOT NULL DEFAULT '';
