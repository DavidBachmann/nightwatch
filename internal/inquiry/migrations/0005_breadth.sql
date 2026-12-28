-- A breadth rule compares the distinct records that a subset read with the
-- ordinary prior windows. A breadth rule with a zero factor is off.
ALTER TABLE cases ADD COLUMN breadth_factor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cases ADD COLUMN breadth_floor INTEGER NOT NULL DEFAULT 0;
