-- The step of an investigator job that asked for a tool call, as JSON:
-- the model turn, the initiator, the recipe's need for the tool and the
-- prompt version. It is NULL for a signal row, for the detector's own checks
-- and for a call that carried no origin. Only the operator projection
-- shows it.
ALTER TABLE evidence ADD COLUMN origin TEXT;
