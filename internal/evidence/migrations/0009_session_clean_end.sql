-- The clean end of a delivery run: the delivered_through of a batch that
-- said the run ended cleanly. The source took no request after it. NULL
-- when no batch of the run said so. A run counts as ended cleanly only
-- while clean_end equals delivered_through, so a later mark of the same run
-- cancels the claim.
ALTER TABLE session_deliveries ADD COLUMN clean_end TEXT;
