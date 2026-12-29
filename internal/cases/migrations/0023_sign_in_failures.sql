-- A surge of failed sign-ins is an event, like a volume surge: a surge that
-- does not continue from a recent surge window opens a case of its own,
-- while an earlier one may still be open.
DROP INDEX incidents_active_baseline;
CREATE UNIQUE INDEX incidents_active_baseline
    ON incidents (baseline_feed, signal, operation, credential_ref)
    WHERE state <> 'resolved' AND baseline_feed IS NOT NULL
      AND signal NOT IN ('baseline_volume_surge', 'baseline_sign_in_failures');
