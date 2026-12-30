-- Version 9 gave each pending page and case file of a watch case the
-- approval that its watch had at the upgrade. A delivery that the detector
-- queued before that approval was meant for the recipients of an earlier
-- one, so it could go to recipients that nobody approved for it. Its
-- original recipients are unknown now, so it loses its approval and stays
-- private until an operator releases it.
--
-- Before version 9, only an enabling changed an approval, and enabled_at
-- keeps the time of the latest one. So the rule takes every pending page
-- and case file that the detector queued before that time. It also takes one
-- queued in the same millisecond, because the stored times cannot tell
-- which came first. A delivery that an operator released keeps the
-- approval that the release gave it. The rule can also hold a delivery
-- that the detector queued after version 9 under the same recipients. That
-- costs a release, and never sends to recipients that nobody approved.
UPDATE deliveries SET approved_route = '', approved_version = ''
WHERE status = 'pending' AND approved_version <> '' AND kind IN ('page', 'export')
    AND EXISTS (SELECT 1 FROM incidents i JOIN watches w ON w.id = i.watch_id
        WHERE i.id = deliveries.incident_id AND deliveries.created_at <= w.enabled_at)
    AND NOT EXISTS (SELECT 1 FROM audit a WHERE a.action = 'delivery.released'
        AND a.target = (SELECT value FROM meta WHERE key = 'installation_id') || '/NW-' || deliveries.incident_id
            || '/' || deliveries.update_no || '/' || deliveries.destination);
