-- Version 14 first held only the pending pages and case files that
-- the detector queued before a watch's latest enabling. One queued in the same
-- millisecond kept the approval of the newer recipients, although the
-- stored times cannot tell which came first. An installation that ran that
-- first version 14 never runs version 14 again, so this version applies
-- the corrected rule once more. A delivery that version 14 already held
-- has no approval and stays as it is. A delivery that an operator released
-- keeps the approval that the release gave it.
UPDATE deliveries SET approved_route = '', approved_version = ''
WHERE status = 'pending' AND approved_version <> '' AND kind IN ('page', 'export')
    AND EXISTS (SELECT 1 FROM incidents i JOIN watches w ON w.id = i.watch_id
        WHERE i.id = deliveries.incident_id AND deliveries.created_at <= w.enabled_at)
    AND NOT EXISTS (SELECT 1 FROM audit a WHERE a.action = 'delivery.released'
        AND a.target = (SELECT value FROM meta WHERE key = 'installation_id') || '/NW-' || deliveries.incident_id
            || '/' || deliveries.update_no || '/' || deliveries.destination);
