-- The approval boundary of the evidence notices, and the size of a gap.
-- shown_after is the highest observation ID when an approval of new
-- recipients kept the backlog private, or 0 when no such boundary holds.
-- A notice under that approval counts only the completions after it, and
-- it shows no time from before it. shown counts the latest completions of
-- the window after shown_after, at most the whole window. since_id is the
-- observation ID of the completion at which the condition found its
-- state, so a notice can tell whether that time is after the boundary.
-- gap_missing counts the completions that failed the condition in the
-- latest gap. Later completions never lower it: the earlier ones stay
-- unattributed.
ALTER TABLE watch_health ADD COLUMN shown_after INTEGER NOT NULL DEFAULT 0;
ALTER TABLE watch_health ADD COLUMN shown INTEGER NOT NULL DEFAULT 0;
ALTER TABLE watch_health ADD COLUMN since_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE watch_health ADD COLUMN gap_missing INTEGER NOT NULL DEFAULT 0;

-- An earlier version kept no boundary, so nothing tells whether the
-- current recipients may see the counts of the window. Every record gets
-- a boundary at the upgrade: its notices count only the completions after
-- it, and since_id 0 hides every earlier time. The cursor is at or after
-- every completion of the window, also when old observations are gone.
UPDATE watch_health SET shown_after = max(cursor, (SELECT COALESCE(MAX(id), 0) FROM observations)), shown = 0, since_id = 0;

-- A notice about a connected watch that would go out under the watch's
-- current approval carries counts and a time that no boundary checked. It
-- is replaced: its record asks the evidence monitor for the current
-- notice again, a degraded one while the record is degraded and a
-- recovery notice once it is ok, and the old row fails with a fixed error
-- that health does not count. A held notice keeps its payload, because
-- only an operator's release sends it on.
UPDATE watch_health SET noticed = CASE WHEN state = 'ok' THEN 1 ELSE 0 END
WHERE watch_id IN (SELECT d.watch_id FROM deliveries d JOIN watches w ON w.id = d.watch_id
    WHERE d.kind = 'notice' AND d.status = 'pending' AND d.approved_version <> ''
        AND d.approved_version = w.approved_version AND w.approval_refused = '' AND w.disconnected_at = '');
UPDATE deliveries SET status = 'failed',
    last_error = 'replaced at the upgrade: it held counts from before the approval boundary',
    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE kind = 'notice' AND status = 'pending' AND watch_id IN (SELECT w.id FROM watches w
    WHERE w.approval_refused = '' AND w.disconnected_at = '' AND w.approved_version = deliveries.approved_version
        AND deliveries.approved_version <> '');
