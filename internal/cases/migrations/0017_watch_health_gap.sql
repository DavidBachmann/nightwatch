-- The gap of a watch that needs the evidence of a condition, such as a
-- watch that names a credential. A gap lasts while the window holds at
-- least one completion that fails the condition. It shows from that first
-- completion, long before the degraded count, and it sends no notice.
-- missing_start is the completion time of the completion that opened the
-- latest gap. missing_end is the completion time at which the window held
-- no such completion again, or '' while the gap lasts. A closed gap stays
-- until the next one opens. A route-only watch needs no caller identity,
-- so its caller identity record keeps both ''. A record from before this
-- version keeps '' in missing_start until its next gap opens, also when
-- its window already holds such a completion.
ALTER TABLE watch_health ADD COLUMN missing_start TEXT NOT NULL DEFAULT '';
ALTER TABLE watch_health ADD COLUMN missing_end TEXT NOT NULL DEFAULT '';
