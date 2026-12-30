-- A page or a case file of a watch case carries the approval that was in
-- force when the detector queued it: approved_route and approved_version. It
-- names that approval to the notifier, and it goes out only while that
-- approval is the watch's current, unrefused approval of its kind. So when
-- an operator approves new recipients, older pages and case files stay
-- private until the operator releases them. A test page keeps in
-- approved_route the route that it asks for, or '' for the primary route.
ALTER TABLE deliveries ADD COLUMN approved_route TEXT NOT NULL DEFAULT '';
ALTER TABLE deliveries ADD COLUMN approved_version TEXT NOT NULL DEFAULT '';

-- A case file goes by email to the Resend recipients. A watch case's case
-- file goes out only under the watch's case-file approval: an accepted test
-- page on route resend that an operator approved for the watch's case
-- files. Enabling a watch with a test page on route resend approves its
-- case files too. files_refused holds the fixed code with which the
-- notifier refused that approval. held_since is when the watch stopped
-- paging because its approval was refused or missing, or ''.
ALTER TABLE watches ADD COLUMN files_test_page_id INTEGER REFERENCES deliveries (id);
ALTER TABLE watches ADD COLUMN files_version TEXT NOT NULL DEFAULT '';
ALTER TABLE watches ADD COLUMN files_refused TEXT NOT NULL DEFAULT '';
ALTER TABLE watches ADD COLUMN held_since TEXT NOT NULL DEFAULT '';

UPDATE watches SET files_test_page_id = enabled_test_page_id, files_version = approved_version,
    files_refused = approval_refused
WHERE approved_route = 'resend' AND approved_version <> '';

-- Pending deliveries of watch cases take the approval that their watch has
-- now. A case file of a watch without a case-file approval takes none, so
-- it stays private.
UPDATE deliveries SET
    approved_route = (SELECT w.approved_route FROM incidents i JOIN watches w ON w.id = i.watch_id
        WHERE i.id = deliveries.incident_id),
    approved_version = (SELECT w.approved_version FROM incidents i JOIN watches w ON w.id = i.watch_id
        WHERE i.id = deliveries.incident_id)
WHERE kind = 'page' AND status = 'pending'
    AND incident_id IN (SELECT id FROM incidents WHERE watch_id IS NOT NULL);
UPDATE deliveries SET
    approved_route = 'resend',
    approved_version = (SELECT w.files_version FROM incidents i JOIN watches w ON w.id = i.watch_id
        WHERE i.id = deliveries.incident_id)
WHERE kind = 'export' AND status = 'pending'
    AND incident_id IN (SELECT id FROM incidents WHERE watch_id IS NOT NULL);
