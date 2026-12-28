-- The last window of a feed in which the breadth rule could not compare one
-- operation and credential, because some completions carry no record refs:
-- a JSON object with the window, the pair and the count of completions
-- without refs, or NULL when there was none. It holds counts only, never a
-- record ref.
ALTER TABLE baseline_cursor ADD COLUMN last_unknown_breadth TEXT;
