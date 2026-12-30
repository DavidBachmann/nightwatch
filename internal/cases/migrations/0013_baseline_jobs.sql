-- A job of a baseline case has no window row: it freezes the baseline
-- window that opened the case. signal_window_start is the start of that
-- window, signal_window_seconds its length and signal_operation the
-- operation of the break. The counts go in the signal_ columns of the job,
-- from the checked case of the window. A job of a built-in rule keeps the
-- defaults and reads its minute from its window row.
ALTER TABLE jobs ADD COLUMN signal_window_start TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN signal_window_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN signal_operation TEXT NOT NULL DEFAULT '';

-- The first attempt of a job chooses its recipe and the request that its
-- signal names, and every later attempt reuses them: a read that joins the
-- case between two attempts changes neither the signal that the detector
-- registers nor the recipe. recipe is '' until the first attempt chooses.
-- subject_request_ref and subject_operation are '' when the signal names
-- no request.
ALTER TABLE jobs ADD COLUMN recipe TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN subject_request_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN subject_operation TEXT NOT NULL DEFAULT '';

-- notice_key makes a notice unique: a baseline window that may hold a
-- break that no checked case covers gets one notice per window and reason.
-- It is '' for every other delivery.
ALTER TABLE deliveries ADD COLUMN notice_key TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX deliveries_notice_key ON deliveries (notice_key) WHERE notice_key <> '';
