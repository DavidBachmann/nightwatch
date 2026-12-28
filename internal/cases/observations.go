package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// StoredObservation is a live observation with its place in the store.
type StoredObservation struct {
	observe.Observation
	// ID orders observations by arrival in the store.
	ID         int64
	Feed       string
	ReceivedAt time.Time
	// Conflict is true when another delivery used the same key with
	// different values. Definitive counts exclude it.
	Conflict bool
	// History is true for an observation from a history import. It counts
	// for baselines only: it never opens a case, matches a watch or
	// verifies a feed.
	History bool
}

// RecordResult counts what one delivery did.
type RecordResult struct {
	Stored int
	// Duplicates repeat a stored observation exactly.
	Duplicates int
	// Conflicts used a stored key with different values. The stored
	// observation is marked as a conflict, whichever copy came first.
	Conflicts int
}

// RecordObservations stores live observations from one feed in a single
// transaction. A key that the feed already holds with the same values is a
// duplicate, so a retried delivery never counts twice. The same key with
// different values is a conflict: Nightwatch cannot tell which copy is true,
// so the stored observation is marked and the delivery is logged. Arrival
// times may differ between transports and do not count as values.
func (s *Store) RecordObservations(ctx context.Context, feed string, obs []observe.Observation, receivedAt time.Time) (RecordResult, error) {
	r, _, err := s.RecordDelivery(ctx, feed, obs, receivedAt)
	return r, err
}

// RecordDelivery is RecordObservations that also returns the fresh
// observations, by index into obs. A fresh observation is one whose stored
// row carries this delivery's receivedAt: a row stored now, or a duplicate
// of a row that an earlier attempt of the same delivery stored. A retry
// passes the same receivedAt, so a lost acknowledgement does not hide the
// rows it stored. A duplicate of an older delivery is not fresh. The
// duplicate check reads the stored receipt time, so this costs no extra
// query.
func (s *Store) RecordDelivery(ctx context.Context, feed string, obs []observe.Observation, receivedAt time.Time) (RecordResult, []int, error) {
	var (
		r     RecordResult
		fresh []int
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for i, o := range obs {
			isFresh, err := recordObservation(ctx, tx, feed, o, receivedAt, nil, &r)
			if err != nil {
				return err
			}
			if isFresh {
				fresh = append(fresh, i)
			}
		}
		return nil
	})
	if err != nil {
		return RecordResult{}, nil, err
	}
	return r, fresh, nil
}

// recordObservation stores one observation, or counts it as a duplicate or
// a conflict, and reports whether the stored row is fresh: see
// RecordDelivery. history is the import of a history observation, or nil
// for a live one.
func recordObservation(ctx context.Context, tx *sql.Tx, feed string, o observe.Observation, receivedAt time.Time, history any, r *RecordResult) (bool, error) {
	row, err := observationRow(o)
	if err != nil {
		return false, err
	}
	received := formatTime(receivedAt)
	res, err := tx.ExecContext(ctx, `INSERT INTO observations
		(feed, key, source, service, environment, completed_at, arrived_at, received_at,
		 request_id, id_scope, operation, status, outcome, region, instance,
		 credential_ref, integration_ref, tenant_ref, rows, record_refs, unapproved, history_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (feed, key) DO NOTHING`,
		feed, o.Key(), o.Source, o.Service, o.Environment, row.completed, row.arrived, received,
		o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome), o.Region, o.Instance,
		o.CredentialRef, o.IntegrationRef, o.TenantRef, row.rows, row.refs, o.UnapprovedRoute, history)
	if err != nil {
		return false, fmt.Errorf("store observation: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		r.Stored++
		return true, nil
	}
	same, err := sameObservation(ctx, tx, feed, o, row)
	if err != nil {
		return false, err
	}
	if same.found {
		r.Duplicates++
		return same.received == received, nil
	}
	r.Conflicts++
	if _, err := tx.ExecContext(ctx, `UPDATE observations SET conflict = 1 WHERE feed = ? AND key = ?`, feed, o.Key()); err != nil {
		return false, fmt.Errorf("mark conflict: %w", err)
	}
	// A retried delivery passes the same receivedAt, so its conflict is
	// logged once.
	if _, err := tx.ExecContext(ctx, `INSERT INTO observation_conflicts (feed, key, completed_at, operation, received_at)
		SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM observation_conflicts
			WHERE feed = ? AND key = ? AND completed_at = ? AND operation = ? AND received_at = ?)`,
		feed, o.Key(), row.completed, o.Operation, received,
		feed, o.Key(), row.completed, o.Operation, received); err != nil {
		return false, fmt.Errorf("log conflict: %w", err)
	}
	return false, nil
}

// storedValues are the columns of one observation in their stored form.
type storedValues struct {
	completed           string
	arrived, rows, refs any
}

func observationRow(o observe.Observation) (storedValues, error) {
	v := storedValues{completed: formatTime(o.Time)}
	if !o.Arrived.IsZero() {
		v.arrived = formatTime(o.Arrived)
	}
	if o.Rows != nil {
		v.rows = *o.Rows
	}
	if o.RecordRefs != nil {
		b, err := json.Marshal(o.RecordRefs)
		if err != nil {
			return storedValues{}, err
		}
		v.refs = string(b)
	}
	return v, nil
}

// sameRow is the stored observation that holds o's values, if any.
// history says that it came from a history import.
type sameRow struct {
	found    bool
	received string
	conflict bool
	history  bool
}

// sameObservation finds the stored observation with o's key that holds the
// same values as o, apart from arrival and receipt times.
func sameObservation(ctx context.Context, tx *sql.Tx, feed string, o observe.Observation, v storedValues) (sameRow, error) {
	var r sameRow
	err := tx.QueryRowContext(ctx, `SELECT received_at, conflict, history_id IS NOT NULL FROM observations
		WHERE feed = ? AND key = ? AND source = ? AND service = ? AND environment = ? AND completed_at = ?
		  AND request_id = ? AND id_scope = ? AND operation = ? AND status = ? AND outcome = ?
		  AND region = ? AND instance = ? AND credential_ref = ? AND integration_ref = ? AND tenant_ref = ?
		  AND rows IS ? AND record_refs IS ?`,
		feed, o.Key(), o.Source, o.Service, o.Environment, v.completed,
		o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome),
		o.Region, o.Instance, o.CredentialRef, o.IntegrationRef, o.TenantRef, v.rows, v.refs).Scan(&r.received, &r.conflict, &r.history)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return sameRow{}, nil
	case err != nil:
		return sameRow{}, fmt.Errorf("compare observation: %w", err)
	}
	r.found = true
	return r, nil
}

// ObservationsSince returns up to limit observations with an ID above
// afterID, in ID order. A reader keeps the last ID it handled as its cursor.
func (s *Store) ObservationsSince(ctx context.Context, afterID int64, limit int) ([]StoredObservation, error) {
	return observationsSince(ctx, s.db, afterID, limit)
}

func observationsSince(ctx context.Context, q querier, afterID int64, limit int) ([]StoredObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+observationColumns+` FROM observations WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredObservation
	for rows.Next() {
		o, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// observationColumns are the columns that scanObservation reads.
const observationColumns = `id, feed, source, service, environment, completed_at,
	arrived_at, received_at, request_id, id_scope, operation, status, outcome, region, instance,
	credential_ref, integration_ref, tenant_ref, rows, record_refs, conflict, unapproved, history_id IS NOT NULL`

func scanObservation(row rowScanner, extra ...any) (StoredObservation, error) {
	var (
		o                            StoredObservation
		completed, received, outcome string
		arrived, refs                sql.NullString
		count                        sql.NullInt64
	)
	dest := []any{&o.ID, &o.Feed, &o.Source, &o.Service, &o.Environment, &completed,
		&arrived, &received, &o.RequestID, &o.IDScope, &o.Operation, &o.Status, &outcome,
		&o.Region, &o.Instance, &o.CredentialRef, &o.IntegrationRef, &o.TenantRef, &count, &refs, &o.Conflict,
		&o.UnapprovedRoute, &o.History}
	err := row.Scan(append(dest, extra...)...)
	if err != nil {
		return StoredObservation{}, err
	}
	o.Outcome = observe.Outcome(outcome)
	if o.Time, err = parseTime(completed); err != nil {
		return StoredObservation{}, err
	}
	if o.ReceivedAt, err = parseTime(received); err != nil {
		return StoredObservation{}, err
	}
	if arrived.Valid {
		if o.Arrived, err = parseTime(arrived.String); err != nil {
			return StoredObservation{}, err
		}
	}
	if count.Valid {
		n := int(count.Int64)
		o.Rows = &n
	}
	if refs.Valid {
		if o.RecordRefs, err = decodeRecordRefs(refs.String); err != nil {
			return StoredObservation{}, err
		}
	}
	return o, nil
}

// decodeRecordRefs reads stored record refs. Only a JSON array lists refs:
// any other JSON value, null included, means that the refs are missing, as
// the grouped counts of a baseline read them.
func decodeRecordRefs(s string) ([]string, error) {
	var raw json.RawMessage
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[0] != '[' {
		return nil, nil
	}
	var refs []string
	err := json.Unmarshal(raw, &refs)
	return refs, err
}

// HistoryImport is one history import of a feed. First and Last are the
// completion times of its first and last observation before the cutoff.
type HistoryImport struct {
	ID          int64
	Feed        string
	First, Last time.Time
	Lines       int
	RecordResult
	// Skipped counts the observations that complete at or after Cutoff:
	// the live feed covers that time.
	Skipped int
	Cutoff  time.Time
	// Spans counts the stretches of the import that the baseline counts
	// as observed: runs of stored observations with no gap longer than
	// HistoryRequest.Hole.
	Spans int
}

// HistoryOverlapError refuses a history import whose interval overlaps an
// earlier import of the same feed and pairing, so no request counts twice.
type HistoryOverlapError struct {
	// First and Last bound the earlier import.
	First, Last time.Time
}

func (e *HistoryOverlapError) Error() string {
	return fmt.Sprintf("the export overlaps history that this feed already holds, from %s to %s; import only a period that it does not hold",
		e.First.UTC().Format(time.RFC3339), e.Last.UTC().Format(time.RFC3339))
}

// HistoryRequest is one history import: approved observations of one feed
// that an operator read from a log export with the feed's own mapping.
type HistoryRequest struct {
	// Scope spans the current pairing and the pairings that it extends:
	// the import records Bindings[0], an overlap with an import of any of
	// Bindings is refused, and PairedAt is when the oldest of them started.
	Scope        BaselineScope
	Observations []observe.Observation
	// Lines is the export's line count.
	Lines int
	// Hole is the longest time between two lines that still counts as
	// covered. A longer one is a hole in the export, never zero traffic.
	Hole  time.Duration
	Actor string
}

// ImportHistory stores a history import in one transaction. History fills
// only the time before the first live observation of the scope's pairings,
// or before now when they have none, so it never counts twice with live
// traffic. It refuses an import that overlaps an earlier import of these
// pairings with a HistoryOverlapError. An import that stores nothing leaves
// no record.
func (s *Store) ImportHistory(ctx context.Context, r HistoryRequest, now time.Time) (HistoryImport, error) {
	sc := r.Scope
	if len(sc.Bindings) == 0 {
		return HistoryImport{}, errors.New("import history: the scope names no pairing")
	}
	bindings, err := json.Marshal(sc.Bindings)
	if err != nil {
		return HistoryImport{}, err
	}
	h := HistoryImport{Feed: sc.Feed, Lines: r.Lines, Cutoff: now.UTC().Truncate(time.Millisecond)}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if !sc.PairedAt.IsZero() {
			var first sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT MIN(completed_at) FROM observations
				WHERE feed = ? AND history_id IS NULL AND received_at >= ?`, sc.Feed, formatTime(sc.PairedAt)).Scan(&first); err != nil {
				return fmt.Errorf("find the first live observation: %w", err)
			}
			if first.Valid {
				t, err := parseTime(first.String)
				if err != nil {
					return err
				}
				h.Cutoff = minTime(h.Cutoff, t)
			}
		}
		var keep []observe.Observation
		for _, o := range r.Observations {
			if o.Time.Before(h.Cutoff) {
				keep = append(keep, o)
			} else {
				h.Skipped++
			}
		}
		if len(keep) == 0 {
			return nil
		}
		slices.SortFunc(keep, func(a, b observe.Observation) int { return a.Time.Compare(b.Time) })
		h.First, h.Last = keep[0].Time, keep[len(keep)-1].Time
		var oldFirst, oldLast string
		err := tx.QueryRowContext(ctx, `SELECT first_at, last_at FROM history_imports
			WHERE feed = ? AND binding IN (SELECT value FROM json_each(?)) AND first_at <= ? AND last_at >= ?
			ORDER BY first_at LIMIT 1`,
			sc.Feed, string(bindings), formatTime(h.Last), formatTime(h.First)).Scan(&oldFirst, &oldLast)
		switch {
		case err == nil:
			overlap := &HistoryOverlapError{}
			if overlap.First, err = parseTime(oldFirst); err == nil {
				overlap.Last, err = parseTime(oldLast)
			}
			if err != nil {
				return err
			}
			return overlap
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("find an overlapping import: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO history_imports (feed, binding, first_at, last_at, lines, stored,
			duplicates, conflicts, skipped, imported_by, imported_at) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0, ?, ?) RETURNING id`,
			sc.Feed, sc.Bindings[0], formatTime(h.First), formatTime(h.Last), r.Lines, r.Actor, formatTime(now)).Scan(&h.ID); err != nil {
			return fmt.Errorf("record the history import: %w", err)
		}
		fresh := make([]bool, len(keep))
		for i, o := range keep {
			if fresh[i], err = recordObservation(ctx, tx, sc.Feed, o, now, h.ID, &h.RecordResult); err != nil {
				return err
			}
		}
		if h.Stored == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM history_imports WHERE id = ?`, h.ID)
			h.ID = 0
			return err
		}
		// A span runs over consecutive stored observations. A duplicate or a
		// conflict belongs to an earlier pairing or import, which the current
		// baseline does not read, so its time is a hole, never zero traffic.
		start := -1
		for i := 0; i <= len(keep); i++ {
			if start >= 0 && (i == len(keep) || !fresh[i] || keep[i].Time.Sub(keep[i-1].Time) > r.Hole) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO history_spans (import_id, start_at, end_at) VALUES (?, ?, ?)`,
					h.ID, formatTime(keep[start].Time), formatTime(keep[i-1].Time)); err != nil {
					return fmt.Errorf("record a history span: %w", err)
				}
				h.Spans++
				start = -1
			}
			if start < 0 && i < len(keep) && fresh[i] {
				start = i
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE history_imports SET stored = ?, duplicates = ?, conflicts = ?, skipped = ?
			WHERE id = ?`, h.Stored, h.Duplicates, h.Conflicts, h.Skipped, h.ID); err != nil {
			return fmt.Errorf("record the history import: %w", err)
		}
		return appendAuditAs(ctx, tx, now, r.Actor, AuditHistoryImported, sc.Feed,
			fmt.Sprintf("stored %d, duplicates %d, conflicts %d, skipped %d", h.Stored, h.Duplicates, h.Conflicts, h.Skipped))
	})
	if err != nil {
		return HistoryImport{}, fmt.Errorf("import history: %w", err)
	}
	return h, nil
}
