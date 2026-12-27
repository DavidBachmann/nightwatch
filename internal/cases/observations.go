package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
		received := formatTime(receivedAt)
		for i, o := range obs {
			row, err := observationRow(o)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO observations
				(feed, key, source, service, environment, completed_at, arrived_at, received_at,
				 request_id, id_scope, operation, status, outcome, region, instance,
				 credential_ref, integration_ref, tenant_ref, rows, record_refs)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (feed, key) DO NOTHING`,
				feed, o.Key(), o.Source, o.Service, o.Environment, row.completed, row.arrived, formatTime(receivedAt),
				o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome), o.Region, o.Instance,
				o.CredentialRef, o.IntegrationRef, o.TenantRef, row.rows, row.refs)
			if err != nil {
				return fmt.Errorf("store observation: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 1 {
				r.Stored++
				fresh = append(fresh, i)
				continue
			}
			same, err := sameObservation(ctx, tx, feed, o, row)
			if err != nil {
				return err
			}
			if same.found {
				r.Duplicates++
				if same.received == received {
					fresh = append(fresh, i)
				}
				continue
			}
			r.Conflicts++
			if _, err := tx.ExecContext(ctx, `UPDATE observations SET conflict = 1 WHERE feed = ? AND key = ?`, feed, o.Key()); err != nil {
				return fmt.Errorf("mark conflict: %w", err)
			}
			// A retried delivery passes the same receivedAt, so its
			// conflict is logged once.
			if _, err := tx.ExecContext(ctx, `INSERT INTO observation_conflicts (feed, key, completed_at, operation, received_at)
				SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM observation_conflicts
					WHERE feed = ? AND key = ? AND completed_at = ? AND operation = ? AND received_at = ?)`,
				feed, o.Key(), row.completed, o.Operation, formatTime(receivedAt),
				feed, o.Key(), row.completed, o.Operation, formatTime(receivedAt)); err != nil {
				return fmt.Errorf("log conflict: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return RecordResult{}, nil, err
	}
	return r, fresh, nil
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
type sameRow struct {
	found    bool
	received string
	conflict bool
}

// sameObservation finds the stored observation with o's key that holds the
// same values as o, apart from arrival and receipt times.
func sameObservation(ctx context.Context, tx *sql.Tx, feed string, o observe.Observation, v storedValues) (sameRow, error) {
	var r sameRow
	err := tx.QueryRowContext(ctx, `SELECT received_at, conflict FROM observations
		WHERE feed = ? AND key = ? AND source = ? AND service = ? AND environment = ? AND completed_at = ?
		  AND request_id = ? AND id_scope = ? AND operation = ? AND status = ? AND outcome = ?
		  AND region = ? AND instance = ? AND credential_ref = ? AND integration_ref = ? AND tenant_ref = ?
		  AND rows IS ? AND record_refs IS ?`,
		feed, o.Key(), o.Source, o.Service, o.Environment, v.completed,
		o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome),
		o.Region, o.Instance, o.CredentialRef, o.IntegrationRef, o.TenantRef, v.rows, v.refs).Scan(&r.received, &r.conflict)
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
	rows, err := q.QueryContext(ctx, `SELECT id, feed, source, service, environment, completed_at,
		arrived_at, received_at, request_id, id_scope, operation, status, outcome, region, instance,
		credential_ref, integration_ref, tenant_ref, rows, record_refs, conflict
		FROM observations WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredObservation
	for rows.Next() {
		var (
			o                            StoredObservation
			completed, received, outcome string
			arrived, refs                sql.NullString
			count                        sql.NullInt64
		)
		if err := rows.Scan(&o.ID, &o.Feed, &o.Source, &o.Service, &o.Environment, &completed,
			&arrived, &received, &o.RequestID, &o.IDScope, &o.Operation, &o.Status, &outcome,
			&o.Region, &o.Instance, &o.CredentialRef, &o.IntegrationRef, &o.TenantRef, &count, &refs, &o.Conflict); err != nil {
			return nil, err
		}
		o.Outcome = observe.Outcome(outcome)
		if o.Time, err = parseTime(completed); err != nil {
			return nil, err
		}
		if o.ReceivedAt, err = parseTime(received); err != nil {
			return nil, err
		}
		if arrived.Valid {
			if o.Arrived, err = parseTime(arrived.String); err != nil {
				return nil, err
			}
		}
		if count.Valid {
			n := int(count.Int64)
			o.Rows = &n
		}
		if refs.Valid {
			if err := json.Unmarshal([]byte(refs.String), &o.RecordRefs); err != nil {
				return nil, err
			}
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
