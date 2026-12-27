package cases

import (
	"context"
	"database/sql"
	"encoding/json"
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
}

// RecordObservations stores live observations from one feed in a single
// transaction. An observation whose key the feed already holds is a
// duplicate: it is counted, not stored again, so a retried delivery never
// counts twice.
func (s *Store) RecordObservations(ctx context.Context, feed string, obs []observe.Observation, receivedAt time.Time) (stored, duplicates int, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO observations
			(feed, key, source, service, environment, completed_at, arrived_at, received_at,
			 request_id, id_scope, operation, status, outcome, region, instance,
			 credential_ref, integration_ref, tenant_ref, rows, record_refs)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (feed, key) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, o := range obs {
			var arrived, rows, refs any
			if !o.Arrived.IsZero() {
				arrived = formatTime(o.Arrived)
			}
			if o.Rows != nil {
				rows = *o.Rows
			}
			if o.RecordRefs != nil {
				b, err := json.Marshal(o.RecordRefs)
				if err != nil {
					return err
				}
				refs = string(b)
			}
			res, err := stmt.ExecContext(ctx, feed, o.Key(), o.Source, o.Service, o.Environment,
				formatTime(o.Time), arrived, formatTime(receivedAt),
				o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome), o.Region, o.Instance,
				o.CredentialRef, o.IntegrationRef, o.TenantRef, rows, refs)
			if err != nil {
				return fmt.Errorf("store observation: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 1 {
				stored++
			} else {
				duplicates++
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return stored, duplicates, nil
}

// ObservationsSince returns up to limit observations with an ID above
// afterID, in ID order. A reader keeps the last ID it handled as its cursor.
func (s *Store) ObservationsSince(ctx context.Context, afterID int64, limit int) ([]StoredObservation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, feed, source, service, environment, completed_at,
		arrived_at, received_at, request_id, id_scope, operation, status, outcome, region, instance,
		credential_ref, integration_ref, tenant_ref, rows, record_refs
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
			&o.Region, &o.Instance, &o.CredentialRef, &o.IntegrationRef, &o.TenantRef, &count, &refs); err != nil {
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
