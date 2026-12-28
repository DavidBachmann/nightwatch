package cases

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// IngestResult counts the events of one batch.
type IngestResult struct {
	Accepted   int
	Duplicates int
}

// IngestEvents stores a validated batch in one transaction. An event whose
// source and event ID are already stored is a duplicate: it is ignored and
// changes no count. A successful read adds to its window and marks the window
// for evaluation, also when the window was already evaluated.
func (s *Store) IngestEvents(ctx context.Context, events []ingest.Event, receivedAt time.Time) (IngestResult, error) {
	var res IngestResult
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		insertEvent, err := tx.PrepareContext(ctx, `
			INSERT INTO events (source, event_id, kind, observed_at, received_at, service, environment,
				integration_ref, credential_ref, request_ref, region_ref, outcome, operation)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (source, event_id) DO NOTHING`)
		if err != nil {
			return fmt.Errorf("prepare event insert: %w", err)
		}
		defer insertEvent.Close()

		addRead, err := tx.PrepareContext(ctx, `
			INSERT INTO windows (service, environment, integration_ref, credential_ref, minute_start, reads)
			VALUES (?, ?, ?, ?, ?, 1)
			ON CONFLICT (service, environment, integration_ref, credential_ref, minute_start)
			DO UPDATE SET reads = reads + 1, pending = 1
			RETURNING id`)
		if err != nil {
			return fmt.Errorf("prepare window upsert: %w", err)
		}
		defer addRead.Close()

		addRegion, err := tx.PrepareContext(ctx, `
			INSERT INTO window_regions (window_id, region_ref) VALUES (?, ?)
			ON CONFLICT DO NOTHING`)
		if err != nil {
			return fmt.Errorf("prepare region insert: %w", err)
		}
		defer addRegion.Close()

		received := formatTime(receivedAt)
		for _, e := range events {
			r, err := insertEvent.ExecContext(ctx, e.Source, e.EventID, e.Kind, formatTime(e.ObservedAt), received,
				e.Service, e.Environment, e.IntegrationRef, e.CredentialRef, e.RequestRef, e.RegionRef, e.Outcome, e.Operation)
			if err != nil {
				return fmt.Errorf("insert event: %w", err)
			}
			if n, err := r.RowsAffected(); err != nil {
				return fmt.Errorf("insert event: %w", err)
			} else if n == 0 {
				res.Duplicates++
				continue
			}
			res.Accepted++

			switch {
			case e.CountsAsRead():
				var windowID int64
				minute := formatTime(detect.MinuteStart(e.ObservedAt))
				if err := addRead.QueryRowContext(ctx, e.Service, e.Environment, e.IntegrationRef, e.CredentialRef, minute).Scan(&windowID); err != nil {
					return fmt.Errorf("add read to window: %w", err)
				}
				if _, err := addRegion.ExecContext(ctx, windowID, e.RegionRef); err != nil {
					return fmt.Errorf("add region to window: %w", err)
				}
			case e.Kind == ingest.KindHeartbeat:
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO collectors (source, last_heartbeat_at) VALUES (?, ?)
					ON CONFLICT (source) DO UPDATE SET last_heartbeat_at = MAX(last_heartbeat_at, excluded.last_heartbeat_at)`,
					e.Source, received); err != nil {
					return fmt.Errorf("record heartbeat: %w", err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return IngestResult{}, err
	}
	return res, nil
}
