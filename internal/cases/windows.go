package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// PendingWindows returns the IDs of up to limit complete windows that changed
// since the rules last saw them, oldest first. A window is complete when its
// minute starts at or before completeBefore.
func (s *Store) PendingWindows(ctx context.Context, completeBefore time.Time, limit int) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM windows
		WHERE pending = 1 AND minute_start <= ?
		ORDER BY minute_start, id
		LIMIT ?`, formatTime(completeBefore), limit)
	if err != nil {
		return nil, fmt.Errorf("query pending windows: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan pending window: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query pending windows: %w", err)
	}
	return ids, nil
}

// Verdict is a rule's decision about one complete window.
type Verdict struct {
	// Signal is empty when no rule fired.
	Signal detect.Signal
	// Uncovered means the credential has no baseline.
	Uncovered bool
	// ExpectedRequests and ExpectedRegions come from the baseline. A new
	// incident's job keeps them with its signal.
	ExpectedRequests int
	ExpectedRegions  int
}

// Rule decides about a complete window. A Rule must be pure, because it runs
// inside the write transaction.
type Rule func(detect.Window) Verdict

// Evaluation is the outcome of applying the rules to one window.
type Evaluation struct {
	Window detect.Window
	// Signal is empty when no rule fired.
	Signal detect.Signal
	// Uncovered means the credential has no baseline. The store recorded a
	// coverage warning.
	Uncovered bool
	// Incident is the active incident for the signal's fingerprint. It is
	// set only when a rule fired.
	Incident Incident
	// Opened reports whether this firing opened the incident.
	Opened bool
}

// EvaluateWindow applies rule to the window with the given ID and records the
// result in one transaction. When the rule fires, the transaction opens or
// updates the incident and, for a new incident, queues its job and any page.
// A window that is no longer pending returns a zero Evaluation.
func (s *Store) EvaluateWindow(ctx context.Context, id int64, now time.Time, rule Rule) (Evaluation, error) {
	var ev Evaluation
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w, pending, err := loadWindow(ctx, tx, id)
		if err != nil {
			return err
		}
		if !pending {
			return nil
		}
		ev.Window = w
		verdict := rule(w)
		ev.Signal, ev.Uncovered = verdict.Signal, verdict.Uncovered
		if ev.Uncovered {
			if err := recordCoverageWarning(ctx, tx, w); err != nil {
				return err
			}
		}
		if ev.Signal != "" {
			if ev.Incident, ev.Opened, err = s.recordFiring(ctx, tx, id, w, verdict, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE windows SET pending = 0 WHERE id = ?`, id); err != nil {
			return fmt.Errorf("mark window evaluated: %w", err)
		}
		return nil
	})
	if err != nil {
		return Evaluation{}, fmt.Errorf("evaluate window %d: %w", id, err)
	}
	return ev, nil
}

func recordCoverageWarning(ctx context.Context, tx *sql.Tx, w detect.Window) error {
	minute := formatTime(w.MinuteStart)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO coverage_warnings (service, environment, integration_ref, credential_ref, first_seen, last_seen, evaluations)
		VALUES (?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT (service, environment, integration_ref, credential_ref) DO UPDATE SET
			first_seen = MIN(first_seen, excluded.first_seen),
			last_seen = MAX(last_seen, excluded.last_seen),
			evaluations = evaluations + 1`,
		w.Key.Service, w.Key.Environment, w.Key.IntegrationRef, w.Key.CredentialRef, minute, minute); err != nil {
		return fmt.Errorf("record coverage warning: %w", err)
	}
	return nil
}

// Window returns the window of key for the minute that starts at minuteStart.
func (s *Store) Window(ctx context.Context, key detect.CredentialKey, minuteStart time.Time) (detect.Window, bool, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM windows
		WHERE service = ? AND environment = ? AND integration_ref = ? AND credential_ref = ? AND minute_start = ?`,
		key.Service, key.Environment, key.IntegrationRef, key.CredentialRef, formatTime(minuteStart),
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return detect.Window{}, false, nil
	}
	if err != nil {
		return detect.Window{}, false, fmt.Errorf("find window: %w", err)
	}
	w, _, err := loadWindow(ctx, s.db, id)
	if err != nil {
		return detect.Window{}, false, err
	}
	return w, true, nil
}

func loadWindow(ctx context.Context, q querier, id int64) (detect.Window, bool, error) {
	var (
		w       detect.Window
		minute  string
		pending bool
	)
	err := q.QueryRowContext(ctx, `
		SELECT service, environment, integration_ref, credential_ref, minute_start, reads, pending
		FROM windows WHERE id = ?`, id,
	).Scan(&w.Key.Service, &w.Key.Environment, &w.Key.IntegrationRef, &w.Key.CredentialRef, &minute, &w.Reads, &pending)
	if err != nil {
		return detect.Window{}, false, fmt.Errorf("load window %d: %w", id, err)
	}
	if w.MinuteStart, err = parseTime(minute); err != nil {
		return detect.Window{}, false, err
	}

	rows, err := q.QueryContext(ctx, `SELECT region_ref FROM window_regions WHERE window_id = ? ORDER BY region_ref`, id)
	if err != nil {
		return detect.Window{}, false, fmt.Errorf("load window regions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var region string
		if err := rows.Scan(&region); err != nil {
			return detect.Window{}, false, fmt.Errorf("scan window region: %w", err)
		}
		w.Regions = append(w.Regions, region)
	}
	if err := rows.Err(); err != nil {
		return detect.Window{}, false, fmt.Errorf("load window regions: %w", err)
	}
	return w, pending, nil
}
