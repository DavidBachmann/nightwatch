package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// The queries of the weekly report. The store has one connection, so a long
// statement holds up the intake. Each statement here reads a bounded part of
// an index of the observations, or a table that grows with the cases.

// receivedStep is the time that one count of the observations spans. The
// intake can write between two counts.
const receivedStep = time.Hour

// MaxWeeklyMatches bounds the matches of one watch that WatchMatchesBetween
// reads.
const MaxWeeklyMatches = 10000

// ReceivedBetween counts the live observations that the store received from
// a feed in [from, to). It leaves out duplicates, which the store never
// keeps, and history imports.
func (s *Store) ReceivedBetween(ctx context.Context, feed string, from, to time.Time) (int64, error) {
	var total int64
	for start := from; start.Before(to); start = start.Add(receivedStep) {
		var n int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE feed = ? AND received_at >= ? AND received_at < ?`,
			feed, formatTime(start), formatTime(minTime(start.Add(receivedStep), to))).Scan(&n); err != nil {
			return 0, fmt.Errorf("count the observations of %s: %w", feed, err)
		}
		total += n
	}
	// The rows of an import carry the time of the import.
	var imported int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(stored), 0) FROM history_imports
		WHERE feed = ? AND imported_at >= ? AND imported_at < ?`, feed, formatTime(from), formatTime(to)).Scan(&imported); err != nil {
		return 0, fmt.Errorf("count the imported observations of %s: %w", feed, err)
	}
	return total - imported, nil
}

// FeedGapsBetween returns the gaps of a feed that touch [from, to), open ones
// first and then the newest, up to limit, and how many there are.
func (s *Store) FeedGapsBetween(ctx context.Context, feed string, from, to time.Time, limit int) ([]FeedGap, int, error) {
	const touching = ` FROM feed_gaps WHERE feed = ? AND started_at < ? AND (ended_at IS NULL OR ended_at > ?)`
	args := []any{feed, formatTime(to), formatTime(from)}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+touching, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count feed gaps: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, feed, reason, started_at, ended_at, lost`+touching+
		` ORDER BY ended_at IS NOT NULL, started_at DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, 0, fmt.Errorf("read feed gaps: %w", err)
	}
	gaps, err := scanGaps(rows)
	return gaps, total, err
}

// CaseLine is one case of a list. ResolvedAt is zero for an open case.
type CaseLine struct {
	ID         int64
	Signal     detect.Signal
	Assessment string
	State      State
	OpenedAt   time.Time
	ResolvedAt time.Time
}

const caseLineColumns = `id, signal, assessment, state, opened_at, resolved_at`

func (s *Store) caseLines(ctx context.Context, query string, args ...any) ([]CaseLine, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list cases: %w", err)
	}
	defer rows.Close()
	var out []CaseLine
	for rows.Next() {
		var (
			c                CaseLine
			opened, resolved string
		)
		if err := rows.Scan(&c.ID, &c.Signal, &c.Assessment, &c.State, &opened, &resolved); err != nil {
			return nil, fmt.Errorf("list cases: %w", err)
		}
		if c.OpenedAt, err = parseTime(opened); err != nil {
			return nil, err
		}
		if resolved != "" {
			if c.ResolvedAt, err = parseTime(resolved); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CaseActivity is what happened to the cases of a period. Cases holds the
// newest cases that opened or closed in it, and Total counts all of them.
// OpenedWaiting counts the ones among Opened that wait for a person now.
type CaseActivity struct {
	Opened, OpenedWaiting, Resolved, Total int
	Cases                                  []CaseLine
}

// waitingSQL matches a case that waits for a person: its state says so, or
// it is a new case that no job works on, such as the case of a watch
// without a question.
const waitingSQL = `(state = 'needs_human' OR (state = 'detected'
	AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.incident_id = incidents.id AND j.status = 'pending')))`

// CasesBetween returns what happened to the cases in [from, to).
func (s *Store) CasesBetween(ctx context.Context, from, to time.Time, limit int) (CaseActivity, error) {
	const opened, resolved = `(opened_at >= ?1 AND opened_at < ?2)`, `(resolved_at >= ?1 AND resolved_at < ?2)`
	var a CaseActivity
	start, end := formatTime(from), formatTime(to)
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(`+opened+`), 0), COALESCE(SUM(`+opened+` AND `+waitingSQL+`), 0),
		COALESCE(SUM(`+resolved+`), 0), COUNT(*) FROM incidents WHERE `+opened+` OR `+resolved, start, end).
		Scan(&a.Opened, &a.OpenedWaiting, &a.Resolved, &a.Total); err != nil {
		return CaseActivity{}, fmt.Errorf("count cases: %w", err)
	}
	var err error
	a.Cases, err = s.caseLines(ctx, `SELECT `+caseLineColumns+` FROM incidents WHERE `+opened+` OR `+resolved+
		` ORDER BY id DESC LIMIT ?3`, start, end, limit)
	return a, err
}

// WaitingCases returns the open cases that wait for a person, newest first
// and up to limit, and how many there are.
func (s *Store) WaitingCases(ctx context.Context, limit int) ([]CaseLine, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE `+waitingSQL).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count waiting cases: %w", err)
	}
	list, err := s.caseLines(ctx, `SELECT `+caseLineColumns+` FROM incidents WHERE `+waitingSQL+` ORDER BY id DESC LIMIT ?`, limit)
	return list, total, err
}

// InvestigationCounts counts the investigations that ended in a period.
// Verified, Rejected and Unverified are what the detector's check of an
// answer found, and Failed counts the ones that ended without an answer.
type InvestigationCounts struct{ Verified, Rejected, Unverified, Failed int }

// InvestigationsBetween counts the investigations that ended in [from, to).
func (s *Store) InvestigationsBetween(ctx context.Context, from, to time.Time) (InvestigationCounts, error) {
	var c InvestigationCounts
	// A job changes last when it ends, or later, so updated_at limits the
	// answers that this reads. An answer is long.
	err := s.db.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(r.verification = 'verified'), 0), COALESCE(SUM(r.verification = 'rejected'), 0),
			COALESCE(SUM(r.verification = 'unverified'), 0)
		FROM jobs j CROSS JOIN job_results r ON r.job_id = j.id
		WHERE j.updated_at >= ?1 AND r.received_at >= ?1 AND r.received_at < ?2`, formatTime(from), formatTime(to)).
		Scan(&c.Verified, &c.Rejected, &c.Unverified)
	if err == nil {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND updated_at >= ? AND updated_at < ?`,
			formatTime(from), formatTime(to)).Scan(&c.Failed)
	}
	if err != nil {
		return InvestigationCounts{}, fmt.Errorf("count investigations: %w", err)
	}
	return c, nil
}

// FailedAlert is a page or a notice that no person got. CaseID is "" for a
// notice, and MayHaveArrived is Delivery.MayHaveArrived.
type FailedAlert struct {
	CaseID         string
	At             time.Time
	MayHaveArrived bool
}

// AlertsFailedSince returns the pages and notices that failed at or after
// from, newest first and up to limit, and how many there are. A page that
// was never needed and one that a disconnect cancelled do not count.
func (s *Store) AlertsFailedSince(ctx context.Context, from time.Time, limit int) ([]FailedAlert, int, error) {
	const failed = ` FROM deliveries WHERE status = 'failed' AND kind IN ('page', 'notice') AND last_error <> ?
		AND triage_hold <> 'dropped' AND updated_at >= ?`
	args := []any{CancelledHeldDelivery, formatTime(from)}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+failed, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count failed alerts: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT incident_id, updated_at, last_error`+failed+` ORDER BY updated_at DESC, id DESC LIMIT ?`,
		append(args, limit)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list failed alerts: %w", err)
	}
	defer rows.Close()
	var out []FailedAlert
	for rows.Next() {
		var (
			a        FailedAlert
			incident sql.NullInt64
			at, last string
		)
		if err := rows.Scan(&incident, &at, &last); err != nil {
			return nil, 0, fmt.Errorf("list failed alerts: %w", err)
		}
		if a.At, err = parseTime(at); err != nil {
			return nil, 0, err
		}
		if incident.Valid {
			a.CaseID = CaseID(incident.Int64)
		}
		a.MayHaveArrived = Delivery{Status: DeliveryFailed, LastError: last}.MayHaveArrived()
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// arrivalSlack is far longer than the store takes to write a delivery, so
// an observation that it received within a period never has a lower ID than
// one that it received this long before.
const arrivalSlack = time.Hour

// LastObservationBefore returns an observation ID below every observation
// that the store received at or after at. It is 0 when the store has none
// from well before that.
func (s *Store) LastObservationBefore(ctx context.Context, at time.Time) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX((SELECT o.id FROM observations o WHERE o.feed = f.name AND o.received_at < ?
		ORDER BY o.received_at DESC LIMIT 1)) FROM feeds f`, formatTime(at.Add(-arrivalSlack))).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("find the last observation before a time: %w", err)
	}
	return id.Int64, nil
}

// WatchMatchesBetween counts the requests that the store received in
// [from, to) and that are in a case of the watch. afterID comes from
// LastObservationBefore(from). It stops at MaxWeeklyMatches+1 requests, so a
// higher result than MaxWeeklyMatches only means more than that.
func (s *Store) WatchMatchesBetween(ctx context.Context, watchID, afterID int64, from, to time.Time) (int, error) {
	// A case can hold the matches of many months, and its rows come in ID
	// order, so afterID skips the old ones.
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM incidents i
			CROSS JOIN incident_observations io ON io.incident_id = i.id AND io.observation_id > ?1
			CROSS JOIN observations o ON o.id = io.observation_id
		WHERE i.watch_id = ?2 AND (i.resolved_at = '' OR i.resolved_at >= ?3)
			AND o.conflict = 0 AND o.received_at >= ?3 AND o.received_at < ?4 LIMIT ?5)`,
		afterID, watchID, formatTime(from), formatTime(to), MaxWeeklyMatches+1).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the matches of %s: %w", WatchID(watchID), err)
	}
	return n, nil
}
