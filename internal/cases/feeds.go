package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// FeedStatus is the coverage record of one paired live feed. A zero time
// means never.
type FeedStatus struct {
	Name        string
	FlyApp      string
	Environment string
	// Binding is a digest of the bound mapping and its routes. Another
	// digest is another pairing.
	Binding string
	// PairedAt is when the collector first started for this binding.
	PairedAt  time.Time
	Connected bool
	// LastCheckAt is when the server last confirmed the subscription.
	LastCheckAt   time.Time
	LastMessageAt time.Time
	// FirstVerifiedAt is when the collector first stored a valid
	// observation and read it back for the paired app and environment.
	FirstVerifiedAt time.Time
	// LastObservationAt is when the store received the newest observation
	// of this pairing that is no conflict, and LatestCompletedAt is the
	// newest completion time among those observations. Readers compute
	// both from the observations, so a later conflict takes them back.
	// SaveFeedStatus ignores them.
	LastObservationAt time.Time
	LatestCompletedAt time.Time
	// LastFieldRejectAt is when a line last arrived without a field that
	// the mapping requires.
	LastFieldRejectAt time.Time
	// LastEvidenceAckAt is when the evidence service last acknowledged a
	// forwarded observation. Nothing forwards them yet, so it stays zero.
	LastEvidenceAckAt time.Time
	// LastError is the fixed code of the last connection error.
	LastError string

	Messages, Stored, Duplicates, Conflicts, Ignored, Rejected, FieldRejects, OtherApps, Dropped int64
	// Excluded counts the ignored completions on a route outside the
	// binding. They are never stored, so a new route shows only here.
	Excluded int64
}

// FeedGap is a period in which a feed may have lost lines.
type FeedGap struct {
	// ID is zero until the gap is first saved.
	ID     int64
	Feed   string
	Reason string
	Start  time.Time
	// End is zero while the gap is open.
	End time.Time
	// Lost counts the lines known to be lost. It is nil when the count is
	// unknown, as after a disconnect.
	Lost *int64
}

// Open reports whether the feed has not recovered from the gap yet.
func (g FeedGap) Open() bool { return g.End.IsZero() }

// feedSelect reads feed records. The two subqueries take only this
// pairing's live observations that are no conflict.
const feedSelect = `SELECT f.name, f.fly_app, f.environment, f.binding, f.paired_at, f.connected, f.last_check_at,
	f.last_message_at, f.first_verified_at,
	(SELECT MAX(o.received_at) FROM observations o
		WHERE o.feed = f.name AND o.conflict = 0 AND o.history_id IS NULL AND o.received_at >= f.paired_at),
	(SELECT MAX(o.completed_at) FROM observations o
		WHERE o.feed = f.name AND o.conflict = 0 AND o.history_id IS NULL AND o.received_at >= f.paired_at),
	f.last_field_reject_at, f.last_evidence_ack_at, f.last_error, f.messages, f.stored, f.duplicates, f.conflicts,
	f.ignored, f.rejected, f.field_rejects, f.other_apps, f.dropped, f.excluded
	FROM feeds f`

// StartFeed records that the collector of a feed starts and returns the
// feed's stored record. It creates the record on the first start. When the
// feed now names another Fly app, environment or binding, it starts the
// record again, because nothing about the old pairing verifies the new
// one. Earlier gaps stay.
func (s *Store) StartFeed(ctx context.Context, name, flyApp, environment, binding string, now time.Time) (FeedStatus, error) {
	var st FeedStatus
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		st, err = scanFeed(tx.QueryRowContext(ctx, feedSelect+` WHERE f.name = ?`, name))
		switch {
		case err == nil && st.FlyApp == flyApp && st.Environment == environment && st.Binding == binding:
			return nil
		case err == nil:
			st = FeedStatus{Name: name, FlyApp: flyApp, Environment: environment, Binding: binding, PairedAt: now}
			_, err = tx.ExecContext(ctx, `UPDATE feeds SET fly_app = ?, environment = ?, binding = ?, paired_at = ?,
				connected = 0, last_check_at = NULL, last_message_at = NULL, first_verified_at = NULL,
				last_field_reject_at = NULL, last_evidence_ack_at = NULL, last_error = '', messages = 0,
				stored = 0, duplicates = 0,
				conflicts = 0, ignored = 0, rejected = 0, field_rejects = 0, other_apps = 0, dropped = 0, excluded = 0
				WHERE name = ?`, flyApp, environment, binding, formatTime(now), name)
			return err
		case errors.Is(err, sql.ErrNoRows):
			st = FeedStatus{Name: name, FlyApp: flyApp, Environment: environment, Binding: binding, PairedAt: now}
			_, err = tx.ExecContext(ctx, `INSERT INTO feeds (name, fly_app, environment, binding, paired_at)
				VALUES (?, ?, ?, ?, ?)`, name, flyApp, environment, binding, formatTime(now))
			return err
		default:
			return err
		}
	})
	if err != nil {
		return FeedStatus{}, fmt.Errorf("start feed: %w", err)
	}
	return st, nil
}

// SaveFeedStatus replaces the stored record of a started feed.
func (s *Store) SaveFeedStatus(ctx context.Context, st FeedStatus) error {
	res, err := s.db.ExecContext(ctx, `UPDATE feeds SET connected = ?, last_check_at = ?, last_message_at = ?,
		first_verified_at = ?, last_field_reject_at = ?, last_evidence_ack_at = ?, last_error = ?, messages = ?,
		stored = ?, duplicates = ?, conflicts = ?, ignored = ?, rejected = ?, field_rejects = ?, other_apps = ?,
		dropped = ?, excluded = ?
		WHERE name = ? AND fly_app = ? AND environment = ? AND binding = ?`,
		st.Connected, nullTime(st.LastCheckAt), nullTime(st.LastMessageAt), nullTime(st.FirstVerifiedAt),
		nullTime(st.LastFieldRejectAt), nullTime(st.LastEvidenceAckAt), st.LastError, st.Messages, st.Stored,
		st.Duplicates, st.Conflicts, st.Ignored, st.Rejected, st.FieldRejects, st.OtherApps, st.Dropped, st.Excluded,
		st.Name, st.FlyApp, st.Environment, st.Binding)
	if err != nil {
		return fmt.Errorf("save feed status: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("save feed status: the feed has not started with this binding")
	}
	return nil
}

// SaveFeedGap stores a gap and returns its ID. A gap without an ID is new;
// a gap with one replaces the stored end and loss of that gap.
func (s *Store) SaveFeedGap(ctx context.Context, g FeedGap) (int64, error) {
	var end, lost any
	if !g.End.IsZero() {
		end = formatTime(g.End)
	}
	if g.Lost != nil {
		lost = *g.Lost
	}
	if g.ID == 0 {
		var id int64
		err := s.db.QueryRowContext(ctx, `INSERT INTO feed_gaps (feed, reason, started_at, ended_at, lost)
			VALUES (?, ?, ?, ?, ?) RETURNING id`, g.Feed, g.Reason, formatTime(g.Start), end, lost).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("save feed gap: %w", err)
		}
		return id, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE feed_gaps SET ended_at = ?, lost = ? WHERE id = ? AND feed = ?`,
		end, lost, g.ID, g.Feed)
	if err != nil {
		return 0, fmt.Errorf("save feed gap: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, errors.New("save feed gap: no such gap for this feed")
	}
	return g.ID, nil
}

// FeedStatuses returns the record of every feed that has started, by name.
func (s *Store) FeedStatuses(ctx context.Context) ([]FeedStatus, error) {
	rows, err := s.db.QueryContext(ctx, feedSelect+` ORDER BY f.name`)
	if err != nil {
		return nil, fmt.Errorf("read feeds: %w", err)
	}
	defer rows.Close()
	var out []FeedStatus
	for rows.Next() {
		st, err := scanFeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// FeedGaps returns every open gap of a feed and its latest closed gaps, up
// to limit closed ones, newest first.
func (s *Store) FeedGaps(ctx context.Context, feed string, limit int) ([]FeedGap, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, feed, reason, started_at, ended_at, lost FROM (
			SELECT * FROM feed_gaps WHERE feed = ? AND ended_at IS NULL
			UNION ALL
			SELECT * FROM (SELECT * FROM feed_gaps WHERE feed = ? AND ended_at IS NOT NULL
				ORDER BY started_at DESC, id DESC LIMIT ?)
		) ORDER BY started_at DESC, id DESC`, feed, feed, limit)
	if err != nil {
		return nil, fmt.Errorf("read feed gaps: %w", err)
	}
	return scanGaps(rows)
}

// scanGaps reads the gaps of rows and closes it.
func scanGaps(rows *sql.Rows) ([]FeedGap, error) {
	defer rows.Close()
	var out []FeedGap
	for rows.Next() {
		var (
			g     FeedGap
			start string
			end   sql.NullString
			lost  sql.NullInt64
			err   error
		)
		if err := rows.Scan(&g.ID, &g.Feed, &g.Reason, &start, &end, &lost); err != nil {
			return nil, err
		}
		if g.Start, err = parseTime(start); err != nil {
			return nil, err
		}
		if end.Valid {
			if g.End, err = parseTime(end.String); err != nil {
				return nil, err
			}
		}
		if lost.Valid {
			n := lost.Int64
			g.Lost = &n
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CheckObservation reads back the stored observation with o's key and
// reports whether it holds o's values, is no conflict, is live and was
// received at or after since. The collector verifies a feed's first
// request with it and passes the pairing's start as since, so a row stored
// under an earlier pairing, or from a history import, never verifies the
// current one.
func (s *Store) CheckObservation(ctx context.Context, feed string, since time.Time, o observe.Observation) (bool, error) {
	row, err := observationRow(o)
	if err != nil {
		return false, err
	}
	var ok bool
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		same, err := sameObservation(ctx, tx, feed, o, row)
		if err != nil {
			return err
		}
		ok = same.found && !same.conflict && !same.history && same.received >= formatTime(since)
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("check observation: %w", err)
	}
	return ok, nil
}

// PageOutcome is the state of the latest incident page in the outbox.
type PageOutcome struct {
	CaseID   string
	Status   DeliveryStatus
	Attempts int
	// At is when the page last changed state.
	At time.Time
	// MayHaveArrived is Delivery.MayHaveArrived of the page. Only LastPage
	// sets it.
	MayHaveArrived bool
}

// LastPage returns the latest incident page, newest by creation. Test
// pages, case file exports and pages that a triage drop ended do not count.
// found is false before the first page.
func (s *Store) LastPage(ctx context.Context) (p PageOutcome, found bool, err error) {
	var (
		incident int64
		status   string
		at, last string
	)
	err = s.db.QueryRowContext(ctx, `SELECT incident_id, status, attempts, updated_at, last_error FROM deliveries
		WHERE kind = 'page' AND triage_hold <> 'dropped' ORDER BY created_at DESC, id DESC LIMIT 1`).Scan(&incident, &status,
		&p.Attempts, &at, &last)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return PageOutcome{}, false, nil
	case err != nil:
		return PageOutcome{}, false, fmt.Errorf("read last page: %w", err)
	}
	if p.At, err = parseTime(at); err != nil {
		return PageOutcome{}, false, err
	}
	p.CaseID, p.Status = CaseID(incident), DeliveryStatus(status)
	p.MayHaveArrived = Delivery{Status: p.Status, LastError: last}.MayHaveArrived()
	return p, true, nil
}

// LastAcceptedPage returns the incident page or test page that the
// notifier's provider accepted last, newest by its acceptance. CaseID is ""
// for a test page. found is false before the first acceptance.
func (s *Store) LastAcceptedPage(ctx context.Context) (p PageOutcome, found bool, err error) {
	var (
		incident sql.NullInt64
		status   string
		at       string
	)
	err = s.db.QueryRowContext(ctx, `SELECT incident_id, status, attempts, updated_at FROM deliveries
		WHERE kind IN ('page', 'test') AND status = 'accepted' ORDER BY updated_at DESC, id DESC LIMIT 1`).Scan(&incident, &status,
		&p.Attempts, &at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return PageOutcome{}, false, nil
	case err != nil:
		return PageOutcome{}, false, fmt.Errorf("read last accepted page: %w", err)
	}
	if p.At, err = parseTime(at); err != nil {
		return PageOutcome{}, false, err
	}
	if incident.Valid {
		p.CaseID = CaseID(incident.Int64)
	}
	p.Status = DeliveryStatus(status)
	return p, true, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFeed(row rowScanner) (FeedStatus, error) {
	var (
		st     FeedStatus
		paired string
		times  [7]sql.NullString
	)
	err := row.Scan(&st.Name, &st.FlyApp, &st.Environment, &st.Binding, &paired, &st.Connected, &times[0], &times[1],
		&times[2], &times[3], &times[4], &times[5], &times[6], &st.LastError, &st.Messages, &st.Stored, &st.Duplicates,
		&st.Conflicts, &st.Ignored, &st.Rejected, &st.FieldRejects, &st.OtherApps, &st.Dropped, &st.Excluded)
	if err != nil {
		return FeedStatus{}, err
	}
	if st.PairedAt, err = parseTime(paired); err != nil {
		return FeedStatus{}, err
	}
	dst := []*time.Time{&st.LastCheckAt, &st.LastMessageAt, &st.FirstVerifiedAt, &st.LastObservationAt,
		&st.LatestCompletedAt, &st.LastFieldRejectAt, &st.LastEvidenceAckAt}
	for i, t := range times {
		if !t.Valid {
			continue
		}
		if *dst[i], err = parseTime(t.String); err != nil {
			return FeedStatus{}, err
		}
	}
	return st, nil
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return formatTime(t)
}
