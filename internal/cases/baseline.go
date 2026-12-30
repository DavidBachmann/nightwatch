package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// ErrBaselineMoved means that the feed's baseline cursor is no longer at the
// window's start: another evaluation recorded the window first.
var ErrBaselineMoved = errors.New("the baseline cursor moved")

// Reasons why a window opened no case although it may hold a break.
const (
	// BaselineVerifyFailed: the window's case failed its check, so its
	// facts are unchecked.
	BaselineVerifyFailed = "verify_failed"
	// BaselineTooManyRows: the window and its prior windows hold more rows
	// than one evaluation may copy, so the detector counted them in SQL. Its
	// cases have no verified case behind them, and it checks no caller.
	BaselineTooManyRows = "too_many_rows"
	// BaselineTooManyBreaks: the window holds more breaks than one window
	// opens cases for, so it dropped some.
	BaselineTooManyBreaks = "too_many_breaks"
)

// BaselineLearning is one operation and credential, or one whole operation
// when the credential is empty, whose surge baseline was still learning in
// a window.
type BaselineLearning struct {
	Operation  string `json:"operation"`
	Credential string `json:"credential_ref,omitempty"`
	Ordinary   int64  `json:"ordinary_windows"`
	Successful int64  `json:"successful"`
}

// BaselineUnknownBreadth is a window in which the breadth rule could not
// compare one operation and credential, or one operation's completions
// without a credential, because some successful completions carry no
// record refs. WithoutRefs counts them in the window and its ordinary
// prior windows. It holds counts only, never a record ref.
type BaselineUnknownBreadth struct {
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	Operation    string    `json:"operation"`
	Credential   string    `json:"credential_ref,omitempty"`
	NoCredential bool      `json:"no_credential,omitempty"`
	WithoutRefs  int64     `json:"without_record_refs"`
}

// BaselineCursor is where the baseline evaluation of one feed stands. The
// Last fields describe the last evaluated window; a zero LastStart means
// none yet. A zero time means never.
type BaselineCursor struct {
	Feed string
	// Next is the start of the next window to evaluate.
	Next      time.Time
	StartedAt time.Time

	LastStart time.Time
	LastKind  string
	// LastFull and LastOrdinary count the fully observed and the ordinary
	// prior windows of the last window.
	LastFull, LastOrdinary int
	LastPartial            bool
	// LastReason says why the last window opened no case although it may
	// hold a break, or is empty.
	LastReason   string
	LastLearning []BaselineLearning
	EvaluatedAt  time.Time

	FailedWindows    int
	LastFailedAt     time.Time
	SkippedWindows   int
	LastSkippedAt    time.Time
	TruncatedWindows int
	LastTruncatedAt  time.Time
	// LastDropped counts the breaks that the last window dropped.
	LastDropped int
	// LastUnknownBreadth is the last window, of any so far, in which the
	// breadth rule could not compare a pair and no break covered it, or
	// nil.
	LastUnknownBreadth *BaselineUnknownBreadth
}

const baselineCursorColumns = `feed, window_end, started_at, last_start, last_kind, last_full, last_ordinary, last_partial,
	last_reason, last_learning, evaluated_at, failed_windows, last_failed_at, skipped_windows, last_skipped_at,
	truncated_windows, last_truncated_at, last_dropped, last_unknown_breadth`

func scanBaselineCursor(row rowScanner) (BaselineCursor, error) {
	var (
		c                                                  BaselineCursor
		next, started, learning                            string
		lastStart, evaluated, lastFail, lastSkip, lastTrim sql.NullString
		unknown                                            sql.NullString
	)
	if err := row.Scan(&c.Feed, &next, &started, &lastStart, &c.LastKind, &c.LastFull, &c.LastOrdinary, &c.LastPartial,
		&c.LastReason, &learning, &evaluated, &c.FailedWindows, &lastFail, &c.SkippedWindows, &lastSkip,
		&c.TruncatedWindows, &lastTrim, &c.LastDropped, &unknown); err != nil {
		return BaselineCursor{}, err
	}
	if unknown.Valid {
		c.LastUnknownBreadth = &BaselineUnknownBreadth{}
		if err := json.Unmarshal([]byte(unknown.String), c.LastUnknownBreadth); err != nil {
			return BaselineCursor{}, fmt.Errorf("decode the last unknown breadth: %w", err)
		}
	}
	var err error
	if c.Next, err = parseTime(next); err != nil {
		return BaselineCursor{}, err
	}
	if c.StartedAt, err = parseTime(started); err != nil {
		return BaselineCursor{}, err
	}
	for _, f := range []struct {
		from sql.NullString
		to   *time.Time
	}{{lastStart, &c.LastStart}, {evaluated, &c.EvaluatedAt}, {lastFail, &c.LastFailedAt}, {lastSkip, &c.LastSkippedAt},
		{lastTrim, &c.LastTruncatedAt}} {
		if f.from.Valid {
			if *f.to, err = parseTime(f.from.String); err != nil {
				return BaselineCursor{}, err
			}
		}
	}
	if err := json.Unmarshal([]byte(learning), &c.LastLearning); err != nil {
		return BaselineCursor{}, fmt.Errorf("decode the learning baselines: %w", err)
	}
	return c, nil
}

// StartBaseline returns the feed's baseline cursor. A feed without one
// starts at next, so the evaluation covers only windows from there on.
func (s *Store) StartBaseline(ctx context.Context, feed string, next, now time.Time) (BaselineCursor, error) {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO baseline_cursor (feed, window_end, started_at) VALUES (?, ?, ?)
		ON CONFLICT (feed) DO NOTHING`, feed, formatTime(next), formatTime(now)); err != nil {
		return BaselineCursor{}, fmt.Errorf("start the baseline of %s: %w", feed, err)
	}
	c, err := scanBaselineCursor(s.db.QueryRowContext(ctx, `SELECT `+baselineCursorColumns+` FROM baseline_cursor WHERE feed = ?`, feed))
	if err != nil {
		return BaselineCursor{}, fmt.Errorf("read the baseline of %s: %w", feed, err)
	}
	return c, nil
}

// BaselineCursors returns the baseline cursor of every feed that has one.
func (s *Store) BaselineCursors(ctx context.Context) ([]BaselineCursor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+baselineCursorColumns+` FROM baseline_cursor ORDER BY feed`)
	if err != nil {
		return nil, fmt.Errorf("read baseline cursors: %w", err)
	}
	defer rows.Close()
	var out []BaselineCursor
	for rows.Next() {
		c, err := scanBaselineCursor(rows)
		if err != nil {
			return nil, fmt.Errorf("read baseline cursors: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// BaselinePairing is one pairing of a feed as the baseline saw it: its
// binding, its lineage, the routes that it approved, sorted, and when it
// started. The lineage is the digest of the app, the environment and the
// mapping, without the routes.
type BaselinePairing struct {
	Binding  string
	Lineage  string
	Routes   []string
	PairedAt time.Time
}

// RecordBaselinePairing records a pairing of the feed once.
func (s *Store) RecordBaselinePairing(ctx context.Context, feed string, p BaselinePairing) error {
	routes, err := json.Marshal(p.Routes)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO baseline_pairings (feed, binding, lineage, routes, paired_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, feed, p.Binding, p.Lineage, string(routes), formatTime(p.PairedAt)); err != nil {
		return fmt.Errorf("record the pairing of %s: %w", feed, err)
	}
	return nil
}

// BaselinePairings returns the recorded pairings of the feed, oldest first.
func (s *Store) BaselinePairings(ctx context.Context, feed string) ([]BaselinePairing, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT binding, lineage, routes, paired_at FROM baseline_pairings
		WHERE feed = ? ORDER BY paired_at, binding`, feed)
	if err != nil {
		return nil, fmt.Errorf("read the pairings of %s: %w", feed, err)
	}
	defer rows.Close()
	var out []BaselinePairing
	for rows.Next() {
		var (
			p              BaselinePairing
			routes, paired string
		)
		if err := rows.Scan(&p.Binding, &p.Lineage, &routes, &paired); err != nil {
			return nil, fmt.Errorf("read the pairings of %s: %w", feed, err)
		}
		if err := json.Unmarshal([]byte(routes), &p.Routes); err != nil {
			return nil, fmt.Errorf("decode the routes of a pairing: %w", err)
		}
		if p.PairedAt, err = parseTime(paired); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// BaselineScope is what a baseline reads of one feed: its app and
// environment, the pairings whose rows count, and the routes. A live
// observation counts when the feed received it from PairedAt on; a zero
// PairedAt means that no live observation counts. History counts when an
// import of one of Bindings holds it; Bindings[0] is the current pairing.
// A nil Routes takes every route. Otherwise an approved observation counts
// only on one of Routes, and an unapproved one only with Unapproved.
// Repaired lists when later pairings that the scope spans started: the
// feed may have missed the time before each of them. A non-empty
// SessionPrefix leaves out every observation whose credential ref starts
// with it: each sign-in issues a new session ref, so a session would
// count as a new caller.
type BaselineScope struct {
	Feed, Source, Environment string
	PairedAt                  time.Time
	Bindings                  []string
	Routes                    []string
	Unapproved                bool
	Repaired                  []time.Time
	SessionPrefix             string
}

// routeSQL is the route template of an observation's operation.
const routeSQL = `substr(operation, instr(operation, ' ') + 1)`

// where returns the SQL condition and arguments that select the scope's
// observations that hold no conflict and complete from from up to to.
// liveOnly leaves out history.
func (sc BaselineScope) where(from, to time.Time, liveOnly bool) (string, []any) {
	// No stored time sorts after this, so a pairing that has not started
	// matches no live row.
	paired := "9999-12-31T23:59:59.999Z"
	if !sc.PairedAt.IsZero() {
		paired = formatTime(sc.PairedAt)
	}
	cond := `feed = ? AND source = ? AND environment = ? AND conflict = 0 AND completed_at >= ? AND completed_at < ?`
	args := []any{sc.Feed, sc.Source, sc.Environment, formatTime(from), formatTime(to)}
	if sc.Routes != nil {
		cond += ` AND ((unapproved = 0 AND ` + routeSQL + ` IN (SELECT value FROM json_each(?))) OR (? AND unapproved = 1))`
		routes, _ := json.Marshal(sc.Routes)
		args = append(args, string(routes), sc.Unapproved)
	}
	if sc.SessionPrefix != "" {
		// substr compares the prefix exactly, where LIKE would ignore case
		// and read '_' and '%' as wildcards.
		cond += ` AND substr(credential_ref, 1, length(?)) <> ?`
		args = append(args, sc.SessionPrefix, sc.SessionPrefix)
	}
	cond += ` AND ((history_id IS NULL AND received_at >= ?)`
	args = append(args, paired)
	if liveOnly || len(sc.Bindings) == 0 {
		return cond + `)`, args
	}
	bindings, _ := json.Marshal(sc.Bindings)
	return cond + ` OR history_id IN (SELECT id FROM history_imports WHERE feed = ? AND binding IN (SELECT value FROM json_each(?))))`,
		append(args, sc.Feed, string(bindings))
}

// BaselineCount counts the scope's observations that a baseline would read
// from from up to to, in SQL, so a caller can refuse a window before it
// copies any row.
func (s *Store) BaselineCount(ctx context.Context, sc BaselineScope, from, to time.Time, liveOnly bool) (int, error) {
	cond, args := sc.where(from, to, liveOnly)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE `+cond, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count baseline observations: %w", err)
	}
	return n, nil
}

// inBaselineCaseSQL is true for an observation that a baseline case holds.
const inBaselineCaseSQL = `EXISTS (SELECT 1 FROM incident_observations io JOIN incidents i ON i.id = io.incident_id
	WHERE io.observation_id = observations.id AND i.baseline_feed IS NOT NULL)`

// BaselinePairCount is what a baseline counts of one operation and one
// credential in a window. Observations counts the scope's observations of
// any operation, which tell whether the feed observed the window at all.
// Requests counts the pair's completions of any outcome, Successful those
// with a 2xx status, and Exceptions the successful ones that a baseline
// case holds.
type BaselinePairCount struct {
	Observations, Requests, Successful, Exceptions int64
}

// BaselinePairCount counts one operation and credential of the scope from
// from up to to, in SQL, as BaselineGroupCounts counts them, without the
// record refs.
func (s *Store) BaselinePairCount(ctx context.Context, sc BaselineScope, operation, credential string, from, to time.Time,
	liveOnly bool) (BaselinePairCount, error) {
	cond, args := sc.where(from, to, liveOnly)
	const pair = `operation = ? AND credential_ref = ?`
	// CASE runs the EXISTS only for the pair's successful rows.
	query := `SELECT COUNT(*), COALESCE(SUM(` + pair + `), 0), COALESCE(SUM(` + pair + ` AND outcome = 'success'), 0),
		COALESCE(SUM(CASE WHEN ` + pair + ` AND outcome = 'success' THEN ` + inBaselineCaseSQL + ` ELSE 0 END), 0)
		FROM observations WHERE ` + cond
	args = append([]any{operation, credential, operation, credential, operation, credential}, args...)
	var c BaselinePairCount
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&c.Observations, &c.Requests, &c.Successful, &c.Exceptions); err != nil {
		return BaselinePairCount{}, fmt.Errorf("count a baseline pair: %w", err)
	}
	return c, nil
}

// SignInCount is what the sign-in failure rule counts of a scope in one
// window. Observations counts the scope's observations of any operation,
// which tell whether the feed observed the window at all. Attempts counts
// every completion of the sign-in operation, Failed those with outcome
// denied, and Successful those with a 2xx status. InCase counts the
// attempts that a sign-in failure case holds.
type SignInCount struct {
	Observations, Attempts, Failed, Successful, InCase int64
}

// inSignInCaseSQL is true for an observation that a sign-in failure case
// holds. It takes the signal as its one argument.
const inSignInCaseSQL = `EXISTS (SELECT 1 FROM incident_observations io JOIN incidents i ON i.id = io.incident_id
	WHERE io.observation_id = observations.id AND i.signal = ?)`

// SignInCounts counts the sign-in operation of the scope from from up to
// to, in SQL, with no row cap.
func (s *Store) SignInCounts(ctx context.Context, sc BaselineScope, operation string, from, to time.Time,
	liveOnly bool) (SignInCount, error) {
	cond, args := sc.where(from, to, liveOnly)
	// CASE runs the EXISTS only for the operation's rows.
	query := `SELECT COUNT(*), COALESCE(SUM(operation = ?), 0), COALESCE(SUM(operation = ? AND outcome = 'denied'), 0),
		COALESCE(SUM(operation = ? AND outcome = 'success'), 0),
		COALESCE(SUM(CASE WHEN operation = ? THEN ` + inSignInCaseSQL + ` ELSE 0 END), 0)
		FROM observations WHERE ` + cond
	args = append([]any{operation, operation, operation, operation, string(detect.BaselineSignInFailures)}, args...)
	var c SignInCount
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&c.Observations, &c.Attempts, &c.Failed, &c.Successful,
		&c.InCase); err != nil {
		return SignInCount{}, fmt.Errorf("count the sign-ins of a window: %w", err)
	}
	return c, nil
}

// StatusCount is how many requests got one HTTP status.
type StatusCount struct {
	Status   int
	Requests int64
}

// BaselinePairStatuses counts the requests of one operation and credential
// of the scope from from up to to that got no 2xx answer, by HTTP status,
// lowest status first.
func (s *Store) BaselinePairStatuses(ctx context.Context, sc BaselineScope, operation, credential string, from, to time.Time,
	liveOnly bool) ([]StatusCount, error) {
	cond, args := sc.where(from, to, liveOnly)
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM observations
		WHERE `+cond+` AND operation = ? AND credential_ref = ? AND outcome <> 'success'
		GROUP BY status ORDER BY status`, append(args, operation, credential)...)
	if err != nil {
		return nil, fmt.Errorf("count the statuses of a baseline pair: %w", err)
	}
	defer rows.Close()
	var out []StatusCount
	for rows.Next() {
		var c StatusCount
		if err := rows.Scan(&c.Status, &c.Requests); err != nil {
			return nil, fmt.Errorf("count the statuses of a baseline pair: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count the statuses of a baseline pair: %w", err)
	}
	return out, nil
}

// Refusals is how many live requests of one credential got 401, and when
// the first of them completed. First is zero when Requests is 0.
type Refusals struct {
	Requests int64
	First    time.Time
}

// CredentialRefusals counts the live observations of the feed that name
// credential, got status 401 and completed after after, on any operation.
// History and conflicted observations do not count.
func (s *Store) CredentialRefusals(ctx context.Context, feed, credential string, after time.Time) (Refusals, error) {
	var (
		r     Refusals
		first sql.NullString
	)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(completed_at) FROM observations
		WHERE feed = ? AND completed_at > ? AND credential_ref = ? AND status = 401 AND conflict = 0 AND history_id IS NULL`,
		feed, formatTime(after), credential).Scan(&r.Requests, &first); err != nil {
		return Refusals{}, fmt.Errorf("count the refusals of a credential: %w", err)
	}
	if first.Valid {
		var err error
		if r.First, err = parseTime(first.String); err != nil {
			return Refusals{}, err
		}
	}
	return r, nil
}

// BaselineGroupCount is the successful completions of one operation and
// credential in a window, how many of them a baseline case holds, how many
// carry no record refs, and the distinct record refs of those that carry
// them. An empty credential counts the completions that name none.
type BaselineGroupCount struct {
	Operation, Credential  string
	Successful, Exceptions int64
	WithoutRefs, Records   int64
}

// refsListedSQL is true for an observation whose record_refs is a JSON
// array. Any other value, NULL included, means that its refs are missing,
// as decodeRecordRefs reads them. The CASE keeps json_type from an invalid
// text.
const refsListedSQL = `(CASE WHEN json_valid(record_refs) THEN json_type(record_refs) = 'array' ELSE 0 END)`

// BaselineGroupCounts groups the scope's observations from from up to to
// by operation and credential, in SQL, without copying a row. observations
// counts them all, of any outcome. The distinct record refs come from the
// stored JSON arrays in SQL too, so no ref leaves the database.
func (s *Store) BaselineGroupCounts(ctx context.Context, sc BaselineScope, from, to time.Time, liveOnly bool) (
	counts []BaselineGroupCount, observations int64, err error) {
	cond, args := sc.where(from, to, liveOnly)
	rows, err := s.db.QueryContext(ctx, `SELECT operation, credential_ref, COUNT(*), SUM(outcome = 'success'),
		SUM(outcome = 'success' AND `+inBaselineCaseSQL+`), SUM(outcome = 'success' AND NOT `+refsListedSQL+`)
		FROM observations WHERE `+cond+`
		GROUP BY operation, credential_ref ORDER BY operation, credential_ref`, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("count baseline groups: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c BaselineGroupCount
			n int64
		)
		if err := rows.Scan(&c.Operation, &c.Credential, &n, &c.Successful, &c.Exceptions, &c.WithoutRefs); err != nil {
			return nil, 0, fmt.Errorf("count baseline groups: %w", err)
		}
		observations += n
		counts = append(counts, c)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("count baseline groups: %w", err)
	}
	type pair struct{ operation, credential string }
	distinct := map[pair]int64{}
	recs, err := s.db.QueryContext(ctx, `SELECT o.operation, o.credential_ref, COUNT(DISTINCT r.value)
		FROM (SELECT operation, credential_ref, record_refs FROM observations
			WHERE outcome = 'success' AND `+refsListedSQL+` AND `+cond+`) o, json_each(o.record_refs) r
		GROUP BY o.operation, o.credential_ref`, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("count baseline records: %w", err)
	}
	defer recs.Close()
	for recs.Next() {
		var (
			p pair
			n int64
		)
		if err := recs.Scan(&p.operation, &p.credential, &n); err != nil {
			return nil, 0, fmt.Errorf("count baseline records: %w", err)
		}
		distinct[p] = n
	}
	if err := recs.Err(); err != nil {
		return nil, 0, fmt.Errorf("count baseline records: %w", err)
	}
	for i := range counts {
		counts[i].Records = distinct[pair{counts[i].Operation, counts[i].Credential}]
	}
	return counts, observations, nil
}

// BaselineObservation is an observation that a baseline reads.
type BaselineObservation struct {
	StoredObservation
	// InBaselineCase says that a baseline case, open or resolved, holds
	// the observation.
	InBaselineCase bool
}

// BaselineObservations returns at most limit of the scope's observations
// that complete from from up to to and hold no conflict, in ID order.
// liveOnly leaves out history.
func (s *Store) BaselineObservations(ctx context.Context, sc BaselineScope, from, to time.Time, liveOnly bool, limit int) ([]BaselineObservation, error) {
	cond, args := sc.where(from, to, liveOnly)
	rows, err := s.db.QueryContext(ctx, `SELECT `+observationColumns+`, `+inBaselineCaseSQL+`
		FROM observations WHERE `+cond+` ORDER BY id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("read baseline observations: %w", err)
	}
	defer rows.Close()
	var out []BaselineObservation
	for rows.Next() {
		var o BaselineObservation
		if o.StoredObservation, err = scanObservation(rows, &o.InBaselineCase); err != nil {
			return nil, fmt.Errorf("read baseline observations: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Span is a half-open interval of completion times.
type Span struct {
	From, To time.Time
}

// GapRepaired is the reason of a gap before a later pairing that a scope
// spans: from the last live completion before the pairing started up to
// its start.
const GapRepaired = "repaired"

// BaselineCoverage is what the store knows about the coverage of a scope:
// when its first live observation completed, the stretches of its history
// that hold lines, and the gaps that overlap the asked period, with a gap
// before each later pairing.
type BaselineCoverage struct {
	// FirstLive is zero when the pairing has no live observation.
	FirstLive time.Time
	History   []Span
	Gaps      []FeedGap
}

// BaselineCoverage returns the coverage of a feed for the period from from
// up to to.
func (s *Store) BaselineCoverage(ctx context.Context, sc BaselineScope, from, to time.Time) (BaselineCoverage, error) {
	var cov BaselineCoverage
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return cov, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()
	if !sc.PairedAt.IsZero() {
		var first sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT MIN(completed_at) FROM observations
			WHERE feed = ? AND history_id IS NULL AND received_at >= ?`, sc.Feed, formatTime(sc.PairedAt)).Scan(&first); err != nil {
			return cov, fmt.Errorf("read the first live observation: %w", err)
		}
		if first.Valid {
			if cov.FirstLive, err = parseTime(first.String); err != nil {
				return cov, err
			}
		}
	}
	for _, t := range sc.Repaired {
		var last sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT MAX(completed_at) FROM observations
			WHERE feed = ? AND history_id IS NULL AND received_at < ?`, sc.Feed, formatTime(t)).Scan(&last); err != nil {
			return cov, fmt.Errorf("read the last live observation before a pairing: %w", err)
		}
		if !last.Valid {
			continue
		}
		g := FeedGap{Feed: sc.Feed, Reason: GapRepaired, End: t}
		if g.Start, err = parseTime(last.String); err != nil {
			return cov, err
		}
		if g.Start.Before(t) {
			cov.Gaps = append(cov.Gaps, g)
		}
	}
	bindings, err := json.Marshal(sc.Bindings)
	if err != nil {
		return cov, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.start_at, p.end_at FROM history_spans p
		JOIN history_imports h ON h.id = p.import_id
		WHERE h.feed = ? AND h.binding IN (SELECT value FROM json_each(?)) AND p.start_at < ? AND p.end_at >= ?
		ORDER BY p.start_at`,
		sc.Feed, string(bindings), formatTime(to), formatTime(from))
	if err != nil {
		return cov, fmt.Errorf("read history spans: %w", err)
	}
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			rows.Close()
			return cov, fmt.Errorf("read history spans: %w", err)
		}
		var sp Span
		if sp.From, err = parseTime(a); err == nil {
			sp.To, err = parseTime(b)
		}
		if err != nil {
			rows.Close()
			return cov, err
		}
		cov.History = append(cov.History, sp)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return cov, fmt.Errorf("read history spans: %w", err)
	}
	gaps, err := tx.QueryContext(ctx, `SELECT id, feed, reason, started_at, ended_at, lost FROM feed_gaps
		WHERE feed = ? AND started_at < ? AND (ended_at IS NULL OR ended_at > ?) ORDER BY started_at, id`,
		sc.Feed, formatTime(to), formatTime(from))
	if err != nil {
		return cov, fmt.Errorf("read feed gaps: %w", err)
	}
	defer gaps.Close()
	for gaps.Next() {
		var (
			g     FeedGap
			start string
			end   sql.NullString
			lost  sql.NullInt64
		)
		if err := gaps.Scan(&g.ID, &g.Feed, &g.Reason, &start, &end, &lost); err != nil {
			return cov, fmt.Errorf("read feed gaps: %w", err)
		}
		if g.Start, err = parseTime(start); err != nil {
			return cov, err
		}
		if end.Valid {
			if g.End, err = parseTime(end.String); err != nil {
				return cov, err
			}
		}
		if lost.Valid {
			n := lost.Int64
			g.Lost = &n
		}
		cov.Gaps = append(cov.Gaps, g)
	}
	return cov, gaps.Err()
}

// GapStaleCheck is the reason of a gap for the time in which the feed's
// subscription check was too old.
const GapStaleCheck = "stale_check"

// RecordStaleCheck records the time from the feed's last subscription check
// at since up to now as a closed gap, so the stall still counts as a gap
// after a later check succeeds. A later call for the same check extends the
// gap. The gap is closed, so a collector never takes it over.
func (s *Store) RecordStaleCheck(ctx context.Context, feed string, since, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO feed_gaps (feed, reason, started_at, ended_at)
			SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM feed_gaps WHERE feed = ? AND reason = ? AND started_at = ?)`,
			feed, GapStaleCheck, formatTime(since), formatTime(now), feed, GapStaleCheck, formatTime(since)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE feed_gaps SET ended_at = MAX(ended_at, ?) WHERE feed = ? AND reason = ? AND started_at = ?`,
			formatTime(now), feed, GapStaleCheck, formatTime(since))
		return err
	})
	if err != nil {
		return fmt.Errorf("record the stale check of %s: %w", feed, err)
	}
	return nil
}

// BaselineBreak is one break of a window, which opens a baseline case or
// adds to one.
type BaselineBreak struct {
	Signal      detect.Signal
	Severity    detect.Severity
	Kind        string
	Service     string
	Environment string
	Operation   string
	// CredentialRef is empty for a break of a whole operation, or of its
	// completions that name no credential when NoCredential is set.
	CredentialRef string
	NoCredential  bool
	// Event says that the break is one event, such as a volume surge: only
	// an open case whose latest window ends between the window's JoinAfter
	// and its start takes it. Otherwise the break opens a case of its own.
	Event bool
	// Members are the IDs of the break's observations, and First and Last
	// the completion times of the first and last of them. With Select, the
	// store selects the members itself and sets First and Last.
	Members     []int64
	First, Last time.Time
	Select      *BaselineSelect
	// CaseJSON and CaseText are the verified case of the break, or, with
	// Counted, the counts that the detector took in SQL.
	CaseJSON json.RawMessage
	CaseText string
	Counted  bool
	// Observed and Expected are the counts that the job of a new case
	// freezes, from the same case: the break's successful completions in
	// the window, and the median of its ordinary prior windows, or 0 while
	// that median is unknown. A sign-in failure break counts failed
	// sign-ins instead.
	Observed, Expected int
	// SignIns is the window's count of a sign-in failure break, for its
	// first page, and nil for any other break.
	SignIns *SignInCount
}

// BaselineSelect selects the members of a break in SQL, so a window too
// large to copy needs no row in memory: the live observations of the scope
// in the window, on the operation, of the credential or, with
// NoCredential, without one, or of any credential when both are empty.
type BaselineSelect struct {
	Scope        BaselineScope
	From, To     time.Time
	Operation    string
	Credential   string
	NoCredential bool
}

func (sel BaselineSelect) where() (string, []any) {
	cond, args := sel.Scope.where(sel.From, sel.To, true)
	cond += ` AND operation = ?`
	args = append(args, sel.Operation)
	switch {
	case sel.Credential != "":
		cond += ` AND credential_ref = ?`
		args = append(args, sel.Credential)
	case sel.NoCredential:
		cond += ` AND credential_ref = ''`
	}
	return cond, args
}

// BaselineWindow is one evaluated window of a feed.
type BaselineWindow struct {
	Feed       string
	Start, End time.Time
	Period     time.Duration
	// JoinAfter is the earliest end of a surge window that a surge of this
	// window continues.
	JoinAfter time.Time
	// Kind is the headline kind of the window's first break, or of its
	// case when it has none.
	Kind                     string
	PriorFull, PriorOrdinary int
	Partial                  bool
	// Reason says why the window is impaired: BaselineVerifyFailed or
	// BaselineTooManyBreaks when it opened fewer cases than it holds
	// breaks, or BaselineTooManyRows when the detector counted it in SQL. It
	// is empty for a checked window.
	Reason string
	// Counted says that the detector counted some of the window in SQL.
	Counted  bool
	Learning []BaselineLearning
	// Dropped counts the breaks that the window holds beyond the cases
	// that one window opens.
	Dropped int
	Breaks  []BaselineBreak
	// UnknownBreadth is a pair whose breadth the window could not compare,
	// in a group of routes without a break, or nil. The cursor keeps the
	// last one.
	UnknownBreadth *BaselineUnknownBreadth
}

// BaselineResult is what RecordBaselineWindow did with one break.
type BaselineResult struct {
	Incident Incident
	Opened   bool
	// Added counts the members that the case did not hold yet.
	Added int
	// PageQueued says that a new case queued its first page, held for
	// triage or not.
	PageQueued bool
}

// RecordBaselineWindow records one evaluated window and moves the feed's
// cursor past it, in one transaction, so a restart neither repeats nor
// skips a window. Each break opens a baseline case or adds its members and
// its case to the open case of the same break. A new case gets its job and
// its first page as startBaselineCase says. A window with a Reason queues
// one notice for the window and the reason. The results follow the order
// of the breaks.
func (s *Store) RecordBaselineWindow(ctx context.Context, w BaselineWindow, now time.Time) ([]BaselineResult, error) {
	var results []BaselineResult
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		learning, err := json.Marshal(w.Learning)
		if err != nil {
			return err
		}
		if w.Learning == nil {
			learning = []byte("[]")
		}
		var unknown any
		if w.UnknownBreadth != nil {
			b, err := json.Marshal(w.UnknownBreadth)
			if err != nil {
				return err
			}
			unknown = string(b)
		}
		failed, skipped, truncated := w.Reason == BaselineVerifyFailed, w.Counted, w.Dropped > 0
		r, err := tx.ExecContext(ctx, `UPDATE baseline_cursor SET window_end = ?, last_start = ?, last_kind = ?, last_full = ?,
			last_ordinary = ?, last_partial = ?, last_reason = ?, last_learning = ?, evaluated_at = ?,
			failed_windows = failed_windows + ?, last_failed_at = CASE WHEN ? THEN ? ELSE last_failed_at END,
			skipped_windows = skipped_windows + ?, last_skipped_at = CASE WHEN ? THEN ? ELSE last_skipped_at END,
			truncated_windows = truncated_windows + ?, last_truncated_at = CASE WHEN ? THEN ? ELSE last_truncated_at END,
			last_dropped = ?, last_unknown_breadth = COALESCE(?, last_unknown_breadth)
			WHERE feed = ? AND window_end = ?`,
			formatTime(w.End), formatTime(w.Start), w.Kind, w.PriorFull, w.PriorOrdinary, w.Partial, w.Reason,
			string(learning), formatTime(now), failed, failed, formatTime(now), skipped, skipped, formatTime(now),
			truncated, truncated, formatTime(now), w.Dropped, unknown, w.Feed, formatTime(w.Start))
		if err != nil {
			return fmt.Errorf("move the baseline cursor: %w", err)
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return ErrBaselineMoved
		}
		for _, b := range w.Breaks {
			res, err := s.recordBaselineBreak(ctx, tx, w, b, now)
			if err != nil {
				return err
			}
			results = append(results, res)
		}
		if w.Reason == "" {
			return nil
		}
		return s.queueBaselineNotice(ctx, tx, w, now)
	})
	if err != nil {
		return nil, fmt.Errorf("record the baseline window of %s: %w", w.Feed, err)
	}
	return results, nil
}

func (s *Store) recordBaselineBreak(ctx context.Context, tx *sql.Tx, w BaselineWindow, b BaselineBreak, now time.Time) (BaselineResult, error) {
	var res BaselineResult
	if b.Select != nil {
		cond, args := b.Select.where()
		var first, last sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT MIN(completed_at), MAX(completed_at) FROM observations WHERE `+cond,
			args...).Scan(&first, &last); err != nil {
			return res, fmt.Errorf("select the members of a break: %w", err)
		}
		if !first.Valid {
			return res, errors.New("select the members of a break: the break has no members")
		}
		var err error
		if b.First, err = parseTime(first.String); err == nil {
			b.Last, err = parseTime(last.String)
		}
		if err != nil {
			return res, err
		}
	}
	query := `SELECT ` + incidentColumns + ` FROM incidents WHERE baseline_feed = ? AND signal = ? AND operation = ?
		AND credential_ref = ? AND no_credential = ? AND state <> 'resolved'`
	args := []any{w.Feed, b.Signal, b.Operation, b.CredentialRef, b.NoCredential}
	if b.Event {
		query += ` AND EXISTS (SELECT 1 FROM baseline_findings f WHERE f.incident_id = incidents.id
			AND f.window_end >= ? AND f.window_end <= ?)`
		args = append(args, formatTime(w.JoinAfter), formatTime(w.Start))
	}
	inc, err := scanIncident(tx.QueryRowContext(ctx, query+` ORDER BY id DESC LIMIT 1`, args...))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var next int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) + 1 FROM incidents`).Scan(&next); err != nil {
			return res, fmt.Errorf("allocate incident number: %w", err)
		}
		inc.ID, res.Opened = max(next, s.opts.CaseIDStart), true
		state, _, _ := response(b.Severity)
		if b.CredentialRef == "" && b.Signal != detect.BaselineSignInFailures {
			state = StateNeedsHuman
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO incidents (id, service, environment, integration_ref, credential_ref,
			signal, severity, state, first_seen, last_seen, opened_at, updated_at, baseline_feed, operation, no_credential)
			VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inc.ID, b.Service, b.Environment, b.CredentialRef, b.Signal, b.Severity, state,
			formatTime(b.First), formatTime(b.Last), formatTime(now), formatTime(now), w.Feed, b.Operation,
			b.NoCredential); err != nil {
			return res, fmt.Errorf("insert baseline case: %w", err)
		}
		if err := appendAudit(ctx, tx, now, AuditIncidentOpened, CaseID(inc.ID),
			fmt.Sprintf("%s %s, feed %s, window from %s", b.Severity, b.Signal, w.Feed, formatTime(w.Start))); err != nil {
			return res, err
		}
	case err != nil:
		return res, fmt.Errorf("find the open baseline case: %w", err)
	}

	members := len(b.Members)
	if b.Select != nil {
		cond, args := b.Select.where()
		r, err := tx.ExecContext(ctx, `INSERT INTO incident_observations (incident_id, observation_id)
			SELECT ?, id FROM observations WHERE `+cond+` ON CONFLICT DO NOTHING`, append([]any{inc.ID}, args...)...)
		if err != nil {
			return res, fmt.Errorf("link members to case: %w", err)
		}
		n, _ := r.RowsAffected()
		res.Added = int(n)
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE `+cond, args...).Scan(&members); err != nil {
			return res, fmt.Errorf("count the members of a break: %w", err)
		}
	} else {
		link, err := tx.PrepareContext(ctx, `INSERT INTO incident_observations (incident_id, observation_id) VALUES (?, ?)
			ON CONFLICT DO NOTHING`)
		if err != nil {
			return res, fmt.Errorf("prepare member link: %w", err)
		}
		defer link.Close()
		for _, id := range b.Members {
			r, err := link.ExecContext(ctx, inc.ID, id)
			if err != nil {
				return res, fmt.Errorf("link member to case: %w", err)
			}
			if n, _ := r.RowsAffected(); n == 1 {
				res.Added++
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO baseline_findings (incident_id, window_start, window_end, period_seconds,
		kind, partial, counted, members, case_json, case_text, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, formatTime(w.Start), formatTime(w.End), int64(w.Period/time.Second), b.Kind, w.Partial, b.Counted, members,
		string(b.CaseJSON), b.CaseText, formatTime(now)); err != nil {
		return res, fmt.Errorf("record the baseline finding: %w", err)
	}
	if !res.Opened {
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?),
			version = version + 1, updated_at = ? WHERE id = ?`, formatTime(b.First), formatTime(b.Last), formatTime(now), inc.ID); err != nil {
			return res, fmt.Errorf("update baseline case %s: %w", CaseID(inc.ID), err)
		}
	}
	if res.Incident, err = incidentByID(ctx, tx, inc.ID); err != nil {
		return res, err
	}
	if res.Opened {
		res.PageQueued, err = s.startBaselineCase(ctx, tx, res.Incident, w, b, now)
		return res, err
	}
	return res, appendAudit(ctx, tx, now, AuditIncidentUpdated, res.Incident.CaseID(),
		fmt.Sprintf("window from %s added %d members, %d in total, version %d", formatTime(w.Start), res.Added,
			res.Incident.BaselineMembers, res.Incident.Version))
}

// noCredentialSymptom follows the signal's sentence on the first page of a
// baseline case whose break names no credential.
const noCredentialSymptom = "No single credential made these requests, so no investigation runs. Human review needed."

// startBaselineCase queues the work of a new baseline case, as recordFiring
// does for a built-in rule. A critical case gets an investigation and its
// first page under the triage hold, and a moderate case gets a triage. The
// job freezes the window, the operation and the counts of the break. Every
// evidence check is scoped to one credential, so a break that names none
// cannot be investigated: its case needs a person, and its first page goes
// out at once. A sign-in failure case names no credential either, but it
// gets an investigation, which follows the sign-ins of the window. Its
// first page says what the counts show and goes out at once: no receipt
// can explain failed sign-ins, so the triage hold has nothing to wait for.
// It reports whether it queued a page.
func (s *Store) startBaselineCase(ctx context.Context, tx *sql.Tx, inc Incident, w BaselineWindow, b BaselineBreak,
	now time.Time) (bool, error) {
	page := queuedDelivery{kind: KindPage, destination: s.opts.Destination, severity: inc.Severity, symptom: symptom(b.Signal),
		observedAt: w.End}
	signIn := b.Signal == detect.BaselineSignInFailures
	if inc.Fingerprint.Key.CredentialRef == "" && !signIn {
		if err := appendAudit(ctx, tx, now, AuditIncidentState, inc.CaseID(),
			"needs_human: the break names no credential, so no investigation runs"); err != nil {
			return false, err
		}
		page.symptom = signalText(b.Signal) + " " + noCredentialSymptom
		return true, s.queueDelivery(ctx, tx, inc, page, now)
	}
	_, step, critical := response(inc.Severity)
	if _, err := tx.ExecContext(ctx, `INSERT INTO jobs (incident_id, step, created_at, updated_at, signal_reads,
		signal_expected_requests, signal_window_start, signal_window_seconds, signal_operation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, step, formatTime(now), formatTime(now), b.Observed, b.Expected, formatTime(w.Start),
		int64(w.End.Sub(w.Start)/time.Second), b.Operation); err != nil {
		return false, fmt.Errorf("insert job: %w", err)
	}
	if err := appendAudit(ctx, tx, now, AuditJobQueued, inc.CaseID(), string(step)); err != nil {
		return false, err
	}
	if signIn {
		page.symptom = signInSymptom(b, w.End.Sub(w.Start))
		return true, s.queueDelivery(ctx, tx, inc, page, now)
	}
	if !critical {
		return false, nil
	}
	return true, s.queueTriagePage(ctx, tx, inc, page, now)
}

// signInSymptom is the first page of a sign-in failure case: the failed
// sign-ins of the window, the usual count and the successful sign-ins.
// When the text would pass the notifier's limit, it drops the operation.
func signInSymptom(b BaselineBreak, window time.Duration) string {
	var succeeded int64
	if b.SignIns != nil {
		succeeded = b.SignIns.Successful
	}
	sentence := fmt.Sprintf("%s sign-ins succeeded.", Thousands(succeeded))
	switch succeeded {
	case 0:
		sentence = "No sign-in succeeded."
	case 1:
		sentence = "1 sign-in succeeded."
	}
	rest := fmt.Sprintf(" rose to %s in %s. Usually %s. %s An investigation runs.", Thousands(int64(b.Observed)),
		spanWords(window), Thousands(int64(b.Expected)), sentence)
	if text := "Failed sign-ins on " + b.Operation + rest; utf8.RuneCountInString(text) <= maxSymptomRunes {
		return text
	}
	return "Failed sign-ins" + rest
}

// Thousands writes a count with a comma between groups of three digits,
// such as 2,844. Every page and message text uses it for counts.
func Thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// spanWords names the length of a window, such as "one minute" or
// "10 minutes".
func spanWords(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "one minute"
	case d == time.Hour:
		return "one hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return fmt.Sprintf("%d seconds", d/time.Second)
}

// BaselineNotice is the payload of a notice about a baseline window that
// may hold a break that no checked case covers: the feed, the window and
// the reason, which is BaselineVerifyFailed, BaselineTooManyRows or
// BaselineTooManyBreaks. It holds no case data.
type BaselineNotice struct {
	Feed        string    `json:"feed"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Reason      string    `json:"reason"`
}

// BaselineNotice returns the payload of a baseline notice. ok is false for
// any other delivery, such as a notice whose payload lists watch IDs.
func (d Delivery) BaselineNotice() (n BaselineNotice, ok bool) {
	if d.Kind != KindNotice || json.Unmarshal(d.Payload, &n) != nil || n.Feed == "" {
		return BaselineNotice{}, false
	}
	return n, true
}

// queueBaselineNotice queues the notice of a window with a reason, once per
// feed, window and reason.
func (s *Store) queueBaselineNotice(ctx context.Context, tx *sql.Tx, w BaselineWindow, now time.Time) error {
	n := BaselineNotice{Feed: w.Feed, WindowStart: w.Start.UTC(), WindowEnd: w.End.UTC(), Reason: w.Reason}
	payload, err := json.Marshal(n)
	if err != nil {
		return err
	}
	key := "baseline/" + w.Feed + "/" + formatTime(w.Start) + "/" + w.Reason
	symptom := fmt.Sprintf("Notice: the baseline of feed %s could not check the window from %s: %s.", w.Feed,
		formatTime(w.Start), w.Reason)
	r, err := tx.ExecContext(ctx, `INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom,
			observed_at, case_link, next_try, created_at, updated_at, payload, notice_key)
		VALUES (NULL, 1, 'notice', ?, '', ?, ?, '', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		s.opts.Destination, symptom, formatTime(w.End), formatTime(now), formatTime(now), formatTime(now), payload, key)
	if err != nil {
		return fmt.Errorf("insert baseline notice: %w", err)
	}
	if added, err := r.RowsAffected(); err != nil || added == 0 {
		return err
	}
	id, err := r.LastInsertId()
	if err != nil {
		return fmt.Errorf("insert baseline notice: %w", err)
	}
	d := Delivery{ID: id, InstallationID: s.installationID, Kind: KindNotice, Destination: s.opts.Destination}
	return appendAudit(ctx, tx, now, AuditNoticeQueued, d.Key(), fmt.Sprintf("pending: the baseline window of feed %s from %s, %s",
		w.Feed, formatTime(w.Start), w.Reason))
}

// BaselineFinding is one window that a baseline case holds.
type BaselineFinding struct {
	WindowStart, WindowEnd time.Time
	Period                 time.Duration
	Kind                   string
	Partial                bool
	// Counted says that the detector counted the window in SQL, so CaseJSON
	// and CaseText hold counts, not a verified case.
	Counted    bool
	Members    int
	CaseJSON   json.RawMessage
	CaseText   string
	RecordedAt time.Time
}

// BaselineSummary is the latest window of a baseline case, without its
// case, and how many windows the case holds.
type BaselineSummary struct {
	Latest  BaselineFinding
	Windows int
}

// BaselineSummaries returns the summary of every baseline case, by incident
// number.
func (s *Store) BaselineSummaries(ctx context.Context) (map[int64]BaselineSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT f.incident_id, f.window_start, f.window_end, f.period_seconds, f.kind,
		f.partial, f.members, f.recorded_at, (SELECT COUNT(*) FROM baseline_findings g WHERE g.incident_id = f.incident_id)
		FROM baseline_findings f WHERE f.id = (SELECT MAX(g.id) FROM baseline_findings g WHERE g.incident_id = f.incident_id)`)
	if err != nil {
		return nil, fmt.Errorf("read baseline summaries: %w", err)
	}
	defer rows.Close()
	out := map[int64]BaselineSummary{}
	for rows.Next() {
		var (
			id                   int64
			sum                  BaselineSummary
			f                    = &sum.Latest
			start, end, recorded string
			period               int64
		)
		if err := rows.Scan(&id, &start, &end, &period, &f.Kind, &f.Partial, &f.Members, &recorded, &sum.Windows); err != nil {
			return nil, fmt.Errorf("read baseline summaries: %w", err)
		}
		if f.WindowStart, err = parseTime(start); err != nil {
			return nil, err
		}
		if f.WindowEnd, err = parseTime(end); err != nil {
			return nil, err
		}
		if f.RecordedAt, err = parseTime(recorded); err != nil {
			return nil, err
		}
		f.Period = time.Duration(period) * time.Second
		out[id] = sum
	}
	return out, rows.Err()
}

func baselineFindings(ctx context.Context, q querier, incidentID int64) ([]BaselineFinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT window_start, window_end, period_seconds, kind, partial, counted, members,
		case_json, case_text, recorded_at FROM baseline_findings WHERE incident_id = ? ORDER BY window_start`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("read baseline findings: %w", err)
	}
	defer rows.Close()
	var out []BaselineFinding
	for rows.Next() {
		var (
			f                    BaselineFinding
			start, end, recorded string
			period               int64
			caseJSON             string
		)
		if err := rows.Scan(&start, &end, &period, &f.Kind, &f.Partial, &f.Counted, &f.Members, &caseJSON, &f.CaseText,
			&recorded); err != nil {
			return nil, fmt.Errorf("read baseline findings: %w", err)
		}
		if f.WindowStart, err = parseTime(start); err != nil {
			return nil, err
		}
		if f.WindowEnd, err = parseTime(end); err != nil {
			return nil, err
		}
		if f.RecordedAt, err = parseTime(recorded); err != nil {
			return nil, err
		}
		f.Period, f.CaseJSON = time.Duration(period)*time.Second, json.RawMessage(caseJSON)
		out = append(out, f)
	}
	return out, rows.Err()
}
