package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// RequestScope is what the copy of requests of a watch investigation
// reads: the rule of the watch, and the feed that delivered the match.
// Baseline is what a baseline of that feed reads, or nil when the config
// no longer pairs the feed. Then only live observations count.
type RequestScope struct {
	Rule detect.Watch
	Feed string
	// IncidentID is the watch case. Its matches from before the first period
	// name callers too, when they can belong to the count.
	IncidentID int64
	Baseline   *BaselineScope
	// Question makes the copy for a person's question about a case. Equal
	// requests of one minute share a row, so the copy holds a long history
	// beside a large surge, and a period can follow the first one.
	Question bool
}

// where returns the SQL condition and arguments that select the scope's
// observations that complete in p and hold no conflict. In the first
// period, and after it, only live observations count, as for a match. An
// earlier period reads the pairings and the history that a baseline reads.
func (sc RequestScope) where(p requestset.Period, live bool) (string, []any) {
	cond := `feed = ? AND source = ? AND service = ? AND environment = ? AND conflict = 0 AND completed_at >= ? AND completed_at < ?`
	args := []any{sc.Feed, sc.Rule.Source, sc.Rule.Service, sc.Rule.Environment, formatTime(p.Start), formatTime(p.End)}
	if live || sc.Baseline == nil {
		return cond + ` AND history_id IS NULL`, args
	}
	b := *sc.Baseline
	// A baseline leaves sessions out, but the first period holds them. Left
	// out here, every session would look new.
	b.SessionPrefix = ""
	sub, more := b.where(p.Start, p.End, false)
	return cond + ` AND ` + sub, append(args, more...)
}

// MatchFeed returns the feed that delivered the first match of a watch case
// at from or later, which is the start of the minute that the case's job
// investigates.
func (s *Store) MatchFeed(ctx context.Context, incidentID int64, from time.Time) (string, error) {
	var feed string
	if err := s.db.QueryRowContext(ctx, `SELECT o.feed FROM incident_observations io JOIN observations o ON o.id = io.observation_id
		WHERE io.incident_id = ? AND o.completed_at >= ? ORDER BY o.completed_at, o.id LIMIT 1`, incidentID, formatTime(from)).Scan(&feed); err != nil {
		return "", fmt.Errorf("find the feed of %s: %w", CaseID(incidentID), err)
	}
	return feed, nil
}

// copiedColumns are the values of a requestset.Row. The operation of an
// unapproved route stays out. So do an operation and a list of record refs
// that are too long to copy.
var copiedColumns = fmt.Sprintf(`completed_at, CASE WHEN unapproved = 1 OR length(operation) > 256 THEN '' ELSE operation END, credential_ref, outcome,
	status, region, tenant_ref, rows, CASE WHEN %s AND json_array_length(record_refs) <= %d THEN record_refs END`,
	refsListedSQL, requestset.MaxRowRecords)

// RequestCopy builds the copy of requests of a watch investigation:
// every request for the watched operation, by any caller, and every request
// of the callers that matched the watch in periods[0]. With a count, the
// callers of the case's earlier matches in that count's time belong to them.
// The caller gives the
// bounds and the coverage of each period, and RequestCopy counts its total
// in SQL. The copy holds at most requestset.MaxRows rows and
// requestset.MaxBytes encoded bytes. The watched operation comes first, in
// the first period and then in the others, and the other requests follow in
// the same order. So a busy caller never crowds out the history of the
// watched operation. The earlier periods share fairly, and each period
// keeps its newest rows. matches is the
// number of requests that match the rule in the first period.
func (s *Store) RequestCopy(ctx context.Context, sc RequestScope, periods []requestset.Period) (set requestset.Set, matches int, err error) {
	set = requestset.Set{Service: sc.Rule.Service, Environment: sc.Rule.Environment, Operation: sc.Rule.Operation,
		Caller: sc.Rule.CredentialRef, Periods: slices.Clone(periods), Rows: []requestset.Row{}, Question: sc.Question}
	if len(periods) == 0 {
		return requestset.Set{}, 0, errors.New("copy requests: no periods")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return requestset.Set{}, 0, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()

	matchCond, matchArgs := sc.where(periods[0], true)
	ruleCond, ruleArgs := matchSQL(sc.Rule)
	matchCond, matchArgs = matchCond+` AND `+ruleCond, append(matchArgs, ruleArgs...)
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE `+matchCond, matchArgs...).Scan(&matches); err != nil {
		return requestset.Set{}, 0, fmt.Errorf("count the matches: %w", err)
	}
	span := periods[0]
	span.Start = span.Start.Add(-sc.Rule.Span())
	callerCond, callerArgs := sc.where(span, true)
	callers, err := matchedCallers(ctx, tx, callerCond+` AND `+ruleCond+` AND (completed_at >= ?
		OR id IN (SELECT observation_id FROM incident_observations WHERE incident_id = ?))`,
		append(append(callerArgs, ruleArgs...), formatTime(periods[0].Start), sc.IncidentID))
	if err != nil {
		return requestset.Set{}, 0, err
	}

	// A period has two classes of rows: the watched operation, and the other
	// requests of the matched callers.
	const isWatched = `(unapproved = 0 AND operation = ?)`
	live := func(i int) bool { return !periods[i].Start.Before(periods[0].Start) }
	watched := func(i int) (string, []any) {
		cond, args := sc.where(periods[i], live(i))
		return cond + ` AND ` + isWatched, append(args, sc.Rule.Operation)
	}
	others := func(i int) (string, []any) {
		cond, args := sc.where(periods[i], live(i))
		return cond + ` AND NOT ` + isWatched + ` AND credential_ref IN (SELECT value FROM json_each(?))`,
			append(args, sc.Rule.Operation, callers)
	}
	read := copiedRows
	if sc.Question {
		read = countedRows
	}
	totals := map[bool][]int{true: make([]int, len(periods)), false: make([]int, len(periods))}
	for i := range periods {
		for class, where := range map[bool]func(int) (string, []any){true: watched, false: others} {
			cond, args := where(i)
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE `+cond, args...).Scan(&totals[class][i]); err != nil {
				return requestset.Set{}, 0, fmt.Errorf("count the requests of a period: %w", err)
			}
		}
		set.Periods[i].Total, set.Periods[i].Watched = totals[true][i]+totals[false][i], totals[true][i]
	}

	empty, err := json.Marshal(set)
	if err != nil {
		return requestset.Set{}, 0, err
	}
	rows, bytes := set.RowLimit(), set.ByteLimit()-len(empty)
	kept := make([][]requestset.Row, len(periods))
	// take copies the newest rows of one class of the periods from first up
	// to end, in fair shares of what is left.
	take := func(where func(int) (string, []any), totals []int, first, end int) error {
		newest := make([][]requestset.Row, end-first)
		for k, limit := range rowShares(totals[first:end], rows) {
			if limit == 0 {
				continue
			}
			cond, args := where(first + k)
			if newest[k], err = read(ctx, tx, first+k, cond, args, limit); err != nil {
				return err
			}
		}
		n := make([]int, len(newest))
		if bytes, err = shareBytes(newest, n, bytes); err != nil {
			return err
		}
		for k := range newest {
			kept[first+k] = append(kept[first+k], newest[k][:n[k]]...)
			rows -= n[k]
		}
		return nil
	}
	for _, t := range []struct {
		where      func(int) (string, []any)
		totals     []int
		first, end int
	}{
		{watched, totals[true], 0, 1}, {watched, totals[true], 1, len(periods)},
		{others, totals[false], 0, 1}, {others, totals[false], 1, len(periods)},
	} {
		if err := take(t.where, t.totals, t.first, t.end); err != nil {
			return requestset.Set{}, 0, err
		}
	}
	for _, rows := range kept {
		slices.Reverse(rows)
		slices.SortStableFunc(rows, func(a, b requestset.Row) int { return a.At.Compare(b.At) })
		set.Rows = append(set.Rows, rows...)
	}
	return set, matches, nil
}

// matchedCallers returns the callers of the matches as a JSON list. A
// request whose logs name no caller adds none: "" is not a caller, and it
// would select every request without one.
func matchedCallers(ctx context.Context, q querier, cond string, args []any) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT credential_ref FROM observations WHERE `+cond+` AND credential_ref <> ''`, args...)
	if err != nil {
		return "", fmt.Errorf("find the callers of the matches: %w", err)
	}
	defer rows.Close()
	callers := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return "", fmt.Errorf("find the callers of the matches: %w", err)
		}
		callers = append(callers, c)
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("find the callers of the matches: %w", err)
	}
	b, err := json.Marshal(callers)
	return string(b), err
}

// rowShares splits limit rows over periods with the given totals. Each gets
// an equal share, and what one of them does not need goes to the rest.
func rowShares(totals []int, limit int) []int {
	out := make([]int, len(totals))
	open := make([]int, len(totals))
	for i := range open {
		open[i] = i
	}
	slices.SortStableFunc(open, func(a, b int) int { return totals[a] - totals[b] })
	for n, i := range open {
		out[i] = min(totals[i], limit/(len(open)-n))
		limit -= out[i]
	}
	return out
}

// copiedRows returns the newest limit rows of a period, newest first.
func copiedRows(ctx context.Context, q querier, period int, cond string, args []any, limit int) ([]requestset.Row, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+copiedColumns+` FROM observations WHERE `+cond+`
		ORDER BY completed_at DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("copy the requests of a period: %w", err)
	}
	defer rows.Close()
	var out []requestset.Row
	for rows.Next() {
		var (
			r        = requestset.Row{Period: period}
			at       string
			returned sql.NullInt64
			records  sql.NullString
		)
		if err := rows.Scan(&at, &r.Operation, &r.Caller, &r.Outcome, &r.Status, &r.Region, &r.Tenant, &returned, &records); err != nil {
			return nil, fmt.Errorf("copy the requests of a period: %w", err)
		}
		if r.At, err = parseTime(at); err != nil {
			return nil, err
		}
		// A negative row count is no count.
		if n := int(returned.Int64); returned.Valid && n >= 0 {
			r.Returned = &n
		}
		if records.Valid {
			if r.Records, err = decodeRecordRefs(records.String); err != nil {
				return nil, fmt.Errorf("read the record refs of a request: %w", err)
			}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("copy the requests of a period: %w", err)
	}
	return out, nil
}

// countedRows is copiedRows with one row for all equal requests of one clock
// minute. It holds no records, and its times are whole seconds.
func countedRows(ctx context.Context, q querier, period int, cond string, args []any, limit int) ([]requestset.Row, error) {
	rows, err := q.QueryContext(ctx, `SELECT MIN(completed_at), MAX(completed_at), COUNT(*),
			CASE WHEN unapproved = 1 OR length(operation) > 256 THEN '' ELSE operation END AS op, credential_ref, outcome,
			status, region, tenant_ref, CASE WHEN rows >= 0 THEN rows END AS returned
		FROM observations WHERE `+cond+`
		GROUP BY substr(completed_at, 1, 16), op, credential_ref, outcome, status, region, tenant_ref, returned
		ORDER BY 2 DESC, 1 DESC, op, credential_ref, outcome, status, region, tenant_ref, returned LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("count the requests of a period: %w", err)
	}
	defer rows.Close()
	var out []requestset.Row
	for rows.Next() {
		var (
			r        = requestset.Row{Period: period}
			at, last string
			returned sql.NullInt64
		)
		if err := rows.Scan(&at, &last, &r.Count, &r.Operation, &r.Caller, &r.Outcome, &r.Status, &r.Region, &r.Tenant, &returned); err != nil {
			return nil, fmt.Errorf("count the requests of a period: %w", err)
		}
		if r.At, err = parseTime(at); err == nil {
			r.Last, err = parseTime(last)
		}
		if err != nil {
			return nil, err
		}
		r.At, r.Last = r.At.Truncate(time.Second), r.Last.Truncate(time.Second)
		if n := int(returned.Int64); returned.Valid {
			r.Returned = &n
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count the requests of a period: %w", err)
	}
	return out, nil
}

// encodedSize is what a row adds to an encoded set, with its comma.
func encodedSize(r requestset.Row) (int, error) {
	b, err := json.Marshal(r)
	return len(b) + 1, err
}

// shareBytes sets how many rows each period keeps within left bytes. The
// periods take turns, one row each, and a period ends at the first row
// that does not fit, so it keeps its newest rows without a hole. It returns
// the bytes that remain.
func shareBytes(periods [][]requestset.Row, kept []int, left int) (int, error) {
	ended := make([]bool, len(periods))
	for open := true; open; {
		open = false
		for i, rows := range periods {
			if ended[i] || kept[i] == len(rows) {
				continue
			}
			n, err := encodedSize(rows[kept[i]])
			if err != nil {
				return 0, err
			}
			if n > left {
				ended[i] = true
				continue
			}
			left -= n
			kept[i]++
			open = true
		}
	}
	return left, nil
}

// FreezeRequestSet stores the copy of requests for the job of a watch
// case, with the number of matches in its first period. Only the first
// copy counts: a job that has one keeps it.
func (s *Store) FreezeRequestSet(ctx context.Context, c JobClaim, set requestset.Set, matches int, now time.Time) error {
	if err := set.Validate(); err != nil {
		return fmt.Errorf("freeze the requests of job %d: %w", c.ID, err)
	}
	body, err := json.Marshal(set)
	if err != nil {
		return fmt.Errorf("freeze the requests of job %d: %w", c.ID, err)
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET signal_reads = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ?
				AND NOT EXISTS (SELECT 1 FROM job_request_sets r WHERE r.job_id = jobs.id)`,
			matches, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO job_request_sets (job_id, body, frozen_at) VALUES (?, ?, ?)`,
			c.ID, string(body), formatTime(now))
		return err
	})
	if err != nil {
		return fmt.Errorf("freeze the requests of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// FrozenRequestSet returns the copy of requests that a job holds, and
// false before its first attempt stored one.
func (s *Store) FrozenRequestSet(ctx context.Context, jobID int64) (requestset.Set, bool, error) {
	return frozenRequestSet(ctx, s.db, jobID)
}

func frozenRequestSet(ctx context.Context, q querier, jobID int64) (requestset.Set, bool, error) {
	var (
		body string
		set  requestset.Set
	)
	err := q.QueryRowContext(ctx, `SELECT body FROM job_request_sets WHERE job_id = ?`, jobID).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return requestset.Set{}, false, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(body), &set)
	}
	if err != nil {
		return requestset.Set{}, false, fmt.Errorf("read the requests of job %d: %w", jobID, err)
	}
	return set, true, nil
}
