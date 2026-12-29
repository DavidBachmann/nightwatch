package evidence

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// The session tools answer only for a case about failed sign-ins. Their
// window is the case's sign-in signal window, never a tool argument. They
// read only the sessions of the receipt source that the config binds to
// the case's service and environment.
const (
	toolSessionsStarted = "sessions_started"
	toolSessionActivity = "session_activity"
)

// sessionDeliveryLag is how old the newest delivery mark of a session
// source may be before session_activity calls the source behind. A source
// sends a mark at least once a minute.
const sessionDeliveryLag = 2 * time.Minute

// The outcomes of a session request that session_activity counts by name.
// Every other outcome counts as other.
const (
	outcomeDenied  = "denied"
	outcomeInvalid = "invalid"
)

// The answers of new_for_account and new_operation_so_far.
const (
	answerYes     = "yes"
	answerNo      = "no"
	answerUnknown = "unknown"
)

// The filters of sessions_started.
const (
	filterAll          = "all"
	filterNewOperation = "new_operation"
	filterNewOrUnknown = "new_or_unknown"
)

// earlierThan matches the sessions e of the same source and account that
// started before session s. Sessions with the same start time count in the
// order that they arrived.
const earlierThan = `e.source = s.source AND e.account_ref = s.account_ref
	AND (e.started_at < s.started_at OR (e.started_at = s.started_at AND e.id < s.id))`

// accountFirstStart is the start of the first session of session s's
// account in the same source.
const accountFirstStart = `(SELECT MIN(a.started_at) FROM sessions a WHERE a.source = s.source AND a.account_ref = s.account_ref)`

// signInScope is the part of a case's sign-in signal windows inside the
// grant window. refusal is set when the case may not use a session tool.
type signInScope struct {
	windows []window
	clamped bool
	refusal *toolResult
}

func (sc signInScope) gaps() []gap {
	if !sc.clamped {
		return nil
	}
	return []gap{gapFor(codeWindowClamped)}
}

// through is where the time range of a session tool's records ends: at the
// end of the windows, or sessionDeliveryLag before now when that is later.
// Both tools count a session's requests up to now.
func (sc signInScope) through(now time.Time) time.Time {
	end := sc.windows[len(sc.windows)-1].End
	if fresh := now.Add(-sessionDeliveryLag); fresh.After(end) {
		end = fresh
	}
	return end
}

func (sc signInScope) contains(t time.Time) bool {
	for _, w := range sc.windows {
		if w.contains(t) {
			return true
		}
	}
	return false
}

// signInWindows reads the windows of the case's sign-in signals, clamps
// each to the grant window and merges the windows that overlap or touch.
// The result is in time order. A case without a sign-in signal gets the
// refusal case_not_sign_in.
func signInWindows(ctx context.Context, tx *sql.Tx, caseID string, grant window) (signInScope, error) {
	rows, err := tx.QueryContext(ctx, `SELECT window_start, window_end FROM signals
		WHERE case_id = ? AND json_extract(payload, '$.code') = ?
		ORDER BY window_start, window_end`, caseID, signalSignInFailures)
	if err != nil {
		return signInScope{}, err
	}
	defer rows.Close()
	var sc signInScope
	signals := 0
	for rows.Next() {
		var start, end string
		if err := rows.Scan(&start, &end); err != nil {
			return signInScope{}, err
		}
		signals++
		var w window
		if w.Start, err = parseDBTime(start); err != nil {
			return signInScope{}, err
		}
		if w.End, err = parseDBTime(end); err != nil {
			return signInScope{}, err
		}
		eff, clamped, ok := w.clampTo(grant)
		sc.clamped = sc.clamped || clamped
		if !ok {
			continue
		}
		if n := len(sc.windows); n > 0 && !eff.Start.After(sc.windows[n-1].End) {
			if eff.End.After(sc.windows[n-1].End) {
				sc.windows[n-1].End = eff.End
			}
			continue
		}
		sc.windows = append(sc.windows, eff)
	}
	if err := rows.Err(); err != nil {
		return signInScope{}, err
	}
	switch {
	case signals == 0:
		r := denied(codeCaseNotSignIn)
		sc.refusal = &r
	case len(sc.windows) == 0:
		r := denied(codeWindowOutsideGrant)
		sc.refusal = &r
	}
	return sc, nil
}

// sessionSourceJSON names the session source of a case in an operator
// projection.
type sessionSourceJSON struct {
	Name        string `json:"name"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

func sessionSourceOf(src ReceiptSource) sessionSourceJSON {
	return sessionSourceJSON{Name: src.Name, Service: src.Sessions.Service, Environment: src.Sessions.Environment}
}

// maxJoinGap is the longest time from the clean end of a delivery run to
// the start of the next run that still joins the two. The source took no
// request in between. The evidence service cannot see whether another
// process served requests then without sending records. The bound keeps
// that blind time to the length of a routine deploy: the demo API stops
// within 20 seconds, and a new Machine starts within a minute or two. A
// longer gap breaks the history, as an outage should.
const maxJoinGap = 10 * time.Minute

// deliveryRun is one unbroken run of a session source's delivery marks:
// the source has sent every session record from from up to through.
// cleanEnd says that the run ended cleanly at through.
type deliveryRun struct {
	from, through time.Time
	cleanEnd      bool
}

// deliveryRuns returns the delivery runs of a session source in order of
// start, with the runs that joinRuns joins as one.
func deliveryRuns(ctx context.Context, tx *sql.Tx, source string) ([]deliveryRun, error) {
	rows, err := tx.QueryContext(ctx, `SELECT delivered_from, delivered_through, COALESCE(clean_end = delivered_through, 0)
		FROM session_deliveries WHERE source = ? ORDER BY delivered_from`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []deliveryRun
	for rows.Next() {
		var from, through string
		var r deliveryRun
		if err := rows.Scan(&from, &through, &r.cleanEnd); err != nil {
			return nil, err
		}
		if r.from, err = parseDBTime(from); err != nil {
			return nil, err
		}
		if r.through, err = parseDBTime(through); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return joinRuns(out), nil
}

// joinRuns joins a run that ended cleanly with the next run when that run
// starts at or after the clean end and at most maxJoinGap later. The source
// took no request in between, so no record was in flight, and the joined
// run holds every record from the first run's start through the last
// run's end. A run that ended any other way breaks the history. runs must
// be in order of start.
func joinRuns(runs []deliveryRun) []deliveryRun {
	var out []deliveryRun
	for _, r := range runs {
		if n := len(out); n > 0 {
			prev := &out[n-1]
			if prev.cleanEnd && !r.from.Before(prev.through) && !r.from.After(prev.through.Add(maxJoinGap)) {
				prev.through, prev.cleanEnd = r.through, r.cleanEnd
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// latestDelivery returns the newest delivery mark of the runs, or nil
// without one.
func latestDelivery(runs []deliveryRun) *time.Time {
	var latest *time.Time
	for _, r := range runs {
		if latest == nil || r.through.After(*latest) {
			t := r.through
			latest = &t
		}
	}
	return latest
}

// deliveryCoverage says how much of the time range from start through end
// the runs of deliveryRuns cover. Only one run that covers all of it makes
// it complete, because a new run starts after a restart or a loss, and
// only a clean restart joins two runs. Otherwise it returns the gap that
// says why:
//   - session_source_silent: no mark reaches start, so missing records
//     cannot be told from zero sessions.
//   - session_records_behind: the run that holds start is the newest run,
//     and it ends inside the range.
//   - session_delivery_interrupted: the source started a new run after
//     start, and the runs do not join.
func deliveryCoverage(runs []deliveryRun, start, end time.Time) (string, string) {
	latest := latestDelivery(runs)
	if latest == nil || latest.Before(start) {
		return coverageNone, codeSessionSourceSilent
	}
	overlap := false
	for _, r := range runs {
		holdsStart := !r.from.After(start) && !r.through.Before(start)
		switch {
		case holdsStart && !r.through.Before(end):
			return coverageComplete, ""
		case holdsStart && r.through.Equal(*latest):
			return coveragePartial, codeSessionRecordsBehind
		}
		overlap = overlap || (!r.from.After(end) && !r.through.Before(start))
	}
	if overlap {
		return coveragePartial, codeSessionDeliveryInterrupted
	}
	return coverageNone, codeSessionDeliveryInterrupted
}

// narrower returns the coverage that claims less.
func narrower(a, b string) string {
	rank := map[string]int{coverageNone: 0, coveragePartial: 1, coverageComplete: 2}
	if rank[b] < rank[a] {
		return b
	}
	return a
}

// covered reports whether one delivery run covers the time range from
// start through end.
func covered(runs []deliveryRun, start, end time.Time) bool {
	cov, _ := deliveryCoverage(runs, start, end)
	return cov == coverageComplete
}

// newOperationSoFar says whether a session has used an operation that no
// earlier session of its account used. runs come from deliveryRuns, so a
// run may span clean restarts. Yes needs the account's whole earlier
// history: one run from the account's first session through end. No needs
// every request of the session so far: one run from its start through end.
// A missing earlier record can only turn a yes into a no, and a missing
// request of the session only a no into a yes.
func newOperationSoFar(runs []deliveryRun, started, accountFirst, end time.Time, usesNew bool) string {
	switch {
	case usesNew && covered(runs, accountFirst, end):
		return answerYes
	case !usesNew && covered(runs, started, end):
		return answerNo
	}
	return answerUnknown
}

// sessionsStartedArgs takes an optional filter: all, the default, lists
// every session, new_operation lists only the sessions whose
// new_operation_so_far is yes, and new_or_unknown those whose
// new_operation_so_far is yes or unknown.
type sessionsStartedArgs struct {
	Filter string `json:"filter"`
}

// keeps reports whether the filter lists a session with the
// new_operation_so_far answer.
func (a sessionsStartedArgs) keeps(answer string) bool {
	switch a.Filter {
	case filterNewOperation:
		return answer == answerYes
	case filterNewOrUnknown:
		return answer == answerYes || answer == answerUnknown
	}
	return true
}

// sessionsStartedStrict is the investigator's allowlist for
// sessions_started. Sessions counts every session that started in the
// windows, NewOperationSessions those whose new_operation_so_far is yes,
// and NewOperationUnknownSessions those whose new_operation_so_far is
// unknown. Entries lists the first of the sessions that the filter keeps,
// in order of start, at most maxStrictRefs.
type sessionsStartedStrict struct {
	Windows                     []window              `json:"windows"`
	Filter                      string                `json:"filter"`
	Sessions                    int                   `json:"sessions"`
	NewOperationSessions        int                   `json:"new_operation_sessions"`
	NewOperationUnknownSessions int                   `json:"new_operation_unknown_sessions"`
	Listed                      int                   `json:"listed"`
	Entries                     []startedSessionEntry `json:"entries"`
}

// startedSessionEntry is one session that started in the windows.
// EarlierSessions counts the sessions of the same account that started
// before it. RequestsSoFar and NewOperationSoFar describe the session at
// the time of the call, and a later call may find more.
type startedSessionEntry struct {
	SessionRef        string    `json:"session_ref"`
	AccountRef        string    `json:"account_ref"`
	StartedAt         time.Time `json:"started_at"`
	EarlierSessions   int       `json:"earlier_sessions"`
	RequestsSoFar     int       `json:"requests_so_far"`
	NewOperationSoFar string    `json:"new_operation_so_far"`
}

// sessionsStartedOperator adds the session source of the case and its
// newest delivery mark for the operator.
type sessionsStartedOperator struct {
	SessionSource               sessionSourceJSON       `json:"session_source"`
	DeliveredThrough            *time.Time              `json:"delivered_through"`
	Windows                     []window                `json:"windows"`
	Filter                      string                  `json:"filter"`
	Sessions                    int                     `json:"sessions"`
	NewOperationSessions        int                     `json:"new_operation_sessions"`
	NewOperationUnknownSessions int                     `json:"new_operation_unknown_sessions"`
	Listed                      int                     `json:"listed"`
	Entries                     []startedSessionPrivate `json:"entries"`
}

// startedSessionPrivate adds the source, the sign-in request and the
// region of a session for the operator.
type startedSessionPrivate struct {
	startedSessionEntry
	Source     string `json:"source"`
	RequestRef string `json:"request_ref"`
	RegionRef  string `json:"region_ref"`
	id         int64
}

// runSessionsStarted lists the sessions of the case's session source that
// started inside the case's sign-in signal windows. The coverage is
// complete only when one delivery run of the source covers each window
// that the grant does not clamp; then zero sessions means that none
// started. A case whose service and environment have no session source
// gets session_source_not_bound and no rows.
func runSessionsStarted(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a sessionsStartedArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	switch a.Filter {
	case "":
		a.Filter = filterAll
	case filterAll, filterNewOperation, filterNewOrUnknown:
	default:
		return invalid(codeInvalidArgs)
	}
	src, bound := s.cfg.sessionSource(cs.Service, cs.Environment)
	var (
		sc                      signInScope
		runs                    []deliveryRun
		total, newOps, unknowns int
		entries                 []startedSessionPrivate
	)
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		if sc, err = signInWindows(ctx, tx, c.caseID, c.grantWindow()); err != nil || sc.refusal != nil || !bound {
			return err
		}
		if runs, err = deliveryRuns(ctx, tx, src.Name); err != nil {
			return err
		}
		end := sc.through(c.now)
		for _, w := range sc.windows {
			err := scanStartedSessions(ctx, tx, src.Name, w, func(e startedSessionPrivate, accountFirst time.Time, usesNew bool) {
				total++
				e.NewOperationSoFar = newOperationSoFar(runs, e.StartedAt, accountFirst, end, usesNew)
				switch e.NewOperationSoFar {
				case answerYes:
					newOps++
				case answerUnknown:
					unknowns++
				}
				if len(entries) < maxStrictRefs && a.keeps(e.NewOperationSoFar) {
					entries = append(entries, e)
				}
			})
			if err != nil {
				return err
			}
		}
		return fillEntryCounts(ctx, tx, entries)
	})
	switch {
	case err != nil:
		return s.unavailable(c, err)
	case sc.refusal != nil:
		return *sc.refusal
	case !bound:
		return missing(codeSessionSourceNotBound)
	}

	coverage, gaps := coverageComplete, sc.gaps()
	if sc.clamped {
		coverage = coveragePartial
	}
	for _, w := range sc.windows {
		cov, code := deliveryCoverage(runs, w.Start, w.End)
		coverage = narrower(coverage, cov)
		if code != "" && !slices.ContainsFunc(gaps, func(g gap) bool { return g.Code == code }) {
			gaps = append(gaps, gapFor(code))
		}
	}
	if unknowns > 0 {
		gaps = append(gaps, gapFor(codeNewOperationUnknown))
	}
	kept := total
	switch a.Filter {
	case filterNewOperation:
		kept = newOps
	case filterNewOrUnknown:
		kept = newOps + unknowns
	}
	res := answered(coverage, gaps, map[string]any{"windows": sc.windows, "filter": a.Filter}, nil)
	res.truncated = kept > len(entries)
	res.project = func(context.Context, *refMinter) (any, any, error) {
		strict := sessionsStartedStrict{Windows: sc.windows, Filter: a.Filter, Sessions: total, NewOperationSessions: newOps,
			NewOperationUnknownSessions: unknowns, Listed: len(entries), Entries: make([]startedSessionEntry, 0, len(entries))}
		for _, e := range entries {
			strict.Entries = append(strict.Entries, e.startedSessionEntry)
		}
		operator := sessionsStartedOperator{SessionSource: sessionSourceOf(src), DeliveredThrough: latestDelivery(runs),
			Windows: sc.windows, Filter: a.Filter, Sessions: total, NewOperationSessions: newOps,
			NewOperationUnknownSessions: unknowns, Listed: len(entries), Entries: nonNil(entries)}
		return strict, operator, nil
	}
	return res
}

// scanStartedSessions calls each for every session of the source that
// started in w, in order of start, with the start of its account's first
// session and whether it has used an operation that no earlier session of
// its account used. A session has done so exactly when it is the first
// session of its account, in the order of earlierThan, that used the
// operation. The query looks for that first session once for each account
// and operation of the window, so many sessions of one account do not each
// read the account's whole history.
func scanStartedSessions(ctx context.Context, tx *sql.Tx, source string, w window,
	each func(e startedSessionPrivate, accountFirst time.Time, usesNew bool)) error {
	rows, err := tx.QueryContext(ctx, `WITH started AS MATERIALIZED (
			SELECT id, source, session_ref, account_ref, started_at, request_ref, region_ref FROM sessions
			WHERE source = ? AND started_at >= ? AND started_at < ?),
		first_use AS MATERIALIZED (
			SELECT (SELECT e.id FROM sessions e
				WHERE e.source = p.source AND e.account_ref = p.account_ref
					AND EXISTS (SELECT 1 FROM session_requests er
						WHERE er.source = e.source AND er.session_ref = e.session_ref AND er.operation = p.operation)
				ORDER BY e.started_at, e.id LIMIT 1) AS id
			FROM (SELECT DISTINCT s.source, s.account_ref, r.operation FROM started s
				JOIN session_requests r ON r.source = s.source AND r.session_ref = s.session_ref) p)
		SELECT s.id, s.session_ref, s.account_ref, s.started_at, s.source, s.request_ref, s.region_ref,
			`+accountFirstStart+`, s.id IN (SELECT id FROM first_use)
		FROM started s
		ORDER BY s.started_at, s.id`, source, dbTime(w.Start), dbTime(w.End))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e startedSessionPrivate
		var started, first string
		var usesNew bool
		if err := rows.Scan(&e.id, &e.SessionRef, &e.AccountRef, &started, &e.Source, &e.RequestRef, &e.RegionRef,
			&first, &usesNew); err != nil {
			return err
		}
		if e.StartedAt, err = parseDBTime(started); err != nil {
			return err
		}
		accountFirst, err := parseDBTime(first)
		if err != nil {
			return err
		}
		each(e, accountFirst, usesNew)
	}
	return rows.Err()
}

// fillEntryCounts fills in, for each listed session, the count of its
// account's earlier sessions and of its own requests so far.
func fillEntryCounts(ctx context.Context, tx *sql.Tx, entries []startedSessionPrivate) error {
	for i := range entries {
		e := &entries[i]
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM sessions e WHERE `+earlierThan+`),
				(SELECT COUNT(*) FROM session_requests r WHERE r.source = s.source AND r.session_ref = s.session_ref)
			FROM sessions s WHERE s.id = ?`, e.id).Scan(&e.EarlierSessions, &e.RequestsSoFar); err != nil {
			return err
		}
	}
	return nil
}

type sessionActivityArgs struct {
	SessionRef string `json:"session_ref"`
}

// sessionActivityStrict is the investigator's allowlist for
// session_activity. Operations groups every request of the session so far
// by operation, and EarlierOperations groups the requests of the
// account's earlier sessions. Both list at most maxStrictRefs operations in
// order of first use.
type sessionActivityStrict struct {
	SessionRef        string                    `json:"session_ref"`
	AccountRef        string                    `json:"account_ref"`
	StartedAt         time.Time                 `json:"started_at"`
	Requests          int                       `json:"requests"`
	Operations        []sessionOperation        `json:"operations"`
	EarlierSessions   int                       `json:"earlier_sessions"`
	EarlierOperations []earlierSessionOperation `json:"earlier_operations"`
}

// sessionOperation counts the session's requests of one operation.
// DistinctRecords is null when a request of the group did not list its
// records; Rows then may count a record more than once.
// EarlierSessionsUsing counts the account's earlier sessions that used the
// operation, over all of them, not only the listed earlier operations.
// NewForAccount is no when one of them did, yes when none did and the
// account's earlier history is complete, and unknown otherwise.
type sessionOperation struct {
	OperationRef         string `json:"operation_ref"`
	Requests             int    `json:"requests"`
	Success              int    `json:"success"`
	Denied               int    `json:"denied"`
	Invalid              int    `json:"invalid"`
	Other                int    `json:"other"`
	Rows                 int    `json:"rows"`
	DistinctRecords      *int   `json:"distinct_records"`
	NewForAccount        string `json:"new_for_account"`
	EarlierSessionsUsing int    `json:"earlier_sessions_using"`
}

// earlierSessionOperation counts the requests of one operation in the
// account's earlier sessions, and the sessions that made them.
type earlierSessionOperation struct {
	OperationRef string `json:"operation_ref"`
	Sessions     int    `json:"sessions"`
	Requests     int    `json:"requests"`
}

type sessionActivityOperator struct {
	Source            string                    `json:"source"`
	SessionSource     sessionSourceJSON         `json:"session_source"`
	DeliveredThrough  *time.Time                `json:"delivered_through"`
	SessionRef        string                    `json:"session_ref"`
	AccountRef        string                    `json:"account_ref"`
	StartedAt         time.Time                 `json:"started_at"`
	SignInRequestRef  string                    `json:"sign_in_request_ref"`
	RegionRef         string                    `json:"region_ref"`
	Windows           []window                  `json:"windows"`
	Requests          int                       `json:"requests"`
	Operations        []sessionOperationPrivate `json:"operations"`
	EarlierSessions   int                       `json:"earlier_sessions"`
	EarlierOperations []earlierOperationPrivate `json:"earlier_operations"`
}

type sessionOperationPrivate struct {
	sessionOperation
	Operation string `json:"operation"`
	// Unlisted counts the requests that did not list their records.
	Unlisted int `json:"requests_without_record_refs"`
}

type earlierOperationPrivate struct {
	earlierSessionOperation
	Operation string `json:"operation"`
}

// startedSession is a stored session.
type startedSession struct {
	id                                    int64
	source, ref, account, request, region string
	startedAt                             time.Time
}

// runSessionActivity reports what one session did, for a session of the
// case's session source that started inside the case's sign-in signal
// windows. It counts every request of the session up to now, also the
// requests after the windows, and compares them with the account's earlier
// sessions of the same source. The coverage is complete only when one
// delivery run of the source covers the session from its start through the
// end of the windows and is less than sessionDeliveryLag old. The account's
// earlier history is complete when that run also covers the account's
// first session.
func runSessionActivity(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a sessionActivityArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if !sessionRefPattern.MatchString(a.SessionRef) {
		return invalid(codeInvalidArgs)
	}
	src, bound := s.cfg.sessionSource(cs.Service, cs.Environment)
	var (
		sc           signInScope
		runs         []deliveryRun
		sess         startedSession
		inWindow     bool
		ops          []sessionOperationPrivate
		earlier      int
		prior        []earlierOperationPrivate
		accountFirst time.Time
	)
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		if sc, err = signInWindows(ctx, tx, c.caseID, c.grantWindow()); err != nil || sc.refusal != nil || !bound {
			return err
		}
		var found bool
		if sess, found, err = loadSession(ctx, tx, src.Name, a.SessionRef); err != nil || !found {
			return err
		}
		if inWindow = sc.contains(sess.startedAt); !inWindow {
			return nil
		}
		if runs, err = deliveryRuns(ctx, tx, src.Name); err != nil {
			return err
		}
		if ops, err = sessionOperations(ctx, tx, sess); err != nil {
			return err
		}
		var first string
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM sessions e WHERE `+earlierThan+`), `+accountFirstStart+`
			FROM sessions s WHERE s.id = ?`, sess.id).Scan(&earlier, &first); err != nil {
			return err
		}
		if accountFirst, err = parseDBTime(first); err != nil {
			return err
		}
		prior, err = earlierOperations(ctx, tx, sess)
		return err
	})
	switch {
	case err != nil:
		return s.unavailable(c, err)
	case sc.refusal != nil:
		return *sc.refusal
	case !bound:
		return missing(codeSessionSourceNotBound)
	case !inWindow:
		return denied(codeSessionNotInWindow)
	}

	requests := 0
	gaps := sc.gaps()
	unlisted := false
	for _, op := range ops {
		requests += op.Requests
		unlisted = unlisted || op.Unlisted > 0
	}
	if unlisted {
		gaps = append(gaps, gapFor(codeSessionRecordsMissing))
	}
	end := sc.through(c.now)
	coverage, code := deliveryCoverage(runs, sess.startedAt, end)
	if code != "" {
		gaps = append(gaps, gapFor(code))
	}
	usedBy := make(map[string]int, len(prior))
	for _, p := range prior {
		usedBy[p.Operation] = p.Sessions
	}
	historyComplete := covered(runs, accountFirst, end)
	unknown := false
	for i := range ops {
		op := &ops[i]
		op.EarlierSessionsUsing = usedBy[op.Operation]
		switch {
		case op.EarlierSessionsUsing > 0:
			op.NewForAccount = answerNo
		case historyComplete:
			op.NewForAccount = answerYes
		default:
			op.NewForAccount = answerUnknown
			unknown = true
		}
	}
	if unknown {
		gaps = append(gaps, gapFor(codeNewOperationUnknown))
	}
	listedOps, listedPrior := min(len(ops), maxStrictRefs), min(len(prior), maxStrictRefs)
	effective := map[string]any{"session_ref": sess.ref, "windows": sc.windows}
	res := answered(coverage, gaps, effective, nil)
	res.truncated = len(ops) > listedOps || len(prior) > listedPrior
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		strict := sessionActivityStrict{
			SessionRef: sess.ref, AccountRef: sess.account, StartedAt: sess.startedAt, Requests: requests,
			Operations: make([]sessionOperation, 0, listedOps), EarlierSessions: earlier,
			EarlierOperations: make([]earlierSessionOperation, 0, listedPrior),
		}
		for i := range listedOps {
			ref, err := refs.ref(ctx, refOperation, ops[i].Operation)
			if err != nil {
				return nil, nil, err
			}
			ops[i].OperationRef = ref
			strict.Operations = append(strict.Operations, ops[i].sessionOperation)
		}
		for i := range listedPrior {
			ref, err := refs.ref(ctx, refOperation, prior[i].Operation)
			if err != nil {
				return nil, nil, err
			}
			prior[i].OperationRef = ref
			strict.EarlierOperations = append(strict.EarlierOperations, prior[i].earlierSessionOperation)
		}
		operator := sessionActivityOperator{
			Source: sess.source, SessionSource: sessionSourceOf(src), DeliveredThrough: latestDelivery(runs),
			SessionRef: sess.ref, AccountRef: sess.account, StartedAt: sess.startedAt,
			SignInRequestRef: sess.request, RegionRef: sess.region, Windows: sc.windows, Requests: requests,
			Operations: nonNil(ops[:min(len(ops), maxOperatorRows)]), EarlierSessions: earlier,
			EarlierOperations: nonNil(prior[:min(len(prior), maxOperatorRows)]),
		}
		return strict, operator, nil
	}
	return res
}

// loadSession reads the session with the ref, when the source stored it.
func loadSession(ctx context.Context, tx *sql.Tx, source, ref string) (startedSession, bool, error) {
	sess := startedSession{ref: ref}
	var started string
	err := tx.QueryRowContext(ctx, `SELECT id, source, account_ref, request_ref, region_ref, started_at FROM sessions
		WHERE session_ref = ? AND source = ?`, ref, source).Scan(&sess.id, &sess.source, &sess.account, &sess.request, &sess.region, &started)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return startedSession{}, false, nil
	case err != nil:
		return startedSession{}, false, err
	}
	if sess.startedAt, err = parseDBTime(started); err != nil {
		return startedSession{}, false, err
	}
	return sess, true, nil
}

// sessionOperations groups the session's requests by operation, in order
// of first use. A group gets a distinct record count only when every one of
// its requests listed its records.
func sessionOperations(ctx context.Context, tx *sql.Tx, sess startedSession) ([]sessionOperationPrivate, error) {
	distinct, err := distinctRecords(ctx, tx, sess)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT operation, COUNT(*),
			SUM(outcome = ?), SUM(outcome = ?), SUM(outcome = ?), SUM(row_count), SUM(records_listed = 0),
			MIN(observed_at) AS first, MIN(id) AS first_id
		FROM session_requests
		WHERE source = ? AND session_ref = ?
		GROUP BY operation
		ORDER BY first, first_id`,
		outcomeSuccess, outcomeDenied, outcomeInvalid, sess.source, sess.ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ops []sessionOperationPrivate
	for rows.Next() {
		var op sessionOperationPrivate
		var first string
		var firstID int64
		if err := rows.Scan(&op.Operation, &op.Requests, &op.Success, &op.Denied, &op.Invalid, &op.Rows, &op.Unlisted,
			&first, &firstID); err != nil {
			return nil, err
		}
		op.Other = op.Requests - op.Success - op.Denied - op.Invalid
		if op.Unlisted == 0 {
			n := distinct[op.Operation]
			op.DistinctRecords = &n
		}
		ops = append(ops, op)
	}
	return ops, rows.Err()
}

// distinctRecords counts the distinct record refs that the session's
// requests listed, by operation.
func distinctRecords(ctx context.Context, tx *sql.Tx, sess startedSession) (map[string]int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.operation, COUNT(DISTINCT rr.record_ref)
		FROM session_requests r JOIN session_request_records rr ON rr.session_request_id = r.id
		WHERE r.source = ? AND r.session_ref = ?
		GROUP BY r.operation`, sess.source, sess.ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var op string
		var n int
		if err := rows.Scan(&op, &n); err != nil {
			return nil, err
		}
		out[op] = n
	}
	return out, rows.Err()
}

// earlierOperations groups the requests of the account's earlier sessions
// by operation, in order of first use. The IN list makes SQLite read the
// requests of those sessions only; a join let it read every request of the
// source.
func earlierOperations(ctx context.Context, tx *sql.Tx, sess startedSession) ([]earlierOperationPrivate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.operation, COUNT(DISTINCT r.session_ref), COUNT(*),
			MIN(r.observed_at) AS first, MIN(r.id) AS first_id
		FROM session_requests r
		WHERE r.source = ? AND r.session_ref IN (SELECT e.session_ref FROM sessions s JOIN sessions e ON `+earlierThan+`
			WHERE s.id = ?)
		GROUP BY r.operation
		ORDER BY first, first_id`, sess.source, sess.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []earlierOperationPrivate
	for rows.Next() {
		var op earlierOperationPrivate
		var first string
		var firstID int64
		if err := rows.Scan(&op.Operation, &op.Sessions, &op.Requests, &first, &firstID); err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}
