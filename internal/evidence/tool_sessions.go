package evidence

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The session tools answer only for a case about failed sign-ins. Their
// window is the case's sign-in signal window, never a tool argument.
const (
	toolSessionsStarted = "sessions_started"
	toolSessionActivity = "session_activity"
)

// The outcomes of a session request that session_activity counts by name.
// Every other outcome counts as other.
const (
	outcomeDenied  = "denied"
	outcomeInvalid = "invalid"
)

// earlierThan matches the sessions e of the same source and account that
// started before session s. Sessions with the same start time count in the
// order that they arrived.
const earlierThan = `e.source = s.source AND e.account_ref = s.account_ref
	AND (e.started_at < s.started_at OR (e.started_at = s.started_at AND e.id < s.id))`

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

type sessionsStartedArgs struct{}

// sessionsStartedStrict is the investigator's allowlist for
// sessions_started. Sessions counts every session that started in the
// windows, and Entries lists the first of them in order of start, at most
// maxStrictRefs.
type sessionsStartedStrict struct {
	Windows  []window              `json:"windows"`
	Sessions int                   `json:"sessions"`
	Listed   int                   `json:"listed"`
	Entries  []startedSessionEntry `json:"entries"`
}

// startedSessionEntry is one session that started in the windows.
// EarlierSessions counts the sessions of the same account that started
// before it.
type startedSessionEntry struct {
	SessionRef      string    `json:"session_ref"`
	AccountRef      string    `json:"account_ref"`
	StartedAt       time.Time `json:"started_at"`
	EarlierSessions int       `json:"earlier_sessions"`
}

type sessionsStartedOperator struct {
	Windows  []window                `json:"windows"`
	Sessions int                     `json:"sessions"`
	Listed   int                     `json:"listed"`
	Entries  []startedSessionPrivate `json:"entries"`
}

// startedSessionPrivate adds the source, the sign-in request and the
// region of a session for the operator.
type startedSessionPrivate struct {
	startedSessionEntry
	Source     string `json:"source"`
	RequestRef string `json:"request_ref"`
	RegionRef  string `json:"region_ref"`
}

// runSessionsStarted lists the sessions that started inside the case's
// sign-in signal windows.
func runSessionsStarted(ctx context.Context, s *service, c toolCall, _ caseScope) toolResult {
	var a sessionsStartedArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	var (
		sc      signInScope
		total   int
		entries []startedSessionPrivate
	)
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		if sc, err = signInWindows(ctx, tx, c.caseID, c.grantWindow()); err != nil || sc.refusal != nil {
			return err
		}
		for _, w := range sc.windows {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE started_at >= ? AND started_at < ?`,
				dbTime(w.Start), dbTime(w.End)).Scan(&n); err != nil {
				return err
			}
			total += n
			if len(entries) == maxStrictRefs {
				continue
			}
			more, err := startedSessions(ctx, tx, w, maxStrictRefs-len(entries))
			if err != nil {
				return err
			}
			entries = append(entries, more...)
		}
		return nil
	})
	if err != nil {
		return s.unavailable(c, err)
	}
	if sc.refusal != nil {
		return *sc.refusal
	}

	res := answered(coverageComplete, sc.gaps(), map[string]any{"windows": sc.windows}, nil)
	res.truncated = total > len(entries)
	res.project = func(context.Context, *refMinter) (any, any, error) {
		strict := sessionsStartedStrict{Windows: sc.windows, Sessions: total, Listed: len(entries),
			Entries: make([]startedSessionEntry, 0, len(entries))}
		for _, e := range entries {
			strict.Entries = append(strict.Entries, e.startedSessionEntry)
		}
		operator := sessionsStartedOperator{Windows: sc.windows, Sessions: total, Listed: len(entries), Entries: nonNil(entries)}
		return strict, operator, nil
	}
	return res
}

// startedSessions returns up to limit sessions that started in w, in order
// of start, each with the count of its account's earlier sessions.
func startedSessions(ctx context.Context, tx *sql.Tx, w window, limit int) ([]startedSessionPrivate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT s.session_ref, s.account_ref, s.started_at, s.source, s.request_ref, s.region_ref,
			(SELECT COUNT(*) FROM sessions e WHERE `+earlierThan+`)
		FROM sessions s
		WHERE s.started_at >= ? AND s.started_at < ?
		ORDER BY s.started_at, s.id
		LIMIT ?`, dbTime(w.Start), dbTime(w.End), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []startedSessionPrivate
	for rows.Next() {
		var e startedSessionPrivate
		var started string
		if err := rows.Scan(&e.SessionRef, &e.AccountRef, &started, &e.Source, &e.RequestRef, &e.RegionRef, &e.EarlierSessions); err != nil {
			return nil, err
		}
		if e.StartedAt, err = parseDBTime(started); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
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
type sessionOperation struct {
	OperationRef    string `json:"operation_ref"`
	Requests        int    `json:"requests"`
	Success         int    `json:"success"`
	Denied          int    `json:"denied"`
	Invalid         int    `json:"invalid"`
	Other           int    `json:"other"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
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

// runSessionActivity reports what one session did, for a session that
// started inside the case's sign-in signal windows. It counts every
// request of the session up to now, also the requests after the windows,
// and compares them with the account's earlier sessions.
func runSessionActivity(ctx context.Context, s *service, c toolCall, _ caseScope) toolResult {
	var a sessionActivityArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if !sessionRefPattern.MatchString(a.SessionRef) {
		return invalid(codeInvalidArgs)
	}
	var (
		sc       signInScope
		sess     startedSession
		inWindow bool
		ops      []sessionOperationPrivate
		earlier  int
		prior    []earlierOperationPrivate
	)
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		if sc, err = signInWindows(ctx, tx, c.caseID, c.grantWindow()); err != nil || sc.refusal != nil {
			return err
		}
		var found bool
		if sess, found, err = loadSession(ctx, tx, a.SessionRef); err != nil || !found {
			return err
		}
		if inWindow = sc.contains(sess.startedAt); !inWindow {
			return nil
		}
		if ops, err = sessionOperations(ctx, tx, sess); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions s JOIN sessions e ON `+earlierThan+`
			WHERE s.id = ?`, sess.id).Scan(&earlier); err != nil {
			return err
		}
		prior, err = earlierOperations(ctx, tx, sess)
		return err
	})
	if err != nil {
		return s.unavailable(c, err)
	}
	if sc.refusal != nil {
		return *sc.refusal
	}
	if !inWindow {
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
	listedOps, listedPrior := min(len(ops), maxStrictRefs), min(len(prior), maxStrictRefs)
	effective := map[string]any{"session_ref": sess.ref, "windows": sc.windows}
	res := answered(coverageComplete, gaps, effective, nil)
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
			Source: sess.source, SessionRef: sess.ref, AccountRef: sess.account, StartedAt: sess.startedAt,
			SignInRequestRef: sess.request, RegionRef: sess.region, Windows: sc.windows, Requests: requests,
			Operations: nonNil(ops[:min(len(ops), maxOperatorRows)]), EarlierSessions: earlier,
			EarlierOperations: nonNil(prior[:min(len(prior), maxOperatorRows)]),
		}
		return strict, operator, nil
	}
	return res
}

func loadSession(ctx context.Context, tx *sql.Tx, ref string) (startedSession, bool, error) {
	sess := startedSession{ref: ref}
	var started string
	err := tx.QueryRowContext(ctx, `SELECT id, source, account_ref, request_ref, region_ref, started_at FROM sessions
		WHERE session_ref = ?`, ref).Scan(&sess.id, &sess.source, &sess.account, &sess.request, &sess.region, &started)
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
// by operation, in order of first use.
func earlierOperations(ctx context.Context, tx *sql.Tx, sess startedSession) ([]earlierOperationPrivate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.operation, COUNT(DISTINCT r.session_ref), COUNT(*),
			MIN(r.observed_at) AS first, MIN(r.id) AS first_id
		FROM sessions s
		JOIN sessions e ON `+earlierThan+`
		JOIN session_requests r ON r.source = e.source AND r.session_ref = e.session_ref
		WHERE s.id = ?
		GROUP BY r.operation
		ORDER BY first, first_id`, sess.id)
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
