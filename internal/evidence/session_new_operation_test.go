package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
)

const (
	familiarAccount = "acct-0100"
	rareAccount     = "acct-0200"
	reportOps       = 25
)

func reportOp(i int) string { return fmt.Sprintf("GET /v1/reports/%02d", i) }

// newOperationStory loads three sessions in the signal minute and the
// earlier sessions of their accounts. The familiar account has 30 earlier
// sessions. Each read the account, and the third read it twice. The first
// 25 each used one report, so the account has 26 earlier operations. The
// rare account has one earlier session, which read the account.
//   - Session 1 (familiar, +10s) reads the account, uses report 25, which is
//     past the first 20 earlier operations, and exports twice: new.
//   - Session 2 (rare, +20s) reads the account twice.
//   - Session 3 (familiar, +30s) exports, which session 1 did before it.
//
// The story posts no delivery mark; each test sends its own.
func newOperationStory(h *harness) {
	h.t.Helper()
	var batch sessionBatchJSON
	for i := 1; i <= 30; i++ {
		n := 100 + i
		at := demoMinute.Add(-2*time.Hour + time.Duration(i)*time.Minute)
		batch.Sessions = append(batch.Sessions, started(n, familiarAccount, at))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("old-%d-a", n), opAccount, outcomeSuccess, at.Add(time.Second), 0, true))
		if i == 3 {
			batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("old-%d-b", n), opAccount, outcomeSuccess, at.Add(2*time.Second), 0, true))
		}
		if i <= reportOps {
			batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("old-%d-r", n), reportOp(i), outcomeSuccess, at.Add(3*time.Second), 0, true))
		}
	}
	early := demoMinute.Add(-100 * time.Minute)
	batch.Sessions = append(batch.Sessions, started(200, rareAccount, early),
		started(1, familiarAccount, demoMinute.Add(10*time.Second)),
		started(2, rareAccount, demoMinute.Add(20*time.Second)),
		started(3, familiarAccount, demoMinute.Add(30*time.Second)))
	batch.Requests = append(batch.Requests,
		sessionRequest(200, "old-200-a", opAccount, outcomeSuccess, early.Add(time.Second), 0, true),
		sessionRequest(1, "s1-a", opAccount, outcomeSuccess, demoMinute.Add(11*time.Second), 0, true),
		sessionRequest(1, "s1-b", reportOp(reportOps), outcomeSuccess, demoMinute.Add(12*time.Second), 0, true),
		sessionRequest(1, "s1-c", opExport, outcomeSuccess, demoMinute.Add(13*time.Second), exportRecords, true),
		sessionRequest(1, "s1-d", opExport, outcomeSuccess, demoMinute.Add(14*time.Second), exportRecords, true),
		sessionRequest(2, "s2-a", opAccount, outcomeSuccess, demoMinute.Add(21*time.Second), 0, true),
		sessionRequest(2, "s2-b", opAccount, outcomeSuccess, demoMinute.Add(22*time.Second), 0, true),
		sessionRequest(3, "s3-a", opExport, outcomeSuccess, demoMinute.Add(31*time.Second), exportRecords, true),
	)
	h.postSessions(batch)
	h.postSignal(signInCase, signInSignal(demoMinute))
}

// operationsByName returns the operations of a session_activity row's
// operator projection by operation.
func operationsByName(t *testing.T, operator json.RawMessage) map[string]sessionOperationPrivate {
	t.Helper()
	var op sessionActivityOperator
	if err := json.Unmarshal(operator, &op); err != nil {
		t.Fatal(err)
	}
	out := map[string]sessionOperationPrivate{}
	for _, o := range op.Operations {
		out[o.Operation] = o
	}
	return out
}

// startedOperator decodes the operator projection of a sessions_started
// row. It refuses a field that the projection does not define.
func startedOperator(t *testing.T, raw json.RawMessage) sessionsStartedOperator {
	t.Helper()
	var op sessionsStartedOperator
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&op); err != nil {
		t.Fatalf("decode operator projection %s: %v", raw, err)
	}
	return op
}

// With every record delivered, an operation is new for the account only
// when no earlier session of the account used it, also past the first 20
// earlier operations and when the earlier session is in the same window.
func TestNewOperationWithCompleteHistory(t *testing.T) {
	h := signInHarness(t)
	newOperationStory(h)
	h.markDelivered(demoMinute.Add(-3*time.Hour), h.clock.Now())
	token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())

	res := h.tool(token, signInCase, toolSessionsStarted, nil)
	var got sessionsStartedStrict
	res.data(t, &got)
	if got.Filter != filterAll || got.Sessions != 3 || got.NewOperationSessions != 1 || got.NewOperationUnknownSessions != 0 ||
		got.Listed != 3 || res.Truncated || res.Coverage != coverageComplete || len(res.Gaps) != 0 {
		t.Fatalf("sessions_started = %s", res.Raw)
	}
	for i, want := range []struct {
		earlier, requests int
		answer            string
	}{{30, 4, answerYes}, {1, 2, answerNo}, {31, 1, answerNo}} {
		if e := got.Entries[i]; e.SessionRef != sessionRef(i+1) || e.EarlierSessions != want.earlier ||
			e.RequestsSoFar != want.requests || e.NewOperationSoFar != want.answer {
			t.Errorf("entry %d = %+v, want %d earlier sessions, %d requests, %s", i, e, want.earlier, want.requests, want.answer)
		}
	}
	for _, private := range []string{`"rows"`, `"distinct_records"`, `"record`, "rec-"} {
		if strings.Contains(string(res.Raw), private) {
			t.Errorf("sessions_started holds %s: %s", private, res.Raw)
		}
	}
	rows := h.evidenceRows(signInCase)
	op := startedOperator(t, rows[len(rows)-1].Operator)
	if op.Filter != filterAll || op.NewOperationSessions != 1 || len(op.Entries) != 3 {
		t.Errorf("operator projection = %s", rows[len(rows)-1].Operator)
	}
	for i, e := range op.Entries {
		if !jsonEqual(t, e.startedSessionEntry, got.Entries[i]) {
			t.Errorf("operator entry %d = %+v, strict %+v", i, e.startedSessionEntry, got.Entries[i])
		}
	}
	for _, private := range []string{`"rows"`, `"distinct_records"`, `"record`, "rec-"} {
		if bytes.Contains(rows[len(rows)-1].Operator, []byte(private)) {
			t.Errorf("the operator projection of sessions_started holds %s", private)
		}
	}

	res = h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(1)})
	var act sessionActivityStrict
	res.data(t, &act)
	if !res.Truncated || len(act.EarlierOperations) != maxStrictRefs || len(act.Operations) != 3 || len(res.Gaps) != 0 {
		t.Fatalf("session_activity of session 1 = %s", res.Raw)
	}
	rows = h.evidenceRows(signInCase)
	byName := operationsByName(t, rows[len(rows)-1].Operator)
	for name, want := range map[string]struct {
		answer string
		using  int
	}{opAccount: {answerNo, 30}, reportOp(reportOps): {answerNo, 1}, opExport: {answerYes, 0}} {
		o := byName[name]
		if o.NewForAccount != want.answer || o.EarlierSessionsUsing != want.using {
			t.Errorf("%s: new_for_account %q, earlier_sessions_using %d; want %q, %d", name, o.NewForAccount, o.EarlierSessionsUsing,
				want.answer, want.using)
		}
		i := slices.IndexFunc(act.Operations, func(s sessionOperation) bool { return s.OperationRef == o.OperationRef })
		if i < 0 {
			t.Fatalf("%s: the strict answer lacks %s: %s", name, o.OperationRef, res.Raw)
		}
		if strict := act.Operations[i]; strict.NewForAccount != o.NewForAccount || strict.EarlierSessionsUsing != o.EarlierSessionsUsing {
			t.Errorf("%s: strict %+v, operator %+v", name, strict, o.sessionOperation)
		}
	}
	report := byName[reportOp(reportOps)].OperationRef
	for _, e := range act.EarlierOperations {
		if e.OperationRef == report {
			t.Fatalf("report %d is among the listed earlier operations, so this test does not reach past 20: %s", reportOps, res.Raw)
		}
	}

	// Session 3 exports after session 1 of the same account did.
	res = h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(3)})
	res.data(t, &act)
	if len(act.Operations) != 1 || act.Operations[0].NewForAccount != answerNo || act.Operations[0].EarlierSessionsUsing != 1 {
		t.Errorf("session_activity of session 3 = %s", res.Raw)
	}
}

// The source restarted after the familiar account's earlier sessions. Each
// session's own requests are covered, but an earlier record of the account
// may be lost, so an operation that no stored earlier session used is
// unknown. An operation that one did use is still no.
func TestNewOperationWithIncompleteHistory(t *testing.T) {
	h := signInHarness(t)
	newOperationStory(h)
	h.markDelivered(demoMinute.Add(-3*time.Hour), demoMinute.Add(-80*time.Minute))
	h.markDelivered(demoMinute.Add(-60*time.Minute), h.clock.Now())
	token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())

	res := h.tool(token, signInCase, toolSessionsStarted, nil)
	var got sessionsStartedStrict
	res.data(t, &got)
	if got.NewOperationSessions != 0 || got.NewOperationUnknownSessions != 1 || res.Coverage != coverageComplete ||
		!res.hasGap(codeNewOperationUnknown) {
		t.Fatalf("sessions_started = %s", res.Raw)
	}
	for i, want := range []string{answerUnknown, answerNo, answerNo} {
		if got.Entries[i].NewOperationSoFar != want {
			t.Errorf("entry %d = %+v, want %s", i, got.Entries[i], want)
		}
	}

	res = h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(1)})
	var act sessionActivityStrict
	res.data(t, &act)
	if res.Coverage != coverageComplete || !res.hasGap(codeNewOperationUnknown) {
		t.Fatalf("session_activity = %s, want complete coverage and %s", res.Raw, codeNewOperationUnknown)
	}
	rows := h.evidenceRows(signInCase)
	byName := operationsByName(t, rows[len(rows)-1].Operator)
	for name, want := range map[string]string{opAccount: answerNo, reportOp(reportOps): answerNo, opExport: answerUnknown} {
		if o := byName[name]; o.NewForAccount != want {
			t.Errorf("%s: new_for_account %q, want %q", name, o.NewForAccount, want)
		}
	}
}

// The source restarted inside the window. A session that started before the
// restart may have requests that never arrived, so it is unknown even when
// every operation so far is old. A later session of an account whose
// earlier sessions are not covered is still no when it used only old
// operations.
func TestNewOperationWithUncoveredRequests(t *testing.T) {
	h := signInHarness(t)
	newOperationStory(h)
	at := demoMinute.Add(50 * time.Second)
	h.postSessions(sessionBatchJSON{Sessions: []sessionStartedJSON{started(4, rareAccount, at)},
		Requests: []sessionRequestJSON{sessionRequest(4, "s4-a", opAccount, outcomeSuccess, at.Add(time.Second), 0, true)}})
	h.markDelivered(demoMinute.Add(-3*time.Hour), demoMinute.Add(25*time.Second))
	h.markDelivered(demoMinute.Add(40*time.Second), h.clock.Now())

	res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionsStarted, nil)
	var got sessionsStartedStrict
	res.data(t, &got)
	if got.Sessions != 4 || got.NewOperationSessions != 0 || !res.hasGap(codeSessionDeliveryInterrupted) || !res.hasGap(codeNewOperationUnknown) {
		t.Fatalf("sessions_started = %s", res.Raw)
	}
	for i, want := range []struct {
		requests int
		answer   string
	}{{4, answerUnknown}, {2, answerUnknown}, {1, answerUnknown}, {1, answerNo}} {
		if e := got.Entries[i]; e.RequestsSoFar != want.requests || e.NewOperationSoFar != want.answer {
			t.Errorf("entry %d = %+v, want %d requests, %s", i, e, want.requests, want.answer)
		}
	}
}

// new_operation_sessions counts the whole window, and the new_operation
// filter reaches a session past the first 20.
func TestSessionsStartedNewOperationFilter(t *testing.T) {
	h := signInHarness(t)
	var batch sessionBatchJSON
	for i := range 3 {
		n := 100 + i
		at := demoMinute.Add(-time.Hour + time.Duration(i)*time.Minute)
		batch.Sessions = append(batch.Sessions, started(n, fmt.Sprintf("acct-%04d", i), at))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("old-%d", n), opAccount, outcomeSuccess, at.Add(time.Second), 0, true))
	}
	const exporter = 23
	for n := 1; n <= 25; n++ {
		at := demoMinute.Add(time.Duration(n) * time.Second)
		batch.Sessions = append(batch.Sessions, started(n, fmt.Sprintf("acct-%04d", n%3), at))
		op := opAccount
		if n == exporter {
			op = opExport
		}
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("q-%d", n), op, outcomeSuccess, at.Add(time.Second), 3, true))
	}
	from, through := demoMinute.Add(-2*time.Hour), h.clock.Now()
	batch.DeliveredFrom, batch.DeliveredThrough = &from, &through
	h.postSessions(batch)
	h.postSignal(signInCase, signInSignal(demoMinute))
	token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())

	var all sessionsStartedStrict
	res := h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": filterAll})
	res.data(t, &all)
	if all.Sessions != 25 || all.NewOperationSessions != 1 || all.Listed != maxStrictRefs || !res.Truncated {
		t.Fatalf("sessions_started = %s", res.Raw)
	}
	for _, e := range all.Entries {
		if e.SessionRef == sessionRef(exporter) || e.NewOperationSoFar != answerNo {
			t.Errorf("listed entry %+v, want only sessions that read as before", e)
		}
	}

	var only sessionsStartedStrict
	res = h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": filterNewOperation})
	res.data(t, &only)
	if only.Filter != filterNewOperation || only.Sessions != 25 || only.NewOperationSessions != 1 || only.Listed != 1 || res.Truncated ||
		only.Entries[0].SessionRef != sessionRef(exporter) || only.Entries[0].NewOperationSoFar != answerYes || only.Entries[0].RequestsSoFar != 1 {
		t.Fatalf("sessions_started with the new_operation filter = %s", res.Raw)
	}
	rows := h.evidenceRows(signInCase)
	last := rows[len(rows)-1]
	if op := startedOperator(t, last.Operator); op.Filter != filterNewOperation || len(op.Entries) != 1 ||
		op.Entries[0].SessionRef != sessionRef(exporter) || !bytes.Contains(last.Request, []byte(`"filter":"new_operation"`)) {
		t.Errorf("evidence row = request %s, operator %s", last.Request, last.Operator)
	}

	for _, bad := range []any{"unusual", "ALL", 1, true, []string{filterAll}} {
		if res := h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": bad}); res.Status != statusInvalid ||
			res.ErrorCode != codeInvalidArgs {
			t.Errorf("filter %v = %s, want invalid %s", bad, res.Raw, codeInvalidArgs)
		}
	}
	outside := h.grant(signInCase, window{Start: demoMinute.Add(-time.Hour), End: demoMinute},
		sessionGrant(func(c *grant.Claims) { c.JTI = "outside" }))
	if res := h.tool(outside, signInCase, toolSessionsStarted, map[string]any{"filter": filterNewOperation}); res.Status != statusDenied ||
		res.ErrorCode != codeWindowOutsideGrant {
		t.Errorf("the filter with a grant outside the signal window = %s", res.Raw)
	}
}

func TestNewOperationSoFar(t *testing.T) {
	at := func(m int) time.Time { return demoMinute.Add(time.Duration(m) * time.Minute) }
	one := []deliveryRun{{from: at(-60), through: at(10)}}
	restart := []deliveryRun{{from: at(-60), through: at(-30)}, {from: at(-20), through: at(10)}}
	for _, tt := range []struct {
		name    string
		runs    []deliveryRun
		first   time.Time
		usesNew bool
		want    string
	}{
		{"new, history covered", one, at(-50), true, answerYes},
		{"old, history covered", one, at(-50), false, answerNo},
		{"new, history across a restart", restart, at(-50), true, answerUnknown},
		{"old, history across a restart", restart, at(-50), false, answerNo},
		{"new, history after the restart", restart, at(-10), true, answerYes},
		{"no delivery", nil, at(-50), false, answerUnknown},
	} {
		if got := newOperationSoFar(tt.runs, at(0), tt.first, at(5), tt.usesNew); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
}
