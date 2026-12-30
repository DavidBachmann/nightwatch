package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
)

const (
	signInCase    = "NW-50"
	opSignIn      = "POST /auth/login"
	opAccount     = "GET /v1/account"
	opExport      = "GET /v1/customers/export"
	exportRecords = 847
)

var sessionTools = []string{toolSessionsStarted, toolSessionActivity}

// existingTools are the tools from before sessions. Each scopes by the case
// credential or integration, except get_deployment.
var existingTools = []string{
	"get_identity_history", "compare_activity", "get_deployment", "match_jobs", "summarize_exposure", "check_advisory",
	"link_request", "job_activity", toolOwnershipHistory, toolCompareResponseShape,
}

func signInSignal(minute time.Time) signalJSON {
	return signalJSON{
		Code: signalSignInFailures, Service: "analytics", Environment: "demo",
		WindowStart: minute, WindowEnd: minute.Add(time.Minute),
		ObservedRequests: 2844, ExpectedRequests: 1, RegionsObserved: 1, RegionsExpected: 1,
		Operation: opSignIn,
	}
}

// sessionRef returns the session ref with number n.
func sessionRef(n int) string { return fmt.Sprintf("sess-%016x", n) }

func started(n int, account string, at time.Time) sessionStartedJSON {
	return sessionStartedJSON{SessionRef: sessionRef(n), AccountRef: account, RequestRef: fmt.Sprintf("signin-%d", n),
		RegionRef: "fly-iad", StartedAt: at}
}

// sessionRequest is one request of session n with rows records from the
// first record on. With listed false, record_refs is null.
func sessionRequest(n int, id, operation, outcome string, at time.Time, rows int, listed bool) sessionRequestJSON {
	status := http.StatusOK
	switch outcome {
	case outcomeDenied:
		status = http.StatusUnauthorized
	case outcomeInvalid:
		status = http.StatusBadRequest
	}
	q := sessionRequestJSON{SessionRef: sessionRef(n), RequestRef: id, Operation: operation, Status: status, Outcome: outcome,
		ObservedAt: at, RowCount: &rows}
	if listed {
		q.RecordRefs = make([]string, rows)
		for i := range q.RecordRefs {
			q.RecordRefs[i] = recordRef(i)
		}
	}
	return q
}

func (h *harness) postSessions(batch sessionBatchJSON) {
	h.t.Helper()
	if status, body := h.do("POST", "/v1/sessions", testReceiptToken, batch); status != http.StatusOK {
		h.t.Fatalf("post sessions = %d %s", status, body)
	}
}

// markDelivered posts a heartbeat of the demo app: it has sent every
// session record from from through through.
func (h *harness) markDelivered(from, through time.Time) {
	h.t.Helper()
	h.postSessions(sessionBatchJSON{DeliveredFrom: &from, DeliveredThrough: &through})
}

func sessionGrant(opts ...grantOpt) grantOpt {
	return func(c *grant.Claims) {
		c.Tools = append(append([]string{}, existingTools...), sessionTools...)
		for _, o := range opts {
			o(c)
		}
	}
}

// signInStory loads the story of the case: three sessions in the attack
// minute, for accounts with earlier sessions. Two read their account as
// before; the third exports 847 records twice, is invalidated and then
// refused. One session starts before the minute and one after it. The
// demo app has delivered every record up to now.
func signInStory(h *harness) {
	h.t.Helper()
	before := demoMinute.Add(-2 * time.Hour)
	var batch sessionBatchJSON
	// Earlier sessions: acct-0003 has three, acct-0005 one, acct-0007 two.
	n := 100
	for _, acct := range []string{"acct-0003", "acct-0003", "acct-0005", "acct-0007", "acct-0003", "acct-0007"} {
		n++
		at := before.Add(time.Duration(n) * time.Minute)
		batch.Sessions = append(batch.Sessions, started(n, acct, at))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("early-%d-a", n), opAccount, outcomeSuccess, at.Add(time.Second), 0, true))
		if acct == "acct-0007" {
			batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("early-%d-b", n), opAccount, outcomeSuccess, at.Add(2*time.Second), 0, true))
		}
	}
	batch.Sessions = append(batch.Sessions,
		started(1, "acct-0003", demoMinute.Add(10*time.Second)),
		started(2, "acct-0007", demoMinute.Add(20*time.Second)),
		started(3, "acct-0005", demoMinute.Add(30*time.Second)),
		started(9, "acct-0003", demoMinute.Add(-time.Second)),
		started(10, "acct-0005", demoMinute.Add(time.Minute)),
	)
	batch.Requests = append(batch.Requests,
		sessionRequest(1, "r1-a", opAccount, outcomeSuccess, demoMinute.Add(11*time.Second), 0, true),
		sessionRequest(2, "r2-a", opAccount, outcomeSuccess, demoMinute.Add(21*time.Second), 0, true),
		sessionRequest(3, "r3-a", opAccount, outcomeSuccess, demoMinute.Add(31*time.Second), 0, true),
		sessionRequest(3, "r3-b", opExport, outcomeSuccess, demoMinute.Add(32*time.Second), exportRecords, true),
		sessionRequest(3, "r3-c", opExport, outcomeSuccess, demoMinute.Add(33*time.Second), exportRecords, true),
		// After the signal window and after the invalidation.
		sessionRequest(3, "r3-d", opExport, outcomeDenied, demoMinute.Add(3*time.Minute), 0, true),
	)
	from, through := before, h.clock.Now()
	batch.DeliveredFrom, batch.DeliveredThrough = &from, &through
	h.postSessions(batch)
	h.postSignal(signInCase, signInSignal(demoMinute))
}

func signInHarness(t *testing.T, edit ...func(*Config)) *harness {
	t.Helper()
	h := newHarness(t, edit...)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	return h
}

func TestSessionIngest(t *testing.T) {
	h := signInHarness(t)
	at := demoMinute.Add(10 * time.Second)
	batch := sessionBatchJSON{
		Sessions: []sessionStartedJSON{started(1, "acct-0007", at)},
		Requests: []sessionRequestJSON{
			sessionRequest(1, "req-1", opExport, outcomeSuccess, at.Add(time.Second), 3, true),
			sessionRequest(1, "req-2", opAccount, outcomeSuccess, at.Add(2*time.Second), 0, true),
		},
	}
	status, body := h.do("POST", "/v1/sessions", testReceiptToken, batch)
	if status != http.StatusOK || !strings.Contains(string(body), `"accepted":3`) || !strings.Contains(string(body), `"duplicates":0`) {
		t.Fatalf("first post = %d %s", status, body)
	}
	status, body = h.do("POST", "/v1/sessions", testReceiptToken, batch)
	if status != http.StatusOK || !strings.Contains(string(body), `"accepted":0`) || !strings.Contains(string(body), `"duplicates":3`) {
		t.Errorf("repeated post = %d %s", status, body)
	}
	// Another sign-in request that names a stored session ref is a duplicate
	// too, so one ref never names two sessions.
	again := started(1, "acct-0003", at)
	again.RequestRef = "signin-other"
	status, body = h.do("POST", "/v1/sessions", testReceiptToken, sessionBatchJSON{Sessions: []sessionStartedJSON{again}})
	if status != http.StatusOK || !strings.Contains(string(body), `"duplicates":1`) {
		t.Errorf("a second session with the same ref = %d %s", status, body)
	}
	var sessions, requests, records, listed int
	if err := h.svc.store.read.QueryRow(`SELECT (SELECT COUNT(*) FROM sessions), (SELECT COUNT(*) FROM session_requests),
		(SELECT COUNT(*) FROM session_request_records), (SELECT SUM(records_listed) FROM session_requests)`).
		Scan(&sessions, &requests, &records, &listed); err != nil {
		t.Fatal(err)
	}
	if sessions != 1 || requests != 2 || records != 3 || listed != 2 {
		t.Errorf("stored %d sessions, %d requests, %d records, %d listed; want 1, 2, 3, 2", sessions, requests, records, listed)
	}

	if status, _ := h.do("POST", "/v1/sessions", "", batch); status != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", status)
	}
	if status, body := h.do("POST", "/v1/sessions", testDetectorToken, batch); status != http.StatusForbidden || !strings.Contains(string(body), "wrong_caller") {
		t.Errorf("the detector's token = %d %s, want 403 wrong_caller", status, body)
	}

	bad := func(edit func(*sessionBatchJSON)) sessionBatchJSON {
		b := sessionBatchJSON{
			Sessions: []sessionStartedJSON{started(7, "acct-0007", at)},
			Requests: []sessionRequestJSON{sessionRequest(7, "req-7", opAccount, outcomeSuccess, at, 0, true)},
		}
		edit(&b)
		return b
	}
	for _, tt := range []struct {
		name  string
		batch any
		want  int
		code  string
	}{
		{"empty", sessionBatchJSON{}, 422, codeInvalidRecord},
		{"token-like session ref", bad(func(b *sessionBatchJSON) { b.Sessions[0].SessionRef = "Zm9vYmFyYmF6cXV4cXV1eA" }), 422, codeInvalidRecord},
		{"upper-case session ref", bad(func(b *sessionBatchJSON) { b.Requests[0].SessionRef = "sess-00000000000000AB" }), 422, codeInvalidRecord},
		{"short session ref", bad(func(b *sessionBatchJSON) { b.Sessions[0].SessionRef = "sess-0123" }), 422, codeInvalidRecord},
		{"no account", bad(func(b *sessionBatchJSON) { b.Sessions[0].AccountRef = "" }), 422, codeInvalidRecord},
		{"long region", bad(func(b *sessionBatchJSON) { b.Sessions[0].RegionRef = strings.Repeat("r", maxFieldBytes+1) }), 422, codeInvalidRecord},
		{"future start", bad(func(b *sessionBatchJSON) { b.Sessions[0].StartedAt = demoMinute.Add(time.Hour) }), 422, codeInvalidRecord},
		{"no row count", bad(func(b *sessionBatchJSON) { b.Requests[0].RowCount = nil }), 422, codeInvalidRecord},
		{"rows that do not match the refs", bad(func(b *sessionBatchJSON) { one := 1; b.Requests[0].RowCount = &one }), 422, codeInvalidRecord},
		{"no status", bad(func(b *sessionBatchJSON) { b.Requests[0].Status = 0 }), 422, codeInvalidRecord},
		{"no operation", bad(func(b *sessionBatchJSON) { b.Requests[0].Operation = "" }), 422, codeInvalidRecord},
		{"empty record ref", bad(func(b *sessionBatchJSON) {
			b.Requests[0].RecordRefs, b.Requests[0].RowCount = []string{""}, &[]int{1}[0]
		}), 422, codeInvalidRecord},
		{"negative rows without refs", bad(func(b *sessionBatchJSON) { b.Requests[0].RecordRefs, b.Requests[0].RowCount = nil, &[]int{-1}[0] }), 422, codeInvalidRecord},
		{"unknown field", `{"sessions": [], "requests": [], "token": "x"}`, 422, codeInvalidBody},
		{"not JSON", `{"sessions": [`, 400, codeMalformedBody},
		{"too large", `{"sessions": [], "requests": [], "pad": "` + strings.Repeat("x", maxBodyBytes) + `"}`, 413, codeBodyTooLarge},
	} {
		status, body := h.do("POST", "/v1/sessions", testReceiptToken, tt.batch)
		if status != tt.want || !strings.Contains(string(body), `"code":"`+tt.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", tt.name, status, body, tt.want, tt.code)
		}
	}

	many := sessionBatchJSON{}
	for i := range maxReceiptsPerBatch + 1 {
		many.Requests = append(many.Requests, sessionRequest(1, fmt.Sprintf("many-%d", i), opAccount, outcomeSuccess, at, 0, true))
	}
	if status, body := h.do("POST", "/v1/sessions", testReceiptToken, many); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a batch over the limit = %d %s, want 413", status, body)
	}
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM session_requests`).Scan(&requests); err != nil || requests != 2 {
		t.Errorf("rejected batches stored requests: %d, %v", requests, err)
	}
	h.flush()
	if n := h.refusalCount("POST /v1/sessions", codeInvalidRecord); n == 0 {
		t.Error("the rejected session records have no refusal summary")
	}
}

// A sign-in signal names no credential and no integration, and it names
// the operation. Every other code still needs a configured credential.
func TestSignInSignal(t *testing.T) {
	h := signInHarness(t)
	if id := h.postSignal(signInCase, signInSignal(demoMinute)); id != "E1" {
		t.Fatalf("sign-in signal = %s, want E1", id)
	}
	for _, tt := range []struct {
		name string
		edit func(*signalJSON)
		code string
	}{
		{"no operation", func(s *signalJSON) { s.Operation = "" }, codeInvalidSignal},
		{"a credential", func(s *signalJSON) { s.CredentialRef = testCredential; s.IntegrationRef = testIntegration }, codeInvalidSignal},
		{"an integration alone", func(s *signalJSON) { s.IntegrationRef = testIntegration }, codeInvalidSignal},
		{"a request", func(s *signalJSON) { s.RequestRef = "req-1" }, codeInvalidSignal},
		{"another code", func(s *signalJSON) { s.Code = "integration_read_surge" }, codeInvalidSignal},
	} {
		sg := signInSignal(demoMinute.Add(-time.Minute))
		tt.edit(&sg)
		status, body := h.do("POST", "/v1/cases/NW-51/signals", testDetectorToken, sg)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"code":"`+tt.code+`"`) {
			t.Errorf("%s: %d %s, want 422 %s", tt.name, status, body, tt.code)
		}
	}
	// A credential case and the sign-in case cannot share an ID.
	if status, body := h.do("POST", "/v1/cases/"+signInCase+"/signals", testDetectorToken, demoSignal(demoMinute.Add(time.Minute))); status != http.StatusConflict {
		t.Errorf("a credential signal for the sign-in case = %d %s, want 409", status, body)
	}
	var credential, integration string
	if err := h.svc.store.read.QueryRow(`SELECT credential_ref, integration_ref FROM cases WHERE case_id = ?`, signInCase).
		Scan(&credential, &integration); err != nil || credential != "" || integration != "" {
		t.Errorf("stored case = %q %q, %v", credential, integration, err)
	}
}

// No existing tool that scopes by the case credential answers for a case
// without one, so none can return the rows of other credentials. The detector's
// request check refuses too, and the link check finds no request to link.
func TestSignInCaseRefusesCredentialTools(t *testing.T) {
	h := accessHarness(t, "")
	receipts, _ := markerReceipts(6, []string{"fly-" + marker + "-iad"}, true)
	h.postReceipts(receipts)
	h.postMarkerAdvisory("1", window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Hour)})
	h.postSignal(signInCase, signInSignal(demoMinute))
	w := minuteWindow(demoMinute)
	token := h.grant(signInCase, w, sessionGrant())

	// Each tool gets valid args, so only the case can refuse it.
	args := map[string]any{
		"get_identity_history": map[string]any{},
		"get_deployment":       map[string]any{"at": w.Start.Add(30 * time.Second)},
		"job_activity":         map[string]any{"job_ref": "W1"},
	}
	for _, tool := range existingTools {
		a, ok := args[tool]
		if !ok {
			a = windowArgs(w)
		}
		res := h.tool(token, signInCase, tool, a)
		want, code := statusDenied, codeCaseWithoutCredential
		if tool == "get_deployment" {
			// It scopes by the case service.
			want, code = statusOK, ""
		}
		if res.Status != want || res.ErrorCode != code {
			t.Errorf("%s: %s %s, want %s %s: %s", tool, res.Status, res.ErrorCode, want, code, res.Raw)
		}
		for _, leak := range []string{marker, testCredential, testIntegration} {
			if strings.Contains(strings.ToLower(string(res.Raw)), strings.ToLower(leak)) {
				t.Errorf("%s: the answer holds %q: %s", tool, leak, res.Raw)
			}
		}
	}
	for _, row := range h.evidenceRows(signInCase) {
		if bytes.Contains(row.Operator, []byte(marker)) || bytes.Contains(row.Operator, []byte(testCredential)) {
			t.Errorf("%s (%s): the operator projection holds another credential's rows: %s", row.EvidenceID, row.Tool, row.Operator)
		}
	}

	status, body := h.do("POST", "/v1/cases/"+signInCase+"/request-check", testDetectorToken,
		requestCheckJSON{WindowStart: w.Start, WindowEnd: w.End, RequestRefs: []string{marker + "-req-0"}})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), codeCaseWithoutCredential) {
		t.Errorf("request check = %d %s, want 422 %s", status, body, codeCaseWithoutCredential)
	}
	status, body = h.do("POST", "/v1/cases/"+signInCase+"/link-check", testDetectorToken, linkCheckJSON{WindowStart: w.Start, WindowEnd: w.End})
	if status != http.StatusOK || !strings.Contains(string(body), codeCaseRequestUnknown) || strings.Contains(string(body), marker) {
		t.Errorf("link check = %d %s, want %s", status, body, codeCaseRequestUnknown)
	}
}

func TestSessionsStarted(t *testing.T) {
	h := signInHarness(t)
	signInStory(h)
	grantWindow := window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Minute)}
	token := h.grant(signInCase, grantWindow, sessionGrant())

	res := h.toolWithOrigin(token, signInCase, toolSessionsStarted, map[string]any{},
		callOrigin{Turn: 1, Initiator: initiatorModel, Need: needRequired, Prompt: "signin.v1"})
	var got sessionsStartedStrict
	res.data(t, &got)
	want := sessionsStartedStrict{
		Windows: []window{minuteWindow(demoMinute)}, Filter: filterAll, Sessions: 3, NewOperationSessions: 1, Listed: 3,
		Entries: []startedSessionEntry{
			{SessionRef: sessionRef(1), AccountRef: "acct-0003", StartedAt: demoMinute.Add(10 * time.Second), EarlierSessions: 4,
				RequestsSoFar: 1, NewOperationSoFar: answerNo},
			{SessionRef: sessionRef(2), AccountRef: "acct-0007", StartedAt: demoMinute.Add(20 * time.Second), EarlierSessions: 2,
				RequestsSoFar: 1, NewOperationSoFar: answerNo},
			{SessionRef: sessionRef(3), AccountRef: "acct-0005", StartedAt: demoMinute.Add(30 * time.Second), EarlierSessions: 1,
				RequestsSoFar: 4, NewOperationSoFar: answerYes},
		},
	}
	if !jsonEqual(t, got, want) || res.Truncated || res.Coverage != coverageComplete || len(res.Gaps) != 0 {
		t.Errorf("sessions_started = %s, want %+v", res.Raw, want)
	}
	for _, private := range []string{"signin-", "fly-iad"} {
		if strings.Contains(string(res.Raw), private) {
			t.Errorf("the strict answer holds %q: %s", private, res.Raw)
		}
	}
	rows := h.evidenceRows(signInCase)
	last := rows[len(rows)-1]
	if last.Tool != toolSessionsStarted || last.Origin == nil || last.Origin.Prompt != "signin.v1" ||
		!bytes.Contains(last.Operator, []byte(`"request_ref":"signin-3"`)) || !bytes.Contains(last.Operator, []byte(`"region_ref":"fly-iad"`)) {
		t.Errorf("evidence row = %s %+v %s", last.Tool, last.Origin, last.Operator)
	}

	// Unknown args are refused; the window is never an argument.
	if res := h.tool(token, signInCase, toolSessionsStarted, windowArgs(window{Start: demoMinute.Add(-time.Hour), End: demoMinute})); res.Status != statusInvalid || res.ErrorCode != codeInvalidArgs {
		t.Errorf("a window argument = %s", res.Raw)
	}
	// A grant that covers only part of the signal window clamps it.
	half := h.grant(signInCase, window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(25 * time.Second)}, sessionGrant(func(c *grant.Claims) { c.JTI = "half" }))
	res = h.tool(half, signInCase, toolSessionsStarted, nil)
	res.data(t, &got)
	if got.Sessions != 2 || !res.hasGap(codeWindowClamped) {
		t.Errorf("clamped sessions_started = %s", res.Raw)
	}
	outside := h.grant(signInCase, window{Start: demoMinute.Add(-time.Hour), End: demoMinute}, sessionGrant(func(c *grant.Claims) { c.JTI = "outside" }))
	if res := h.tool(outside, signInCase, toolSessionsStarted, nil); res.Status != statusDenied || res.ErrorCode != codeWindowOutsideGrant {
		t.Errorf("a grant outside the signal window = %s", res.Raw)
	}
}

func TestSessionsStartedListsTwenty(t *testing.T) {
	h := signInHarness(t)
	var batch sessionBatchJSON
	for i := range 25 {
		batch.Sessions = append(batch.Sessions, started(i+1, fmt.Sprintf("acct-%04d", i%3), demoMinute.Add(time.Duration(i)*time.Second)))
	}
	h.postSessions(batch)
	h.postSignal(signInCase, signInSignal(demoMinute))
	res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionsStarted, nil)
	var got sessionsStartedStrict
	res.data(t, &got)
	if got.Sessions != 25 || got.Listed != maxStrictRefs || len(got.Entries) != maxStrictRefs || !res.Truncated {
		t.Fatalf("sessions_started = %s", res.Raw)
	}
	if e := got.Entries[19]; e.SessionRef != sessionRef(20) || e.EarlierSessions != 6 {
		t.Errorf("the 20th entry = %+v, want session 20 with 6 earlier sessions", e)
	}
}

func TestSessionActivity(t *testing.T) {
	h := signInHarness(t)
	signInStory(h)
	token := h.grant(signInCase, window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Minute)}, sessionGrant())

	res := h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(3)})
	var got sessionActivityStrict
	res.data(t, &got)
	distinct, none := exportRecords, 0
	want := sessionActivityStrict{
		SessionRef: sessionRef(3), AccountRef: "acct-0005", StartedAt: demoMinute.Add(30 * time.Second), Requests: 4,
		Operations: []sessionOperation{
			{OperationRef: "O1", Requests: 1, Success: 1, DistinctRecords: &none, NewForAccount: answerNo, EarlierSessionsUsing: 1},
			{OperationRef: "O2", Requests: 3, Success: 2, Denied: 1, Rows: 2 * exportRecords, DistinctRecords: &distinct,
				NewForAccount: answerYes},
		},
		EarlierSessions:   1,
		EarlierOperations: []earlierSessionOperation{{OperationRef: "O1", Sessions: 1, Requests: 1}},
	}
	if !jsonEqual(t, got, want) || res.Truncated || len(res.Gaps) != 0 {
		t.Errorf("session_activity = %s\nwant %+v", res.Raw, want)
	}
	for _, private := range []string{opExport, opAccount, "/v1/", "rec-", "r3-", "signin-", "fly-iad"} {
		if strings.Contains(string(res.Raw), private) {
			t.Errorf("the strict answer holds %q: %s", private, res.Raw)
		}
	}
	rows := h.evidenceRows(signInCase)
	op := rows[len(rows)-1].Operator
	for _, w := range []string{`"operation":"` + opExport + `"`, `"operation_ref":"O2"`, `"sign_in_request_ref":"signin-3"`, `"distinct_records":847`} {
		if !bytes.Contains(op, []byte(w)) {
			t.Errorf("the operator projection lacks %s: %s", w, op)
		}
	}

	// Another session of the minute, with its account's earlier sessions.
	res = h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(2)})
	res.data(t, &got)
	want = sessionActivityStrict{
		SessionRef: sessionRef(2), AccountRef: "acct-0007", StartedAt: demoMinute.Add(20 * time.Second), Requests: 1,
		Operations: []sessionOperation{{OperationRef: "O1", Requests: 1, Success: 1, DistinctRecords: &none,
			NewForAccount: answerNo, EarlierSessionsUsing: 2}},
		EarlierSessions:   2,
		EarlierOperations: []earlierSessionOperation{{OperationRef: "O1", Sessions: 2, Requests: 4}},
	}
	if !jsonEqual(t, got, want) {
		t.Errorf("session_activity of session 2 = %s\nwant %+v", res.Raw, want)
	}

	for _, tt := range []struct {
		name   string
		args   any
		status string
		code   string
	}{
		{"a session before the window", map[string]any{"session_ref": sessionRef(9)}, statusDenied, codeSessionNotInWindow},
		{"a session after the window", map[string]any{"session_ref": sessionRef(10)}, statusDenied, codeSessionNotInWindow},
		{"an earlier session", map[string]any{"session_ref": sessionRef(101)}, statusDenied, codeSessionNotInWindow},
		{"an unknown session", map[string]any{"session_ref": sessionRef(77)}, statusDenied, codeSessionNotInWindow},
		{"no session ref", map[string]any{}, statusInvalid, codeInvalidArgs},
		{"a ref of another form", map[string]any{"session_ref": "acct-0005"}, statusInvalid, codeInvalidArgs},
		{"an extra argument", map[string]any{"session_ref": sessionRef(3), "window_start": demoMinute}, statusInvalid, codeInvalidArgs},
	} {
		if res := h.tool(token, signInCase, toolSessionActivity, tt.args); res.Status != tt.status || res.ErrorCode != tt.code {
			t.Errorf("%s: %s", tt.name, res.Raw)
		}
	}
}

// A request that did not list its records leaves the distinct count of its
// operation unknown, and the answer says so.
func TestSessionActivityWithoutRecordRefs(t *testing.T) {
	h := signInHarness(t)
	at := demoMinute.Add(10 * time.Second)
	h.postSessions(sessionBatchJSON{
		Sessions: []sessionStartedJSON{started(1, "acct-0007", at)},
		Requests: []sessionRequestJSON{
			sessionRequest(1, "q1", opExport, outcomeSuccess, at.Add(time.Second), 5, true),
			sessionRequest(1, "q2", opExport, outcomeSuccess, at.Add(2*time.Second), 5, false),
			sessionRequest(1, "q3", opAccount, outcomeSuccess, at.Add(3*time.Second), 0, true),
			sessionRequest(1, "q4", opAccount, "throttled", at.Add(4*time.Second), 0, true),
		},
	})
	h.postSignal(signInCase, signInSignal(demoMinute))
	res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(1)})
	var got sessionActivityStrict
	res.data(t, &got)
	if len(got.Operations) != 2 || !res.hasGap(codeSessionRecordsMissing) || got.EarlierSessions != 0 || len(got.EarlierOperations) != 0 {
		t.Fatalf("session_activity = %s", res.Raw)
	}
	if export := got.Operations[0]; export.Rows != 10 || export.DistinctRecords != nil || export.Success != 2 {
		t.Errorf("export group = %+v, want 10 rows and an unknown distinct count", export)
	}
	if account := got.Operations[1]; account.DistinctRecords == nil || *account.DistinctRecords != 0 || account.Other != 1 || account.Success != 1 {
		t.Errorf("account group = %+v", account)
	}
}

// Only a case about failed sign-ins may use the session tools.
func TestSessionToolsNeedASignInCase(t *testing.T) {
	h := signInHarness(t)
	signInStory(h)
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute), sessionGrant())
	for tool, args := range map[string]any{toolSessionsStarted: nil, toolSessionActivity: map[string]any{"session_ref": sessionRef(3)}} {
		if res := h.tool(token, "NW-42", tool, args); res.Status != statusDenied || res.ErrorCode != codeCaseNotSignIn {
			t.Errorf("%s for a credential case = %s", tool, res.Raw)
		}
	}
	// A grant without the tools refuses them before the case check.
	plain := h.grant(signInCase, minuteWindow(demoMinute))
	if res := h.tool(plain, signInCase, toolSessionsStarted, nil); res.ErrorCode != codeToolNotGranted {
		t.Errorf("sessions_started without the tool in the grant = %s", res.Raw)
	}
}

// The session tools' strict answers carry no operation, request ref,
// region or record ref, even when the application put a marker in each.
func TestSessionToolsDoNotLeak(t *testing.T) {
	h := signInHarness(t)
	at := demoMinute.Add(10 * time.Second)
	sess := started(1, "acct-0007", at)
	sess.RequestRef, sess.RegionRef = marker+"-signin", "fly-"+marker
	earlier := started(2, "acct-0007", at.Add(-time.Hour))
	earlier.RegionRef = "fly-" + marker
	q := sessionRequest(1, marker+"-req", "GET /v1/"+marker+"/export", outcomeSuccess, at, 2, false)
	q.RecordRefs = []string{marker + "-rec-1", marker + "-rec-2"}
	h.postSessions(sessionBatchJSON{
		Sessions: []sessionStartedJSON{sess, earlier},
		Requests: []sessionRequestJSON{q, sessionRequest(2, marker+"-old", "GET /v1/"+marker+"/account", outcomeSuccess, at.Add(-time.Hour), 0, true)},
	})
	h.postSignal(signInCase, signInSignal(demoMinute))
	token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())
	for _, c := range []struct {
		tool string
		args any
	}{
		{toolSessionsStarted, nil},
		{toolSessionActivity, map[string]any{"session_ref": sessionRef(1)}},
		{toolSessionActivity, map[string]any{"session_ref": marker}},
	} {
		res := h.tool(token, signInCase, c.tool, c.args)
		assertNoMarkers(t, c.tool+" response", res.Raw)
	}
	status, body := h.do("GET", "/v1/cases/"+signInCase+"/evidence", testDetectorToken, nil)
	if status != http.StatusOK {
		t.Fatalf("operator list = %d", status)
	}
	for _, want := range []string{marker + "-signin", "fly-" + marker, "GET /v1/" + marker + "/export", "GET /v1/" + marker + "/account"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("operator projection lacks %q", want)
		}
	}
}

// jsonEqual compares the JSON forms of got and want.
func jsonEqual(t *testing.T, got, want any) bool {
	t.Helper()
	g, err1 := json.Marshal(got)
	w, err2 := json.Marshal(want)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return bytes.Equal(g, w)
}
