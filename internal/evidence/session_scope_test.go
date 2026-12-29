package evidence

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	bookingsReceiptToken = "bookings-receipt-token-0123456789"
	plainReceiptToken    = "plain-receipt-token-0123456789"
)

// twoSessionSources adds the session source of a second application,
// bound to the bookings service, and a receipt source without sessions.
func twoSessionSources(c *Config) {
	c.ReceiptSources = append(c.ReceiptSources,
		ReceiptSource{Name: "bookings-app", TokenEnv: "BOOKINGS_TOKEN", Token: bookingsReceiptToken,
			Sessions: &SessionScope{Service: "bookings", Environment: "demo"}},
		ReceiptSource{Name: "plain-collector", TokenEnv: "PLAIN_TOKEN", Token: plainReceiptToken})
}

func (h *harness) postSessionsAs(token string, batch sessionBatchJSON) {
	h.t.Helper()
	if status, body := h.do("POST", "/v1/sessions", token, batch); status != http.StatusOK {
		h.t.Fatalf("post sessions = %d %s", status, body)
	}
}

func signalFor(service string, minute time.Time) signalJSON {
	sg := signInSignal(minute)
	sg.Service = service
	return sg
}

func TestSessionIngestNeedsABoundSource(t *testing.T) {
	h := signInHarness(t, twoSessionSources)
	at := demoMinute.Add(10 * time.Second)
	batch := sessionBatchJSON{Sessions: []sessionStartedJSON{started(1, "acct-0007", at)}}
	status, body := h.do("POST", "/v1/sessions", plainReceiptToken, batch)
	if status != http.StatusForbidden || !strings.Contains(string(body), `"code":"`+codeSessionsNotAuthorized+`"`) {
		t.Fatalf("a source without sessions = %d %s, want 403 %s", status, body, codeSessionsNotAuthorized)
	}
	from, through := at.Add(-time.Hour), at
	status, _ = h.do("POST", "/v1/sessions", plainReceiptToken, sessionBatchJSON{DeliveredFrom: &from, DeliveredThrough: &through})
	if status != http.StatusForbidden {
		t.Errorf("a heartbeat of a source without sessions = %d, want 403", status)
	}
	var sessions, marks int
	if err := h.svc.store.read.QueryRow(`SELECT (SELECT COUNT(*) FROM sessions), (SELECT COUNT(*) FROM session_deliveries)`).
		Scan(&sessions, &marks); err != nil || sessions != 0 || marks != 0 {
		t.Errorf("stored %d sessions and %d marks, %v; want none", sessions, marks, err)
	}
	h.flush()
	if n := h.refusalCount("POST /v1/sessions", codeSessionsNotAuthorized); n != 2 {
		t.Errorf("refusal summary counts %d, want 2", n)
	}
	h.postSessionsAs(bookingsReceiptToken, batch)
}

// A heartbeat carries a delivery mark and no records. It extends the run
// that it names and writes no audit row.
func TestSessionHeartbeat(t *testing.T) {
	h := signInHarness(t)
	from := demoMinute.Add(-time.Hour)
	ptr := func(t time.Time) *time.Time { return &t }
	for _, tt := range []struct {
		name          string
		from, through *time.Time
	}{
		{"from alone", ptr(from), nil},
		{"through alone", nil, ptr(demoMinute)},
		{"through before from", ptr(demoMinute), ptr(from)},
		{"zero from", ptr(time.Time{}), ptr(demoMinute)},
		{"through in the future", ptr(from), ptr(h.clock.Now().Add(time.Hour))},
	} {
		status, body := h.do("POST", "/v1/sessions", testReceiptToken, sessionBatchJSON{DeliveredFrom: tt.from, DeliveredThrough: tt.through})
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), codeInvalidRecord) {
			t.Errorf("%s: %d %s, want 422", tt.name, status, body)
		}
	}

	audits := func() int {
		var n int
		if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, actionIngestSessions).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	status, body := h.do("POST", "/v1/sessions", testReceiptToken, sessionBatchJSON{DeliveredFrom: ptr(from), DeliveredThrough: ptr(demoMinute.Add(20 * time.Second))})
	if status != http.StatusOK || string(bytes.TrimSpace(body)) != `{"accepted":0,"duplicates":0}` {
		t.Fatalf("heartbeat = %d %s", status, body)
	}
	h.markDelivered(from, demoMinute.Add(2*time.Minute))
	// A late batch with an older mark of the same run does not shrink it.
	h.markDelivered(from, demoMinute.Add(30*time.Second))
	var through string
	if err := h.svc.store.read.QueryRow(`SELECT delivered_through FROM session_deliveries WHERE source = 'demo-app' AND delivered_from = ?`,
		dbTime(from)).Scan(&through); err != nil || through != dbTime(demoMinute.Add(2*time.Minute)) {
		t.Errorf("stored run ends at %s, %v; want %s", through, err, dbTime(demoMinute.Add(2*time.Minute)))
	}
	if n := audits(); n != 0 {
		t.Errorf("heartbeats wrote %d audit rows, want 0", n)
	}
	h.postSessions(sessionBatchJSON{Sessions: []sessionStartedJSON{started(1, "acct-0007", demoMinute)},
		DeliveredFrom: ptr(from), DeliveredThrough: ptr(demoMinute.Add(3 * time.Minute))})
	if n := audits(); n != 1 {
		t.Errorf("a batch with records wrote %d audit rows, want 1", n)
	}
}

// Two applications send sessions for the same minute, with the same
// account refs. Each sign-in case reads only the sessions of the source
// bound to its service, in both tools and in the earlier sessions of an
// account. A case of a service without a session source gets
// session_source_not_bound and no rows.
func TestSessionToolsReadOnlyTheBoundSource(t *testing.T) {
	h := signInHarness(t, twoSessionSources)
	from, through := demoMinute.Add(-3*time.Hour), h.clock.Now()
	load := func(token string, first int) {
		var batch sessionBatchJSON
		for i := range 3 {
			n := first + i
			at := demoMinute.Add(-time.Duration(3-i) * time.Hour)
			batch.Sessions = append(batch.Sessions, started(n, "acct-0007", at))
			batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("q-%d", n), opAccount, outcomeSuccess, at.Add(time.Second), 0, true))
		}
		n := first + 10
		batch.Sessions = append(batch.Sessions, started(n, "acct-0007", demoMinute.Add(time.Duration(first)*time.Second)))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("q-%d", n), opExport, outcomeSuccess,
			demoMinute.Add(time.Duration(first+1)*time.Second), 5, true))
		batch.DeliveredFrom, batch.DeliveredThrough = &from, &through
		h.postSessionsAs(token, batch)
	}
	// The analytics app's earlier sessions are 1 to 3 and its session in
	// the minute is 11; the bookings app's are 21 to 23 and 31. The
	// bookings app has two more earlier sessions of the account.
	load(testReceiptToken, 1)
	load(bookingsReceiptToken, 21)
	more := demoMinute.Add(-30 * time.Minute)
	h.postSessionsAs(bookingsReceiptToken, sessionBatchJSON{Sessions: []sessionStartedJSON{
		started(24, "acct-0007", more), started(25, "acct-0007", more.Add(time.Minute))}})

	cases := map[string]string{"analytics": "NW-50", "bookings": "NW-60", "reports": "NW-70"}
	for service, id := range cases {
		h.postSignal(id, signalFor(service, demoMinute))
	}
	token := func(id string) string { return h.grant(id, minuteWindow(demoMinute), sessionGrant()) }

	for _, tt := range []struct {
		service, own, other string
		earlier             int
		source              string
	}{
		{"analytics", sessionRef(11), sessionRef(31), 3, "demo-app"},
		{"bookings", sessionRef(31), sessionRef(11), 5, "bookings-app"},
	} {
		id := cases[tt.service]
		tok := token(id)
		res := h.tool(tok, id, toolSessionsStarted, nil)
		var got sessionsStartedStrict
		res.data(t, &got)
		if got.Sessions != 1 || len(got.Entries) != 1 || got.Entries[0].SessionRef != tt.own || got.Entries[0].EarlierSessions != tt.earlier ||
			res.Coverage != coverageComplete || len(res.Gaps) != 0 {
			t.Errorf("%s: sessions_started = %s", tt.service, res.Raw)
		}
		if strings.Contains(string(res.Raw), tt.other) {
			t.Errorf("%s: sessions_started names the other source's session: %s", tt.service, res.Raw)
		}

		res = h.tool(tok, id, toolSessionActivity, map[string]any{"session_ref": tt.own})
		var act sessionActivityStrict
		res.data(t, &act)
		if act.SessionRef != tt.own || act.EarlierSessions != tt.earlier || len(act.EarlierOperations) != 1 ||
			act.EarlierOperations[0].Sessions != 3 || res.Coverage != coverageComplete {
			t.Errorf("%s: session_activity = %s", tt.service, res.Raw)
		}
		rows := h.evidenceRows(id)
		op := rows[len(rows)-1].Operator
		want := fmt.Sprintf(`"session_source":{"name":%q,"service":%q,"environment":"demo"}`, tt.source, tt.service)
		if !bytes.Contains(op, []byte(want)) {
			t.Errorf("%s: the operator projection lacks %s: %s", tt.service, want, op)
		}
		if res := h.tool(tok, id, toolSessionActivity, map[string]any{"session_ref": tt.other}); res.Status != statusDenied ||
			res.ErrorCode != codeSessionNotInWindow {
			t.Errorf("%s: session_activity of the other source's session = %s", tt.service, res.Raw)
		}
	}

	id := cases["reports"]
	tok := token(id)
	for tool, args := range map[string]any{toolSessionsStarted: nil, toolSessionActivity: map[string]any{"session_ref": sessionRef(11)}} {
		res := h.tool(tok, id, tool, args)
		if res.Status != statusMissing || res.ErrorCode != codeSessionSourceNotBound || !res.hasGap(codeSessionSourceNotBound) ||
			res.Coverage != coverageNone {
			t.Errorf("%s for an unbound service = %s", tool, res.Raw)
		}
		if strings.Contains(string(res.Raw), "sess-") || strings.Contains(string(res.Raw), "acct-") {
			t.Errorf("%s for an unbound service names a session: %s", tool, res.Raw)
		}
	}
	for _, row := range h.evidenceRows(id) {
		if bytes.Contains(row.Operator, []byte("sess-")) {
			t.Errorf("%s (%s): the operator projection names a session: %s", row.EvidenceID, row.Tool, row.Operator)
		}
	}
}

// sessions_started reports complete coverage only when one delivery run
// covers the signal window. Without it, zero sessions is not a quiet
// minute: the answer says why the count may be short.
func TestSessionsStartedCoverage(t *testing.T) {
	type run struct{ from, through time.Duration }
	long := -time.Hour
	now := 5 * time.Minute
	for _, tt := range []struct {
		name     string
		runs     []run
		coverage string
		gap      string
	}{
		{"no mark", nil, coverageNone, codeSessionSourceSilent},
		{"the last mark before the window", []run{{long, -10 * time.Second}}, coverageNone, codeSessionSourceSilent},
		{"behind", []run{{long, 20 * time.Second}}, coveragePartial, codeSessionRecordsBehind},
		{"a restart inside the window", []run{{long, 20 * time.Second}, {40 * time.Second, now}}, coveragePartial, codeSessionDeliveryInterrupted},
		{"a restart after the window", []run{{long, -10 * time.Second}, {2 * time.Minute, now}}, coverageNone, codeSessionDeliveryInterrupted},
		{"one run over the window", []run{{long, 20 * time.Second}, {long, now}}, coverageComplete, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := signInHarness(t)
			h.postSessions(sessionBatchJSON{Sessions: []sessionStartedJSON{started(1, "acct-0007", demoMinute.Add(10*time.Second))}})
			for _, r := range tt.runs {
				h.markDelivered(demoMinute.Add(r.from), demoMinute.Add(r.through))
			}
			h.postSignal(signInCase, signInSignal(demoMinute))
			res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionsStarted, nil)
			var got sessionsStartedStrict
			res.data(t, &got)
			if got.Sessions != 1 || res.Coverage != tt.coverage || (tt.gap == "" && len(res.Gaps) != 0) || (tt.gap != "" && !res.hasGap(tt.gap)) {
				t.Errorf("sessions_started = %s, want %s %s", res.Raw, tt.coverage, tt.gap)
			}
		})
	}
}

// A sign-in surge during which the app delivered nothing: zero sessions,
// no coverage, and a gap that says the source is silent.
func TestSessionsStartedWithoutDelivery(t *testing.T) {
	h := signInHarness(t)
	h.postSignal(signInCase, signInSignal(demoMinute))
	res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionsStarted, nil)
	var got sessionsStartedStrict
	res.data(t, &got)
	if res.Status != statusOK || got.Sessions != 0 || res.Coverage != coverageNone || !res.hasGap(codeSessionSourceSilent) {
		t.Errorf("sessions_started = %s", res.Raw)
	}
	rows := h.evidenceRows(signInCase)
	if op := rows[len(rows)-1].Operator; !bytes.Contains(op, []byte(`"delivered_through":null`)) {
		t.Errorf("operator projection = %s, want no delivery mark", op)
	}
}

// session_activity counts a session's requests up to now, so its coverage
// needs a run from the session's start that is less than two minutes old.
func TestSessionActivityCoverage(t *testing.T) {
	for _, tt := range []struct {
		name     string
		through  time.Duration
		coverage string
		gap      string
	}{
		{"a current mark", 4 * time.Minute, coverageComplete, ""},
		{"a mark after the window but old", 2 * time.Minute, coveragePartial, codeSessionRecordsBehind},
		{"a mark inside the window", 40 * time.Second, coveragePartial, codeSessionRecordsBehind},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := signInHarness(t)
			at := demoMinute.Add(10 * time.Second)
			h.postSessions(sessionBatchJSON{Sessions: []sessionStartedJSON{started(1, "acct-0007", at)},
				Requests: []sessionRequestJSON{sessionRequest(1, "q1", opAccount, outcomeSuccess, at.Add(time.Second), 0, true)}})
			h.markDelivered(demoMinute.Add(-time.Hour), demoMinute.Add(tt.through))
			h.postSignal(signInCase, signInSignal(demoMinute))
			res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionActivity,
				map[string]any{"session_ref": sessionRef(1)})
			if res.Status != statusOK || res.Coverage != tt.coverage || (tt.gap == "" && len(res.Gaps) != 0) || (tt.gap != "" && !res.hasGap(tt.gap)) {
				t.Errorf("session_activity = %s, want %s %s", res.Raw, tt.coverage, tt.gap)
			}
		})
	}
}
