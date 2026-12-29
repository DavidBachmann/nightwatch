package evidence

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// markEnded posts the last batch of a planned stop of the demo app: it has
// sent every session record from from through through, and it took no
// request after through.
func (h *harness) markEnded(from, through time.Time) {
	h.t.Helper()
	h.postSessions(sessionBatchJSON{DeliveredFrom: &from, DeliveredThrough: &through, CleanEnd: true})
}

// storedRuns reads the delivery runs of the demo app as the session tools
// read them.
func (h *harness) storedRuns() []deliveryRun {
	h.t.Helper()
	var runs []deliveryRun
	err := h.svc.store.inRead(context.Background(), func(tx *sql.Tx) error {
		var err error
		runs, err = deliveryRuns(context.Background(), tx, "demo-app")
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return runs
}

func sameRuns(a, b []deliveryRun) bool {
	return slices.EqualFunc(a, b, func(x, y deliveryRun) bool {
		return x.from.Equal(y.from) && x.through.Equal(y.through) && x.cleanEnd == y.cleanEnd
	})
}

// The source restarted after the familiar account's earlier sessions, as in
// TestNewOperationWithIncompleteHistory. Only a clean end, with the next run
// starting at most maxJoinGap later, joins the two runs, so session 1's
// export is new for the account. Every other way the first run ends leaves
// it unknown.
func TestCleanRestartKeepsTheAccountHistory(t *testing.T) {
	m := func(minutes int) time.Time { return demoMinute.Add(time.Duration(minutes) * time.Minute) }
	for _, tt := range []struct {
		name   string
		load   func(h *harness)
		answer string
	}{
		{"a clean restart", func(h *harness) {
			h.markEnded(m(-180), m(-65))
			h.markDelivered(m(-60), h.clock.Now())
		}, answerYes},
		{"a new run at the bound", func(h *harness) {
			h.markEnded(m(-180), m(-70))
			h.markDelivered(m(-70).Add(maxJoinGap), h.clock.Now())
		}, answerYes},
		{"a crash", func(h *harness) {
			h.markDelivered(m(-180), m(-65))
			h.markDelivered(m(-60), h.clock.Now())
		}, answerUnknown},
		{"a new run after the bound", func(h *harness) {
			h.markEnded(m(-180), m(-71))
			h.markDelivered(m(-71).Add(maxJoinGap+time.Second), h.clock.Now())
		}, answerUnknown},
		{"a later mark of the ended run", func(h *harness) {
			h.markEnded(m(-180), m(-65))
			h.markDelivered(m(-180), m(-64))
			h.markDelivered(m(-60), h.clock.Now())
		}, answerUnknown},
		{"a new run that starts before the clean end", func(h *harness) {
			h.markEnded(m(-180), m(-65))
			h.markDelivered(m(-66), h.clock.Now())
		}, answerUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := signInHarness(t)
			newOperationStory(h)
			tt.load(h)
			token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())
			unknown := tt.answer == answerUnknown

			res := h.tool(token, signInCase, toolSessionsStarted, nil)
			var got sessionsStartedStrict
			res.data(t, &got)
			wantNew, wantUnknown := 1, 0
			if unknown {
				wantNew, wantUnknown = 0, 1
			}
			if got.Entries[0].NewOperationSoFar != tt.answer || got.NewOperationSessions != wantNew ||
				got.NewOperationUnknownSessions != wantUnknown || res.Coverage != coverageComplete ||
				res.hasGap(codeNewOperationUnknown) != unknown {
				t.Errorf("sessions_started = %s, want session 1 %s", res.Raw, tt.answer)
			}

			res = h.tool(token, signInCase, toolSessionActivity, map[string]any{"session_ref": sessionRef(1)})
			rows := h.evidenceRows(signInCase)
			export := operationsByName(t, rows[len(rows)-1].Operator)[opExport]
			if export.NewForAccount != tt.answer || res.Coverage != coverageComplete || res.hasGap(codeNewOperationUnknown) != unknown {
				t.Errorf("session_activity = %s, export new_for_account %q; want %s", res.Raw, export.NewForAccount, tt.answer)
			}
		})
	}
}

// The source restarts inside the signal window, after session 1's last
// request and before session 2 starts. After a clean end, the window has
// complete coverage and the answers of a complete history. After a crash,
// the window has a gap.
func TestCleanRestartInsideTheWindow(t *testing.T) {
	for _, tt := range []struct {
		name     string
		mark     func(h *harness, from, through time.Time)
		coverage string
		gaps     []string
		answers  []string
	}{
		{"a clean restart", (*harness).markEnded, coverageComplete, nil, []string{answerYes, answerNo, answerNo}},
		{"a crash", (*harness).markDelivered, coveragePartial,
			[]string{codeSessionDeliveryInterrupted, codeNewOperationUnknown}, []string{answerUnknown, answerNo, answerNo}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := signInHarness(t)
			newOperationStory(h)
			tt.mark(h, demoMinute.Add(-3*time.Hour), demoMinute.Add(15*time.Second))
			h.markDelivered(demoMinute.Add(18*time.Second), h.clock.Now())

			res := h.tool(h.grant(signInCase, minuteWindow(demoMinute), sessionGrant()), signInCase, toolSessionsStarted, nil)
			var got sessionsStartedStrict
			res.data(t, &got)
			var codes []string
			for _, g := range res.Gaps {
				codes = append(codes, g.Code)
			}
			if res.Coverage != tt.coverage || !slices.Equal(codes, tt.gaps) || len(got.Entries) != len(tt.answers) {
				t.Fatalf("sessions_started = %s, want %s with gaps %v", res.Raw, tt.coverage, tt.gaps)
			}
			for i, want := range tt.answers {
				if got.Entries[i].NewOperationSoFar != want {
					t.Errorf("entry %d = %+v, want %s", i, got.Entries[i], want)
				}
			}
		})
	}
}

// clean_end needs a delivery mark and must be a boolean. The stored clean
// end is the delivered_through of the batch that said so. A late batch with
// an older mark keeps it, and a later mark of the same run cancels it.
func TestCleanEndIngest(t *testing.T) {
	h := signInHarness(t)
	from, end := demoMinute.Add(-time.Hour), demoMinute.Add(2*time.Minute)
	for _, tt := range []struct {
		name string
		body any
	}{
		{"without a mark", map[string]any{"clean_end": true}},
		{"with records and without a mark", map[string]any{"clean_end": true,
			"sessions": []sessionStartedJSON{started(1, "acct-0007", demoMinute)}}},
		{"not a boolean", map[string]any{"clean_end": "yes", "delivered_from": from, "delivered_through": end}},
	} {
		status, body := h.do("POST", "/v1/sessions", testReceiptToken, tt.body)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s, want 422", tt.name, status, body)
		}
	}
	if runs := h.storedRuns(); len(runs) != 0 {
		t.Fatalf("refused batches stored runs %+v", runs)
	}

	status, body := h.do("POST", "/v1/sessions", testReceiptToken,
		sessionBatchJSON{DeliveredFrom: &from, DeliveredThrough: &end, CleanEnd: true})
	if status != http.StatusOK || string(bytes.TrimSpace(body)) != `{"accepted":0,"duplicates":0}` {
		t.Fatalf("clean end = %d %s", status, body)
	}
	var stored string
	if err := h.svc.store.read.QueryRow(`SELECT clean_end FROM session_deliveries WHERE source = 'demo-app'`).Scan(&stored); err != nil ||
		stored != dbTime(end) {
		t.Errorf("stored clean end %q, %v; want %s", stored, err, dbTime(end))
	}
	for _, step := range []struct {
		name    string
		through time.Time
		clean   bool
		want    deliveryRun
	}{
		{"a late batch with an older mark", end.Add(-30 * time.Second), false, deliveryRun{from: from, through: end, cleanEnd: true}},
		{"a later mark of the run", end.Add(30 * time.Second), false, deliveryRun{from: from, through: end.Add(30 * time.Second)}},
		{"a second clean end", end.Add(time.Minute), true, deliveryRun{from: from, through: end.Add(time.Minute), cleanEnd: true}},
	} {
		if step.clean {
			h.markEnded(from, step.through)
		} else {
			h.markDelivered(from, step.through)
		}
		if got := h.storedRuns(); !sameRuns(got, []deliveryRun{step.want}) {
			t.Errorf("after %s: runs %+v, want %+v", step.name, got, step.want)
		}
	}
}

func TestJoinRuns(t *testing.T) {
	at := func(m int) time.Time { return demoMinute.Add(time.Duration(m) * time.Minute) }
	ended := func(from, through int) deliveryRun {
		return deliveryRun{from: at(from), through: at(through), cleanEnd: true}
	}
	open := func(from, through int) deliveryRun { return deliveryRun{from: at(from), through: at(through)} }
	late := deliveryRun{from: at(-30).Add(time.Nanosecond), through: at(0)}
	for _, tt := range []struct {
		name       string
		runs, want []deliveryRun
	}{
		{"two clean restarts", []deliveryRun{ended(-60, -40), ended(-38, -20), open(-15, 0)}, []deliveryRun{open(-60, 0)}},
		{"a crash", []deliveryRun{open(-60, -40), open(-38, 0)}, []deliveryRun{open(-60, -40), open(-38, 0)}},
		{"a new run at the bound", []deliveryRun{ended(-60, -40), open(-30, 0)}, []deliveryRun{open(-60, 0)}},
		{"a new run past the bound", []deliveryRun{ended(-60, -40), late}, []deliveryRun{ended(-60, -40), late}},
		{"a new run at the clean end", []deliveryRun{ended(-60, -40), open(-40, 0)}, []deliveryRun{open(-60, 0)}},
		{"a new run before the clean end", []deliveryRun{ended(-60, -40), open(-41, 0)}, []deliveryRun{ended(-60, -40), open(-41, 0)}},
		{"a clean restart after a crash", []deliveryRun{open(-90, -70), ended(-60, -40), open(-35, 0)},
			[]deliveryRun{open(-90, -70), open(-60, 0)}},
		{"a last run that ended cleanly", []deliveryRun{ended(-60, -40), ended(-38, -20)}, []deliveryRun{ended(-60, -20)}},
		{"no runs", nil, nil},
	} {
		if got := joinRuns(tt.runs); !sameRuns(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

// A clean restart within maxJoinGap does not interrupt the source: the
// newest run starts where the first run did. A restart without a clean end
// does interrupt it.
func TestSessionSourceHealthAfterACleanRestart(t *testing.T) {
	h := signInHarness(t)
	now := h.clock.Now()
	first, second, third := now.Add(-time.Hour), now.Add(-8*time.Minute), now.Add(-30*time.Second)
	h.markEnded(first, now.Add(-10*time.Minute))
	h.markDelivered(second, now.Add(-time.Minute))
	got, _ := h.sessionSourceHealth(sessionSourcePath)
	if got.Delivery != deliveryCurrent || got.RunFrom == nil || !got.RunFrom.Equal(first) || got.InterruptedAt != nil ||
		got.DeliveredThrough == nil || !got.DeliveredThrough.Equal(now.Add(-time.Minute)) {
		t.Errorf("after a clean restart = %+v, want one run from %s", got, first)
	}
	h.markDelivered(third, now)
	got, _ = h.sessionSourceHealth(sessionSourcePath)
	if got.RunFrom == nil || !got.RunFrom.Equal(third) || got.InterruptedAt == nil || !got.InterruptedAt.Equal(third) ||
		!got.DeliveredThrough.Equal(now) {
		t.Errorf("after a crash = %+v, want interrupted at %s", got, third)
	}
}

// new_or_unknown lists the sessions whose new_operation_so_far is yes or
// unknown, in order of start, at most 20. Every filter counts the unknown
// sessions of the whole window. The source crashed between the early
// sessions and the window, so an operation that no stored earlier session
// used is unknown for an account whose first session came before the crash.
//   - Session 1 exports for an account whose first session came after the
//     crash: yes.
//   - Session 2 reads the account, as its earlier session did: no.
//   - Sessions 3 to 24 each export for an account whose first session came
//     before the crash: unknown.
func TestSessionsStartedNewOrUnknownFilter(t *testing.T) {
	h := signInHarness(t)
	var batch sessionBatchJSON
	early := func(n int, account string, at time.Time) {
		batch.Sessions = append(batch.Sessions, started(n, account, at))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("early-%d", n), opAccount, outcomeSuccess, at.Add(time.Second), 0, true))
	}
	inWindow := func(n int, account, op string) {
		at := demoMinute.Add(time.Duration(n) * time.Second)
		batch.Sessions = append(batch.Sessions, started(n, account, at))
		batch.Requests = append(batch.Requests, sessionRequest(n, fmt.Sprintf("q-%d", n), op, outcomeSuccess, at.Add(time.Second), 3, true))
	}
	early(100, "acct-2000", demoMinute.Add(-50*time.Minute))
	inWindow(1, "acct-2000", opExport)
	early(101, "acct-3000", demoMinute.Add(-2*time.Hour))
	inWindow(2, "acct-3000", opAccount)
	const unknowns = 22
	for i := range unknowns {
		account := fmt.Sprintf("acct-%04d", 1000+i)
		early(200+i, account, demoMinute.Add(-2*time.Hour+time.Duration(i)*time.Minute))
		inWindow(3+i, account, opExport)
	}
	h.postSessions(batch)
	h.markDelivered(demoMinute.Add(-3*time.Hour), demoMinute.Add(-80*time.Minute))
	h.markDelivered(demoMinute.Add(-60*time.Minute), h.clock.Now())
	h.postSignal(signInCase, signInSignal(demoMinute))
	token := h.grant(signInCase, minuteWindow(demoMinute), sessionGrant())

	for _, tt := range []struct {
		filter    string
		listed    int
		truncated bool
	}{{filterAll, maxStrictRefs, true}, {filterNewOperation, 1, false}, {filterNewOrUnknown, maxStrictRefs, true}} {
		var got sessionsStartedStrict
		res := h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": tt.filter})
		res.data(t, &got)
		if got.Filter != tt.filter || got.Sessions != unknowns+2 || got.NewOperationSessions != 1 ||
			got.NewOperationUnknownSessions != unknowns || got.Listed != tt.listed || res.Truncated != tt.truncated ||
			!res.hasGap(codeNewOperationUnknown) {
			t.Errorf("sessions_started with filter %s = %s", tt.filter, res.Raw)
		}
	}

	var only sessionsStartedStrict
	res := h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": filterNewOrUnknown})
	res.data(t, &only)
	want := []int{1}
	for n := 3; len(want) < maxStrictRefs; n++ {
		want = append(want, n)
	}
	for i, n := range want {
		answer := answerUnknown
		if n == 1 {
			answer = answerYes
		}
		if e := only.Entries[i]; e.SessionRef != sessionRef(n) || e.NewOperationSoFar != answer {
			t.Errorf("entry %d = %+v, want session %d with %s", i, e, n, answer)
		}
	}
	rows := h.evidenceRows(signInCase)
	last := rows[len(rows)-1]
	if op := startedOperator(t, last.Operator); op.Filter != filterNewOrUnknown || op.NewOperationUnknownSessions != unknowns ||
		len(op.Entries) != maxStrictRefs || !bytes.Contains(last.Request, []byte(`"filter":"new_or_unknown"`)) {
		t.Errorf("evidence row = request %s, operator %s", last.Request, last.Operator)
	}
	if strings.Contains(string(res.Raw), sessionRef(2)) {
		t.Errorf("new_or_unknown lists session 2, whose answer is no: %s", res.Raw)
	}
	if res := h.tool(token, signInCase, toolSessionsStarted, map[string]any{"filter": "NEW_OR_UNKNOWN"}); res.Status != statusInvalid ||
		res.ErrorCode != codeInvalidArgs {
		t.Errorf("filter NEW_OR_UNKNOWN = %s, want invalid %s", res.Raw, codeInvalidArgs)
	}
}
