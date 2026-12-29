package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func signInSignal() Signal {
	return Signal{EvidenceID: "E1", WindowStart: signalStart, WindowEnd: signalEnd, ObservedRequests: 2844, ExpectedRequests: 1,
		RegionsObserved: 1, RegionsExpected: 1}
}

func testSessionRef(n int) string { return fmt.Sprintf("sess-%016x", n) }

// startedData lists 16 sessions: 13 of familiar accounts with hundreds of
// earlier sessions, and sessions 14 to 16 of accounts with one or two.
func startedData() string {
	type entry struct {
		SessionRef      string    `json:"session_ref"`
		AccountRef      string    `json:"account_ref"`
		StartedAt       time.Time `json:"started_at"`
		EarlierSessions int       `json:"earlier_sessions"`
	}
	var entries []entry
	for i := range 16 {
		n := i + 1
		e := entry{SessionRef: testSessionRef(n), AccountRef: fmt.Sprintf("acct-%04d", n%3+1), StartedAt: signalStart.Add(time.Duration(i) * 3 * time.Second),
			EarlierSessions: 300 + i}
		if n > 13 {
			e.AccountRef, e.EarlierSessions = fmt.Sprintf("acct-%04d", n), n-13
		}
		entries = append(entries, e)
	}
	b, _ := json.Marshal(map[string]any{"windows": []any{}, "sessions": 16, "listed": 16, "entries": entries})
	return string(b)
}

// activityData is the session_activity answer for session n: one account
// read, as the earlier sessions made, and for an export session two exports
// of 847 records.
func activityData(n int, export bool) string {
	ops := []map[string]any{{"operation_ref": "O1", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0, "rows": 0, "distinct_records": 0}}
	requests := 1
	if export {
		ops = append(ops, map[string]any{"operation_ref": "O2", "requests": 2, "success": 2, "denied": 0, "invalid": 0, "other": 0,
			"rows": 1694, "distinct_records": 847})
		requests = 3
	}
	b, _ := json.Marshal(map[string]any{"session_ref": testSessionRef(n), "account_ref": fmt.Sprintf("acct-%04d", n),
		"started_at": signalStart, "requests": requests, "operations": ops, "earlier_sessions": n - 13,
		"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": n - 13, "requests": n - 13}}})
	return string(b)
}

func sessionItem(id, tool, data string) EvidenceItem {
	return EvidenceItem{EvidenceID: id, Tool: tool, Status: "ok", Coverage: "complete", Data: json.RawMessage(data)}
}

// takeoverFacts: E2 lists 16 sessions, E3 and E4 follow sessions 14 and 15,
// which read their account, and E5 follows session 16, which exports 847
// records through an operation new for its account.
func takeoverFacts() Facts {
	return BuildFacts(signInSignal(), []EvidenceItem{
		sessionItem("E2", ToolSessionsStarted, startedData()),
		sessionItem("E3", ToolSessionActivity, activityData(14, false)),
		sessionItem("E4", ToolSessionActivity, activityData(15, false)),
		sessionItem("E5", ToolSessionActivity, activityData(16, true)),
	})
}

func takeoverReport() SignInReport {
	r := DeterministicSignIn(takeoverFacts())
	r.Source = SourceModel
	r.Summary = "Session sess-0000000000000010 used an operation that no earlier session of its account used. The app returned 847 distinct records to it."
	r.Unknowns = []string{"Who started session sess-0000000000000010.", "What the sessions that were not followed did."}
	return r
}

func problemFieldsOf(ps []Problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Field)
	}
	return out
}

func TestSignInFacts(t *testing.T) {
	f := takeoverFacts()
	if f.Sessions == nil || f.Sessions.Sessions != 16 || len(f.Sessions.Entries) != 16 || len(f.SessionActivity) != 3 {
		t.Fatalf("facts = %+v", f)
	}
	a := f.SessionActivity[testSessionRef(16)]
	op, ok := a.ReviewOperation()
	if !ok || op.OperationRef != "O2" || !op.New || a.Operations[0].New || *op.DistinctRecords != 847 {
		t.Errorf("export session = %+v", a)
	}
	if got := f.reviewSessions(); len(got) != 1 || got[0].SessionRef != testSessionRef(16) {
		t.Errorf("review sessions = %+v", got)
	}
	// A later result for the same session wins; a refused one is no fact.
	later := BuildFacts(signInSignal(), []EvidenceItem{
		sessionItem("E3", ToolSessionActivity, activityData(16, true)),
		sessionItem("E4", ToolSessionActivity, activityData(16, false)),
		{EvidenceID: "E5", Tool: ToolSessionActivity, Status: "denied", ErrorCode: "session_not_in_window", Data: json.RawMessage(`{}`)},
	})
	if a := later.SessionActivity[testSessionRef(16)]; a.EvidenceID != "E4" || len(later.SessionActivity) != 1 {
		t.Errorf("later facts = %+v", later.SessionActivity)
	}
	// A truncated result that lists 20 earlier operations cannot show that
	// an operation is new.
	var earlier []map[string]any
	for i := range 20 {
		earlier = append(earlier, map[string]any{"operation_ref": fmt.Sprintf("O%d", i+3), "sessions": 1, "requests": 1})
	}
	data, _ := json.Marshal(map[string]any{"session_ref": testSessionRef(16), "account_ref": "acct-0016", "requests": 2,
		"operations":         []map[string]any{{"operation_ref": "O2", "requests": 2, "success": 2, "rows": 10, "distinct_records": 5}},
		"earlier_sessions":   30,
		"earlier_operations": earlier})
	item := sessionItem("E3", ToolSessionActivity, string(data))
	item.Truncated = true
	if a := BuildFacts(signInSignal(), []EvidenceItem{item}).SessionActivity[testSessionRef(16)]; a.EarlierComplete || a.Operations[0].New {
		t.Errorf("truncated result = %+v, want no new operation", a)
	}
	// Data that contradicts itself is no fact.
	bad := strings.Replace(activityData(16, true), `"requests":3,"session_ref"`, `"requests":4,"session_ref"`, 1)
	if f := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E3", ToolSessionActivity, bad)}); len(f.SessionActivity) != 0 {
		t.Errorf("a result whose operations do not add up became a fact: %+v", f.SessionActivity)
	}
}

func TestDeterministicSignInPasses(t *testing.T) {
	none := BuildFacts(signInSignal(), nil)
	started := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, startedData())})
	quiet := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, startedData()),
		sessionItem("E3", ToolSessionActivity, activityData(14, false))})
	for _, tt := range []struct {
		name   string
		f      Facts
		want   Assessment
		review string
	}{
		{"takeover", takeoverFacts(), AssessmentPossibleTakeover, testSessionRef(16)},
		{"no evidence", none, AssessmentSessionsUnknown, ""},
		{"nothing followed", started, AssessmentSessionsUnknown, ""},
		{"quiet session", quiet, AssessmentNoUnusualSessions, ""},
	} {
		r := DeterministicSignIn(tt.f)
		if ps := ValidateSignIn(r, tt.f); ps != nil {
			t.Errorf("%s: deterministic report fails: %v", tt.name, ps)
		}
		if r.Assessment != tt.want || r.ReviewSession != tt.review {
			t.Errorf("%s: %s %q, want %s %q", tt.name, r.Assessment, r.ReviewSession, tt.want, tt.review)
		}
	}
}

func TestValidateSignIn(t *testing.T) {
	f := takeoverFacts()
	if ps := ValidateSignIn(takeoverReport(), f); ps != nil {
		t.Fatalf("valid report: %v", ps)
	}
	for _, tt := range []struct {
		name  string
		edit  func(*SignInReport)
		field string
	}{
		{"a miscounted session total", func(r *SignInReport) { r.SessionsStarted.Sessions = 15 }, "sessions_started.sessions"},
		{"a miscounted request", func(r *SignInReport) { r.FollowedSessions[2].Requests = 2 }, "followed_sessions[2]"},
		{"a miscounted record", func(r *SignInReport) { r.FollowedSessions[2].Operations[1].DistinctRecords = new(848) }, "followed_sessions[2].operations[1]"},
		{"an old operation called new", func(r *SignInReport) { r.FollowedSessions[0].Operations[0].NewForAccount = true },
			"followed_sessions[0].operations[0].new_for_account"},
		{"a left-out session", func(r *SignInReport) { r.FollowedSessions = r.FollowedSessions[:2] }, "followed_sessions"},
		{"a session nobody followed", func(r *SignInReport) { r.FollowedSessions[0].SessionRef = testSessionRef(3) }, "followed_sessions[0].session_ref"},
		{"no session to review", func(r *SignInReport) { r.ReviewSession = "" }, "review_session"},
		{"a quiet session to review", func(r *SignInReport) { r.ReviewSession = testSessionRef(14) }, "review_session"},
		{"the wrong assessment", func(r *SignInReport) { r.Assessment = AssessmentNoUnusualSessions }, "assessment"},
		{"the wrong action", func(r *SignInReport) { r.RecommendedAction.Type = ActionReviewSignIns }, "recommended_action.type"},
		{"a computed number", func(r *SignInReport) { r.Summary = "The app returned 1693 more rows than before." }, "summary"},
		{"the same actor", func(r *SignInReport) {
			r.Unknowns = append(r.Unknowns, "The same attacker likely made the failed sign-ins.")
		}, "unknowns[2]"},
		{"an uncited action", func(r *SignInReport) { r.RecommendedAction.Evidence = []string{"E2"} }, "recommended_action.evidence"},
		{"a citation of another result", func(r *SignInReport) { r.SessionsStarted.Evidence = []string{"E3"} }, "sessions_started.evidence"},
	} {
		r := takeoverReport()
		r.FollowedSessions = slices.Clone(r.FollowedSessions)
		for i := range r.FollowedSessions {
			r.FollowedSessions[i].Operations = slices.Clone(r.FollowedSessions[i].Operations)
		}
		tt.edit(&r)
		ps := ValidateSignIn(r, f)
		if !slices.Contains(problemFieldsOf(ps), tt.field) {
			t.Errorf("%s: problems %v, want one for %s", tt.name, problemFieldsOf(ps), tt.field)
		}
	}
	// Counts that a result states pass the number rule, the window length
	// too. A difference of two counts does not.
	r := takeoverReport()
	r.Unknowns = []string{"What the 13 sessions that were not followed did."}
	if ps := ValidateSignIn(r, f); !slices.Contains(problemFieldsOf(ps), "unknowns[0]") {
		t.Errorf("a difference of counts: %v", ps)
	}
	r = takeoverReport()
	r.Summary = "16 sessions started in the 1 minute window, and 3 were followed. One got 847 distinct records in 1694 rows."
	if ps := ValidateSignIn(r, f); ps != nil {
		t.Errorf("measured numbers: %v", ps)
	}
}
