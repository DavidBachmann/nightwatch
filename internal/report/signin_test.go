package report

import (
	"encoding/json"
	"fmt"
	"reflect"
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
		SessionRef        string    `json:"session_ref"`
		AccountRef        string    `json:"account_ref"`
		StartedAt         time.Time `json:"started_at"`
		EarlierSessions   int       `json:"earlier_sessions"`
		RequestsSoFar     int       `json:"requests_so_far"`
		NewOperationSoFar string    `json:"new_operation_so_far"`
	}
	var entries []entry
	for i := range 16 {
		n := i + 1
		e := entry{SessionRef: testSessionRef(n), AccountRef: fmt.Sprintf("acct-%04d", n%3+1), StartedAt: signalStart.Add(time.Duration(i) * 3 * time.Second),
			EarlierSessions: 300 + i, RequestsSoFar: 1, NewOperationSoFar: AnswerNo}
		if n > 13 {
			e.AccountRef, e.EarlierSessions = fmt.Sprintf("acct-%04d", n), n-13
		}
		if n == 16 {
			e.RequestsSoFar, e.NewOperationSoFar = 3, AnswerYes
		}
		entries = append(entries, e)
	}
	b, _ := json.Marshal(map[string]any{"windows": []any{}, "filter": FilterAll, "sessions": 16, "new_operation_sessions": 1,
		"listed": 16, "entries": entries})
	return string(b)
}

// activityData is the session_activity answer for session n: one account
// read, as the earlier sessions made, and for an export session two exports
// of 847 records through an operation new for its account.
func activityData(n int, export bool) string {
	ops := []map[string]any{{"operation_ref": "O1", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0, "rows": 0, "distinct_records": 0,
		"new_for_account": AnswerNo, "earlier_sessions_using": n - 13}}
	requests := 1
	if export {
		ops = append(ops, map[string]any{"operation_ref": "O2", "requests": 2, "success": 2, "denied": 0, "invalid": 0, "other": 0,
			"rows": 1694, "distinct_records": 847, "new_for_account": AnswerYes, "earlier_sessions_using": 0})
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

// takeoverJudgment is a model's judgment that fits takeoverFacts.
func takeoverJudgment() SignInJudgment {
	return SignInJudgment{
		Assessment:    AssessmentPossibleTakeover,
		ReviewSession: testSessionRef(16),
		Followed: []FollowedJudgment{
			{SessionRef: testSessionRef(14), EvidenceID: "E3", Observation: "Only read its account, as its earlier session did."},
			{SessionRef: testSessionRef(15), EvidenceID: "E4", Observation: "Only read its account, as its 2 earlier sessions did."},
			{SessionRef: testSessionRef(16), EvidenceID: "E5", Observation: "Exported 847 distinct records through O2, new for its account."},
		},
		Summary: "Session sess-0000000000000010 used an operation that no earlier session of its account used. " +
			"The app returned 847 distinct records to it.",
		Unknowns: []string{"Who started session sess-0000000000000010.", "What the sessions that were not followed did."},
	}
}

func takeoverReport() SignInReport {
	return BuildSignIn(takeoverJudgment(), takeoverFacts(), SourceModel)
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
	// new_for_account comes from the evidence, which reads the account's
	// whole history, also past the 20 earlier operations that a truncated
	// result lists. unknown is not new.
	var earlier []map[string]any
	for i := range 20 {
		earlier = append(earlier, map[string]any{"operation_ref": fmt.Sprintf("O%d", i+3), "sessions": 1, "requests": 1})
	}
	truncated := func(answer string) SessionActivity {
		data, _ := json.Marshal(map[string]any{"session_ref": testSessionRef(16), "account_ref": "acct-0016", "requests": 2,
			"operations": []map[string]any{{"operation_ref": "O2", "requests": 2, "success": 2, "rows": 10, "distinct_records": 5,
				"new_for_account": answer, "earlier_sessions_using": 0}},
			"earlier_sessions":   30,
			"earlier_operations": earlier})
		item := sessionItem("E3", ToolSessionActivity, string(data))
		item.Truncated = true
		return BuildFacts(signInSignal(), []EvidenceItem{item}).SessionActivity[testSessionRef(16)]
	}
	if a := truncated(AnswerYes); len(a.Operations) != 1 || !a.Operations[0].New {
		t.Errorf("truncated result with new_for_account yes = %+v, want a new operation", a)
	}
	if a := truncated(AnswerUnknown); len(a.Operations) != 1 || a.Operations[0].New || a.Operations[0].NewForAccount != AnswerUnknown {
		t.Errorf("new_for_account unknown = %+v, want an operation that is not new", a)
	}
	// Data that contradicts itself is no fact: operations that do not add
	// up, yes with an earlier use, no without one, yes for an operation that
	// the earlier list names, and an answer that does not exist.
	noAsYes := strings.Replace(activityData(16, false), `"new_for_account":"no"`, `"new_for_account":"yes"`, 1)
	for name, bad := range map[string]string{
		"operations that do not add up": strings.Replace(activityData(16, true), `"requests":3,"session_ref"`, `"requests":4,"session_ref"`, 1),
		"yes with an earlier use":       noAsYes,
		"no without an earlier use":     strings.Replace(activityData(16, true), `"new_for_account":"yes"`, `"new_for_account":"no"`, 1),
		"yes for a listed operation":    strings.Replace(noAsYes, `"earlier_sessions_using":3`, `"earlier_sessions_using":0`, 1),
		"an answer that does not exist": strings.Replace(activityData(16, true), `"new_for_account":"yes"`, `"new_for_account":"maybe"`, 1),
	} {
		if f := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E3", ToolSessionActivity, bad)}); len(f.SessionActivity) != 0 {
			t.Errorf("%s: the result became a fact: %+v", name, f.SessionActivity)
		}
	}
}

// Every usable sessions_started result is a fact, and the list of every
// session wins over a filtered one, whatever their order. A filtered list
// may list only the sessions that it keeps.
func TestSessionListFacts(t *testing.T) {
	filtered := func(id string, positions ...int) EvidenceItem {
		list := []map[string]any{}
		for _, n := range positions {
			list = append(list, map[string]any{"session_ref": testSessionRef(n), "account_ref": fmt.Sprintf("acct-%04d", n),
				"started_at": signalStart, "earlier_sessions": 1, "requests_so_far": 2, "new_operation_so_far": AnswerYes})
		}
		b, _ := json.Marshal(map[string]any{"filter": FilterNewOperation, "sessions": 24, "new_operation_sessions": 1,
			"listed": len(list), "entries": list})
		return sessionItem(id, ToolSessionsStarted, string(b))
	}
	f := BuildFacts(signInSignal(), []EvidenceItem{filtered("E3", 22), sessionItem("E2", ToolSessionsStarted, startedData())})
	if len(f.SessionLists) != 2 || f.SessionLists[0].EvidenceID != "E2" || f.Sessions == nil || f.Sessions.EvidenceID != "E2" ||
		f.Sessions.Filter != FilterAll || f.SessionLists[1].Filter != FilterNewOperation {
		t.Fatalf("facts = %+v, %+v", f.Sessions, f.SessionLists)
	}
	if e := f.Sessions.Entries[15]; e.NewOperationSoFar != AnswerYes || e.RequestsSoFar != 3 || f.Sessions.NewOperationSessions != 1 {
		t.Errorf("session 16 = %+v", e)
	}
	if only := BuildFacts(signInSignal(), []EvidenceItem{filtered("E2", 22)}); only.Sessions == nil || only.Sessions.Filter != FilterNewOperation {
		t.Errorf("a filtered list alone = %+v", only.Sessions)
	}
	if !slices.Contains(f.measuredNumbers(), 24) {
		t.Errorf("measured numbers lack the 24 sessions of the filtered list")
	}
	unknownList := strings.NewReplacer(`"filter":"new_operation"`, `"filter":"new_or_unknown"`, `"new_operation_so_far":"yes"`,
		`"new_operation_so_far":"unknown"`, `"new_operation_sessions":1`, `"new_operation_sessions":0,"new_operation_unknown_sessions":3`).
		Replace(string(filtered("E2", 22).Data))
	if u := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, unknownList)}); u.Sessions == nil ||
		u.Sessions.Filter != FilterNewOrUnknown || u.Sessions.NewOperationUnknownSessions != 3 || u.Sessions.Entries[0].NewOperationSoFar != AnswerUnknown {
		t.Errorf("a list of unknown sessions = %+v", u.Sessions)
	}
	notNew := strings.Replace(string(filtered("E2", 22).Data), `"new_operation_so_far":"yes"`, `"new_operation_so_far":"no"`, 1)
	for name, data := range map[string]string{
		"a session without a new operation": notNew,
		"more new operations than counted":  string(filtered("E2", 22, 23).Data),
		"a session with no in a list of new or unknown": strings.Replace(unknownList, `"new_operation_so_far":"unknown"`,
			`"new_operation_so_far":"no"`, 1),
		"more classified sessions than sessions": strings.Replace(unknownList, `"new_operation_unknown_sessions":3`,
			`"new_operation_unknown_sessions":25`, 1),
	} {
		if f := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, data)}); len(f.SessionLists) != 0 {
			t.Errorf("%s: the list became a fact: %+v", name, f.SessionLists)
		}
	}
}

func TestDeterministicSignInPasses(t *testing.T) {
	none := BuildFacts(signInSignal(), nil)
	started := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, startedData())})
	oneOfSixteen := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, startedData()),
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
		{"one of sixteen followed", oneOfSixteen, AssessmentSessionsUnknown, ""},
		{"every session followed", quietFacts(2, "complete", "complete"), AssessmentNoUnusualSessions, ""},
		{"no session started", quietFacts(0, "complete", "complete"), AssessmentNoUnusualSessions, ""},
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

// quietSignal is the signal of a window in which the detector counted
// succeeded successful sign-ins.
func quietSignal(succeeded int) Signal {
	s := signInSignal()
	s.SuccessfulSignIns = &succeeded
	return s
}

// quietData lists n sessions of familiar accounts.
func quietData(n int) string {
	entries := []map[string]any{}
	for i := range n {
		entries = append(entries, map[string]any{"session_ref": testSessionRef(i + 14), "account_ref": fmt.Sprintf("acct-%04d", i+14),
			"started_at": signalStart, "earlier_sessions": i + 1, "requests_so_far": 1, "new_operation_so_far": AnswerNo})
	}
	b, _ := json.Marshal(map[string]any{"windows": []any{}, "sessions": n, "listed": n, "entries": entries})
	return string(b)
}

// quietFacts: n sessions started and n sign-ins succeeded, and every
// session was followed and only read its account. started and followed are
// the coverage of the sessions_started and session_activity results.
func quietFacts(n int, started, followed string) Facts {
	items := []EvidenceItem{sessionItem("E2", ToolSessionsStarted, quietData(n))}
	items[0].Coverage = started
	for i := range n {
		it := sessionItem(fmt.Sprintf("E%d", i+3), ToolSessionActivity, activityData(i+14, false))
		it.Coverage = followed
		items = append(items, it)
	}
	return BuildFacts(quietSignal(n), items)
}

// no_unusual_session_activity needs complete session coverage, at least as
// many sessions as successful sign-ins, and every session followed with
// complete coverage. Otherwise only session_activity_unknown fits, and the
// report says how many sessions it examined. A finding stays possible with
// partial coverage.
func TestQuietNeedsEveryCheck(t *testing.T) {
	withSignal := func(f Facts, s Signal) Facts {
		f.Signal = s
		return f
	}
	onlyOne := quietFacts(2, "complete", "complete")
	delete(onlyOne.SessionActivity, testSessionRef(15))
	unexported := BuildFacts(quietSignal(2), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, quietData(2)),
		sessionItem("E3", ToolSessionActivity, activityData(14, false))})
	for _, tt := range []struct {
		name    string
		f       Facts
		summary string
		unknown string
	}{
		{"no records delivered", BuildFacts(quietSignal(3), []EvidenceItem{{EvidenceID: "E2", Tool: ToolSessionsStarted, Status: "ok",
			Coverage: "none", Data: json.RawMessage(quietData(0))}}),
			"3 sign-ins succeeded, but no corresponding session records arrived.",
			"3 sign-ins succeeded, but no corresponding session records arrived. Nightwatch cannot determine what those users accessed."},
		{"partial session coverage", quietFacts(2, "partial", "complete"), "The session records of the signal window are incomplete.",
			"Which session records the app had not delivered when Nightwatch asked."},
		{"fewer sessions than sign-ins", withSignal(quietFacts(2, "complete", "complete"), quietSignal(3)),
			"3 sign-ins succeeded, but only 2 session records arrived.",
			"3 sign-ins succeeded, but only 2 session records arrived. Nightwatch cannot determine what the users without a session record accessed."},
		{"no sign-in count", withSignal(quietFacts(2, "complete", "complete"), signInSignal()),
			"Nobody counted the successful sign-ins of the window.", ""},
		{"one of two followed", unexported, "1 of 2 sessions examined", "What the sessions that were not followed did."},
		{"a followed session with partial coverage", quietFacts(2, "complete", "partial"), "The records of an examined session are incomplete.", ""},
		{"a fact that went missing", onlyOne, "1 of 2 sessions examined", ""},
		{"a followed session that the list does not count", BuildFacts(quietSignal(0), []EvidenceItem{
			sessionItem("E2", ToolSessionsStarted, quietData(0)), sessionItem("E3", ToolSessionActivity, activityData(14, false))}),
			"A followed session is not one that the session list counts", ""},
		{"no sessions_started result", BuildFacts(quietSignal(3), nil),
			"3 sign-ins succeeded, but Nightwatch has no usable session records for the window.", ""},
	} {
		allowed, _, why := signInAssessments(tt.f)
		if !slices.Equal(allowed, []Assessment{AssessmentSessionsUnknown}) || why == "" {
			t.Errorf("%s: allowed %v (%s), want only session_activity_unknown", tt.name, allowed, why)
		}
		r := DeterministicSignIn(tt.f)
		if ps := ValidateSignIn(r, tt.f); ps != nil {
			t.Errorf("%s: deterministic report fails: %v", tt.name, ps)
		}
		if r.Assessment != AssessmentSessionsUnknown || !strings.Contains(r.Summary, tt.summary) {
			t.Errorf("%s: %s %q, want session_activity_unknown with %q", tt.name, r.Assessment, r.Summary, tt.summary)
		}
		if tt.unknown != "" && !slices.Contains(r.Unknowns, tt.unknown) {
			t.Errorf("%s: unknowns %q, want %q", tt.name, r.Unknowns, tt.unknown)
		}
		quiet := r
		quiet.Assessment, quiet.Summary = AssessmentNoUnusualSessions, "No followed session used a new operation."
		if ps := ValidateSignIn(quiet, tt.f); !slices.Contains(problemFieldsOf(ps), "assessment") {
			t.Errorf("%s: a quiet report passes: %v", tt.name, ps)
		}
	}

	// The report must scope itself to the sessions that it examined.
	r := DeterministicSignIn(unexported)
	r.Summary = "No examined session used a new operation."
	if ps := ValidateSignIn(r, unexported); !slices.Contains(problemFieldsOf(ps), "summary") {
		t.Errorf("an unscoped summary passes: %v", ps)
	}

	// A followed session that exported records allows the finding, also
	// with partial coverage and fewer sessions than sign-ins.
	partial := takeoverFacts()
	partial.Sessions.Coverage = "partial"
	partial.Signal = quietSignal(20)
	if r := DeterministicSignIn(partial); r.Assessment != AssessmentPossibleTakeover || ValidateSignIn(r, partial) != nil {
		t.Errorf("a finding with partial coverage = %s, %v", r.Assessment, ValidateSignIn(r, partial))
	}
}

// The builder takes every count from the facts and writes the action, so
// the built report repeats each result, cites what it repeats and names
// the export session's result for the review.
func TestBuildSignIn(t *testing.T) {
	f := takeoverFacts()
	r := takeoverReport()
	if ps := ValidateSignIn(r, f); ps != nil {
		t.Fatalf("built report: %v", ps)
	}
	want := DeterministicSignIn(f)
	if r.Source != SourceModel || r.SessionsStarted.Sessions != 16 || !slices.Equal(r.SessionsStarted.Evidence, []string{"E2"}) ||
		!reflect.DeepEqual(r.FollowedSessions, want.FollowedSessions) || r.RecommendedAction.Type != ActionReviewSessionInvalidation ||
		!slices.Equal(r.RecommendedAction.Evidence, []string{"E5"}) || r.RecommendedAction.Rationale == "" || r.RecommendedAction.Impact == "" {
		t.Errorf("report = %+v", r)
	}
	if export := r.FollowedSessions[2].Operations[1]; !export.NewForAccount || *export.DistinctRecords != 847 || export.Rows != 1694 ||
		r.FollowedSessions[2].Operations[0].NewForAccount {
		t.Errorf("export session = %+v", r.FollowedSessions[2])
	}
	if r.Judgment == nil || !reflect.DeepEqual(*r.Judgment, takeoverJudgment()) {
		t.Errorf("judgment = %+v", r.Judgment)
	}
	// A judgment without lists builds a report with empty lists, and the
	// actions of the other assessments cite the signal, the list and every
	// followed session.
	quiet := BuildSignIn(SignInJudgment{Assessment: AssessmentSessionsUnknown}, f, SourceModel)
	if quiet.Unknowns == nil || quiet.Judgment.Followed == nil || quiet.RecommendedAction.Type != ActionReviewSignIns ||
		!slices.Equal(quiet.RecommendedAction.Evidence, []string{"E1", "E2", "E3", "E4", "E5"}) {
		t.Errorf("unknown report = %+v", quiet)
	}
}

func TestValidateSignIn(t *testing.T) {
	f := takeoverFacts()
	if ps := ValidateSignIn(takeoverReport(), f); ps != nil {
		t.Fatalf("valid report: %v", ps)
	}
	// What a model decides: each problem names the judgment's field.
	for _, tt := range []struct {
		name  string
		edit  func(*SignInJudgment)
		field string
	}{
		{"no session to review", func(j *SignInJudgment) { j.ReviewSession = "" }, "review_session"},
		{"a quiet session to review", func(j *SignInJudgment) { j.ReviewSession = testSessionRef(14) }, "review_session"},
		{"an unfollowed session to review", func(j *SignInJudgment) { j.ReviewSession = testSessionRef(3) }, "review_session"},
		{"the wrong assessment", func(j *SignInJudgment) { j.Assessment = AssessmentNoUnusualSessions }, "assessment"},
		{"an assessment that does not exist", func(j *SignInJudgment) { j.Assessment = "suspicious" }, "assessment"},
		{"a computed number", func(j *SignInJudgment) { j.Summary = "The app returned 1693 more rows than before." }, "summary"},
		{"the same actor", func(j *SignInJudgment) {
			j.Unknowns = append(j.Unknowns, "The same attacker likely made the failed sign-ins.")
		}, "unknowns[2]"},
		{"no unknowns", func(j *SignInJudgment) { j.Unknowns = nil }, "unknowns"},
		{"a left-out session", func(j *SignInJudgment) { j.Followed = j.Followed[:2] }, "followed"},
		{"a session nobody followed", func(j *SignInJudgment) { j.Followed[0].SessionRef = testSessionRef(3) }, "followed[0].session_ref"},
		{"a repeated session", func(j *SignInJudgment) { j.Followed[1] = j.Followed[0] }, "followed[1].session_ref"},
		{"the evidence of another session", func(j *SignInJudgment) { j.Followed[2].EvidenceID = "E3" }, "followed[2].evidence_id"},
		{"an unmeasured number in an observation", func(j *SignInJudgment) {
			j.Followed[2].Observation = "Exported 900 records."
		}, "followed[2].observation"},
		{"the same actor in an observation", func(j *SignInJudgment) {
			j.Followed[0].Observation = "The same user signed in again."
		}, "followed[0].observation"},
		{"an empty observation", func(j *SignInJudgment) { j.Followed[1].Observation = " " }, "followed[1].observation"},
	} {
		j := takeoverJudgment()
		tt.edit(&j)
		ps := ValidateSignIn(BuildSignIn(j, f, SourceModel), f)
		if !slices.Contains(problemFieldsOf(ps), tt.field) {
			t.Errorf("%s: problems %v, want one for %s", tt.name, problemFieldsOf(ps), tt.field)
		}
	}
	// A report that someone changed after the build still fails on every
	// count and citation.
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
		{"the wrong action", func(r *SignInReport) { r.RecommendedAction.Type = ActionReviewSignIns }, "recommended_action.type"},
		{"an uncited action", func(r *SignInReport) { r.RecommendedAction.Evidence = []string{"E2"} }, "recommended_action.evidence"},
		{"a citation of another result", func(r *SignInReport) { r.SessionsStarted.Evidence = []string{"E3"} }, "sessions_started.evidence"},
	} {
		r := takeoverReport()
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
	j := takeoverJudgment()
	j.Unknowns = []string{"What the 13 sessions that were not followed did."}
	if ps := ValidateSignIn(BuildSignIn(j, f, SourceModel), f); !slices.Contains(problemFieldsOf(ps), "unknowns[0]") {
		t.Errorf("a difference of counts: %v", ps)
	}
	j = takeoverJudgment()
	j.Summary = "16 sessions started in the 1 minute window, and 3 were followed. One got 847 distinct records in 1694 rows."
	j.Followed[0].Observation = "Read its account once; 1 earlier session did the same."
	if ps := ValidateSignIn(BuildSignIn(j, f, SourceModel), f); ps != nil {
		t.Errorf("measured numbers: %v", ps)
	}
}

// The rule-based report's observations hold only measured numbers and
// name what each session did.
func TestRuleSignInJudgment(t *testing.T) {
	j := RuleSignInJudgment(takeoverFacts())
	if len(j.Followed) != 3 || j.ReviewSession != testSessionRef(16) {
		t.Fatalf("judgment = %+v", j)
	}
	for i, want := range []string{
		"Made 1 request, only through operations that earlier sessions of its account used.",
		"Made 1 request, only through operations that earlier sessions of its account used.",
		"Used O2, which no earlier session of its account used, and got 847 distinct records back through it.",
	} {
		if got := j.Followed[i].Observation; got != want {
			t.Errorf("observation %d = %q, want %q", i, got, want)
		}
	}
	denied := strings.Replace(strings.Replace(activityData(16, true), `"denied":0,"distinct_records":847`, `"denied":2,"distinct_records":0`, 1),
		`"rows":1694,"success":2`, `"rows":0,"success":0`, 1)
	f := BuildFacts(signInSignal(), []EvidenceItem{sessionItem("E2", ToolSessionsStarted, startedData()), sessionItem("E3", ToolSessionActivity, denied)})
	r := DeterministicSignIn(f)
	if ps := ValidateSignIn(r, f); ps != nil || r.ReviewSession != "" || r.Assessment != AssessmentSessionsUnknown ||
		r.Judgment.Followed[0].Observation != "Used O2, which no earlier session of its account used, but got no records back through it." {
		t.Errorf("denied export = %+v, %v", r.Judgment, ps)
	}
}
