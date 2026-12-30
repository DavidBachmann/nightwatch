package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The sessions of the sign-in case window: 13 of three familiar accounts
// with about 100 earlier sessions each, and sessions 14 to 16 of accounts
// with one or two. Session 16 exports 847 records through an operation
// that no earlier session of its account used.
const (
	signInStarted  = 16
	signInExport   = 16
	signInExported = 847
)

func signInSessionRef(n int) string { return fmt.Sprintf("sess-%016x", n) }

func signInAccountOf(n int) string {
	if n <= 13 {
		return fmt.Sprintf("acct-%04d", n%3+1)
	}
	return fmt.Sprintf("acct-%04d", n)
}

func signInEarlier(n int) int {
	switch {
	case n <= 13:
		return 100 + (n-1)/3
	case n == 15:
		return 2
	}
	return 1
}

// demoSessionSource is the session source of the demo app, as the
// evidence service names it in an operator projection.
var demoSessionSource = map[string]any{"name": "demo-app", "service": demoApp, "environment": "production"}

// signInRows are the evidence rows of a sign-in job that listed the
// sessions (E2) and followed sessions 14, 15 and 16 (E3 to E5) in one
// model turn, all from the demo app's session source.
func signInRows() []client.OperatorEvidence {
	return signInRowsOf(demoSessionSource)
}

// signInRowsOf is signInRows with the session source src in each
// operator projection.
func signInRowsOf(src map[string]any) []client.OperatorEvidence {
	win := []map[string]any{{"start": atMinute(70), "end": atMinute(71)}}
	signal := map[string]any{"code": "baseline_sign_in_failures", "service": demoApp, "environment": "production",
		"window_start": atMinute(70), "window_end": atMinute(71), "observed_requests": 2844, "expected_requests": 1, "operation": signInOp}
	rows := []client.OperatorEvidence{row(1, "", "ok", "complete", json.RawMessage(`{}`), signal, map[string]any{"signal": signal})}

	var entries, private []map[string]any
	for n := 1; n <= signInStarted; n++ {
		e := map[string]any{"session_ref": signInSessionRef(n), "account_ref": signInAccountOf(n),
			"started_at": atMinute(70).Add(time.Duration(n) * 3 * time.Second), "earlier_sessions": signInEarlier(n),
			"requests_so_far": 1, "new_operation_so_far": "no"}
		if n == signInExport {
			e["requests_so_far"], e["new_operation_so_far"] = 3, "yes"
		}
		entries = append(entries, e)
		p := map[string]any{"source": demoApp, "request_ref": fmt.Sprintf("signin-%d", n), "region_ref": "fly-iad"}
		for k, v := range e {
			p[k] = v
		}
		private = append(private, p)
	}
	started := row(2, report.ToolSessionsStarted, "ok", "complete",
		rawJSON(map[string]any{"args": map[string]any{}, "effective": map[string]any{"windows": win}}),
		map[string]any{"windows": win, "filter": "all", "sessions": signInStarted, "new_operation_sessions": 1, "listed": signInStarted,
			"entries": entries},
		map[string]any{"session_source": src, "windows": win, "filter": "all", "sessions": signInStarted, "new_operation_sessions": 1,
			"listed": signInStarted, "entries": private})
	started.Origin = &client.Origin{Turn: 1, Initiator: "model", Need: "required", Prompt: investigator.PromptSignIn}
	rows = append(rows, started)

	for i, n := range []int{14, 15, signInExport} {
		read := map[string]any{"operation_ref": "O1", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0, "rows": 0, "distinct_records": 0,
			"new_for_account": "no", "earlier_sessions_using": signInEarlier(n)}
		ops, names, requests := []map[string]any{read}, []string{"GET " + accountRoute}, 1
		if n == signInExport {
			ops = append(ops, map[string]any{"operation_ref": "O2", "requests": 2, "success": 2, "denied": 0, "invalid": 0, "other": 0,
				"rows": 2 * signInExported, "distinct_records": signInExported, "new_for_account": "yes", "earlier_sessions_using": 0})
			names, requests = append(names, "GET "+customersExport), 3
		}
		e := signInEarlier(n)
		strict := map[string]any{"session_ref": signInSessionRef(n), "account_ref": signInAccountOf(n), "started_at": atMinute(70),
			"requests": requests, "operations": ops, "earlier_sessions": e,
			"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": e, "requests": e}}}
		var privateOps []map[string]any
		for k, op := range ops {
			p := map[string]any{"operation": names[k], "requests_without_record_refs": 0}
			for key, v := range op {
				p[key] = v
			}
			privateOps = append(privateOps, p)
		}
		operator := map[string]any{"source": src["name"], "session_source": src, "session_ref": signInSessionRef(n), "account_ref": signInAccountOf(n),
			"started_at": atMinute(70), "sign_in_request_ref": fmt.Sprintf("signin-%d", n), "region_ref": "fly-iad", "windows": win,
			"requests": requests, "operations": privateOps, "earlier_sessions": e,
			"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": e, "requests": e, "operation": "GET " + accountRoute}}}
		r := row(3+i, report.ToolSessionActivity, "ok", "complete",
			rawJSON(map[string]any{"args": map[string]any{"session_ref": signInSessionRef(n)},
				"effective": map[string]any{"session_ref": signInSessionRef(n), "windows": win}}), strict, operator)
		r.Origin = &client.Origin{Turn: 2, Initiator: "model", Need: "optional", Prompt: investigator.PromptSignIn}
		rows = append(rows, r)
	}
	return rows
}

// signInModelReport is a model report that fits signInRows.
func signInModelReport(t *testing.T) report.SignInReport {
	t.Helper()
	f := report.BuildFacts(report.Signal{EvidenceID: "E1"}, evidenceItems(signInRows()))
	j := report.RuleSignInJudgment(f)
	if j.Assessment != report.AssessmentPossibleTakeover {
		t.Fatalf("story judgment = %+v", j)
	}
	j.Summary = "Session " + signInSessionRef(signInExport) + " used an operation that no earlier session of its account used. " +
		"The app returned 847 distinct records to it."
	return report.BuildSignIn(j, f, report.SourceModel)
}

func signInAnswer(status string, r report.SignInReport) map[string]any {
	return map[string]any{
		"status": status, "sign_in_report": r, "response_model": "anthropic/claude-opus-5.5",
		"trace": []map[string]any{
			{"at": atMinute(72), "kind": "recipe", "name": investigator.RecipeSignIn, "status": "started", "detail": "prompt_version=signin.v1 model=anthropic/claude-opus-5.5"},
			{"at": atMinute(72), "kind": "tool", "name": report.ToolSessionsStarted, "status": "ok", "evidence_id": "E2"},
			{"at": atMinute(72), "kind": "validation", "name": "submit_sign_in_report", "status": "accepted"},
		},
		"usage": map[string]any{"model_calls": 3, "tool_calls": 4, "input_tokens": 9000, "output_tokens": 900, "cost_usd": 0.05,
			"model": "anthropic/claude-opus-5.5"},
	}
}

// openSignInCase opens the sign-in case of TestSignInFailuresOpenOneCase:
// 70 minutes of ordinary sign-ins, then one minute with 2,844 failed and
// 3 successful sign-ins. It returns the case.
func openSignInCase(t *testing.T, s *signInHarness) cases.Incident {
	t.Helper()
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateThrough(atMinute(72))
	incs := s.baselineCases()
	if len(incs) != 1 || incs[0].CaseID() != "NW-42" {
		t.Fatalf("cases = %+v, want the sign-in case NW-42", incs)
	}
	return incs[0]
}

var credentialWord = regexp.MustCompile(`(?i)\b(key|keys|credential|credentials)\b`)

// The sign-in case's job registers a signal without a credential or an
// integration, sends the sign-in recipe with a grant for the session tools
// only, and makes no receipt check. The detector verifies the model's report
// against the session rows, records it, and pages the result as update 2
// after the page of detection. signInReviewTarget returns the export
// session, and the views name the operations without credential words.
func TestSignInInvestigationEndToEnd(t *testing.T) {
	s := newSignInHarness(t)
	inc := openSignInCase(t, s)
	h := s.harness
	h.evidence.setRows(signInRows())
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()
	h.w.deliverDue(ctx)

	signals, _ := h.evidence.registered()
	want := client.Signal{Code: "baseline_sign_in_failures", Service: demoApp, Environment: "production",
		WindowStart: atMinute(70), WindowEnd: atMinute(71), ObservedRequests: 2844, ExpectedRequests: 1, Operation: signInOp}
	if len(signals) != 1 {
		t.Fatalf("signals = %+v", signals)
	}
	got := signals[0]
	got.RegionsObserved, got.RegionsExpected = 0, 0
	if !got.WindowStart.Equal(want.WindowStart) || !got.WindowEnd.Equal(want.WindowEnd) {
		t.Errorf("signal window = %s to %s", got.WindowStart, got.WindowEnd)
	}
	got.WindowStart, got.WindowEnd, want.WindowStart, want.WindowEnd = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	if got != want {
		t.Errorf("signal = %+v, want %+v", got, want)
	}
	if checks := h.evidence.requestChecks(); len(checks) != 0 {
		t.Errorf("request checks = %d, want none for a case without a credential", len(checks))
	}

	calls := h.investigator.received()
	if len(calls) != 1 {
		t.Fatalf("investigator calls = %d", len(calls))
	}
	job := calls[0].job
	if job.Recipe != investigator.RecipeSignIn || job.Role != investigator.RoleExpert || job.Signal.CredentialRef != "" ||
		job.Signal.IntegrationRef != "" || job.Signal.Code != "baseline_sign_in_failures" || job.Signal.ObservedRequests != 2844 {
		t.Errorf("job = %+v", job)
	}
	claims, err := grant.Verify(grantKey, job.Grant, h.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(claims.Tools, []string{report.ToolSessionsStarted, report.ToolSessionActivity}) ||
		claims.WindowStart.After(atMinute(70)) || claims.WindowEnd.Before(claims.ExpiresAt) || claims.WindowEnd.Before(atMinute(71)) {
		t.Errorf("grant = %+v, want the session tools and a window from before the signal to the expiry", claims)
	}

	rec := h.record(inc.ID)
	r := rec.Jobs[0].Result
	if r == nil || r.Verification != cases.Verified || rec.Jobs[0].Status != cases.JobDone || rec.Incident.State != cases.StateNeedsHuman ||
		rec.Incident.Assessment != string(report.AssessmentPossibleTakeover) {
		t.Fatalf("job %+v, result %+v, incident %+v", rec.Jobs[0], r, rec.Incident)
	}
	if rec.DetectionCheck != nil || rec.DecisionCheck != nil {
		t.Errorf("scheduler checks = %+v %+v, want none", rec.DetectionCheck, rec.DecisionCheck)
	}
	review, ok := signInReviewTarget(rec)
	if want := (SignInReview{SessionRef: signInSessionRef(signInExport), AccountRef: "acct-0016", Operation: "GET " + customersExport,
		EvidenceID: "E5", Source: "demo-app", Service: demoApp, Environment: "production"}); !ok || review != want {
		t.Errorf("review target = %+v %v, want %+v", review, ok, want)
	}

	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[0].UpdateNo != 1 || msgs[1].UpdateNo != 2 ||
		!strings.Contains(msgs[1].Symptom, "Investigation finished: a session that started during the sign-in surge used an operation") {
		t.Errorf("pages = %+v, want the page of detection and the report as update 2", msgs)
	}
	for _, text := range append(actionResults(rec), h.logs.String()) {
		for _, odd := range []string{"deadline passed", "fixed rule", "scheduler check"} {
			if strings.Contains(text, odd) {
				t.Errorf("audit or log holds %q: %s", odd, text)
			}
		}
	}

	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if v.Title != "Possible account takeover after a sign-in surge" || v.SignIn == nil || v.Report == nil || v.Verification != "verified" {
		t.Fatalf("case view = %q %+v %+v", v.Title, v.SignIn, v.Report)
	}
	if rv := v.SignIn.Review; rv == nil || rv.Operation != "GET "+customersExport || v.SignIn.SessionsStarted != signInStarted ||
		len(v.SignIn.Followed) != 3 || v.SignIn.Limit != report.SignInLimit {
		t.Errorf("sign-in view = %+v", v.SignIn)
	}
	exportLine := "Session " + signInSessionRef(signInExport) + " of account acct-0016, which has 1 earlier session, made 3 requests: " +
		"GET /v1/account 1 request, 0 distinct records; GET /v1/customers/export 2 requests, new for the account, 847 distinct records."
	if !slices.ContainsFunc(v.Report.Observations, func(o report.Observation) bool { return o.Text == exportLine }) {
		t.Errorf("observations = %+v, want %q", v.Report.Observations, exportLine)
	}
	if len(v.Gaps) != 0 {
		t.Errorf("gaps = %v, want none", v.Gaps)
	}

	inv := h.caseInvestigation()
	if inv.Calls != 4 || inv.Chosen != 3 || inv.Findings || inv.Handoff == nil || inv.State != InvestigationReported {
		t.Fatalf("investigation = %+v", inv)
	}
	var texts []string
	for _, b := range inv.Batches {
		texts = append(texts, b.Heading)
		for _, c := range b.Calls {
			texts = append(texts, c.Label, c.Question, c.Finding, c.Need)
			if c.Tool == report.ToolSessionActivity && c.Origin != originChosen {
				t.Errorf("session call %s origin = %s, want chosen", c.EvidenceID, c.Origin)
			}
		}
	}
	if !slices.Contains(texts, "Follow-up - 3 chosen by the investigator") {
		t.Errorf("batch headings = %v", texts)
	}
	h2 := inv.Handoff
	texts = append(texts, h2.Title, h2.AssessmentLabel, h2.Sentence, h2.ActionLabel, h2.Checked, inv.Question, inv.Detector)
	for _, n := range inv.Notes {
		texts = append(texts, n.Text)
	}
	for _, c := range h2.Counts {
		texts = append(texts, c.Label)
	}
	for _, text := range texts {
		if w := credentialWord.FindString(text); w != "" {
			t.Errorf("investigation text %q says %q", text, w)
		}
	}
	if h2.AssessmentLabel != "Possible account takeover" || !strings.HasPrefix(h2.Sentence, "Session "+signInSessionRef(signInExport)+" of ") ||
		h2.Limit != report.SignInLimit {
		t.Errorf("handoff = %+v, notes %+v", h2, inv.Notes)
	}

	page := h.mustOperatorPage("/cases/" + inc.CaseID())
	for _, want := range []string{"Possible account takeover after a sign-in surge", "End session " + signInSessionRef(signInExport),
		"GET /v1/customers/export", "An operation its account had never used", "847 distinct records",
		"It cannot establish that the failed sign-ins and a successful sign-in came from the same actor."} {
		if !strings.Contains(page, want) {
			t.Errorf("case page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"matched approved jobs", "<h3>Hypotheses</h3>"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("case page holds %q", unwanted)
		}
	}
	th, _ := h.threadJSON(inc.CaseID())
	for _, line := range threadLines(th) {
		if w := credentialWord.FindString(line); w != "" {
			t.Errorf("thread line %q says %q", line, w)
		}
	}
	if lines := strings.Join(threadLines(th), "\n"); !strings.Contains(lines, "I recommend ending the session, then resetting the account's password") {
		t.Errorf("thread:\n%s", lines)
	}
	var md strings.Builder
	cv, err := h.w.caseView(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	RenderMarkdown(&md, cv)
	if !strings.Contains(md.String(), "Session to review: "+signInSessionRef(signInExport)) || strings.Contains(md.String(), "matched approved jobs") {
		t.Errorf("case file:\n%s", md.String())
	}

	// A later dispatch finds the job done.
	h.clock.Advance(time.Minute)
	h.dispatch()
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d after the job finished, want 1", n)
	}
}

// unmeasured makes the model's judgment state a record count that no
// evidence states.
func unmeasured(r *report.SignInReport) {
	r.Judgment.Summary = "Session " + signInSessionRef(signInExport) + " got 848 distinct records."
}

// A judgment whose summary states a number that no evidence states fails
// the detector's check. The case shows the rule-based report, which still
// names the export session, but signInReviewTarget offers no target,
// because no verified report names one.
func TestSignInUnmeasuredJudgmentIsRejected(t *testing.T) {
	s := newSignInHarness(t)
	inc := openSignInCase(t, s)
	h := s.harness
	h.evidence.setRows(signInRows())
	bad := signInModelReport(t)
	unmeasured(&bad)
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, bad)))
	h.dispatch()

	rec := h.record(inc.ID)
	r := rec.Jobs[0].Result
	if r == nil || r.Verification != cases.Rejected || !slices.Contains(r.Problems, "summary") {
		t.Fatalf("result = %+v", r)
	}
	if _, ok := signInReviewTarget(rec); ok {
		t.Error("a rejected report offers a review target")
	}
	d := decodeSignInDisplay(r.DisplayedReport)
	if d == nil || d.Source != report.SourceDeterministic || d.ReviewSession != signInSessionRef(signInExport) || d.Review != nil ||
		d.SessionsStarted.Sessions != signInStarted || d.OperationNames["O2"] != "GET "+customersExport {
		t.Errorf("displayed = %+v", d)
	}
	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if v.Verification != "rejected" || v.SignIn == nil || v.SignIn.Review != nil || v.Report.Source != report.SourceDeterministic {
		t.Errorf("case view = %+v", v.SignIn)
	}
	if audit := strings.Join(actionResults(rec), "\n"); !strings.Contains(audit, "summary") {
		t.Errorf("audit lacks the failed field:\n%s", audit)
	}
}

// When the evidence service does not answer the detector's check, the answer
// stays unverified and the case shows no report and a sign-in notice.
func TestSignInUncheckedAnswerShowsNoReport(t *testing.T) {
	s := newSignInHarness(t)
	inc := openSignInCase(t, s)
	h := s.harness
	h.evidence.setRows(signInRows())
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()
	h.evidence.setListDown(false)

	rec := h.record(inc.ID)
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Unverified || r.DisplayedReport != nil {
		t.Fatalf("result = %+v", r)
	}
	if _, ok := signInReviewTarget(rec); ok {
		t.Error("an unverified answer offers a review target")
	}
	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if v.Report != nil || v.SignIn != nil || v.Notice != signInUnchecked || v.NextStep != signInUncheckedStep {
		t.Errorf("case view = report %+v, notice %q, next %q", v.Report, v.Notice, v.NextStep)
	}
}

// In rules-only mode no investigator runs. The rule ends the job without a
// receipt check, because the page went out at detection.
func TestSignInRulesOnlyEndsTheJob(t *testing.T) {
	s := newSignInHarnessWith(t, func(c *config.Config) { c.Notifier.TriageMode = config.TriageModeRulesOnly })
	inc := openSignInCase(t, s)
	h := s.harness
	h.investigator.setRespond(func(int, investigator.Job, http.ResponseWriter, *http.Request) {
		t.Error("the investigator ran in rules-only mode")
	})
	h.dispatch()
	rec := h.record(inc.ID)
	if rec.Jobs[0].Status != cases.JobDone || rec.Incident.State != cases.StateNeedsHuman || rec.DecisionCheck != nil {
		t.Errorf("job %+v, incident %s, decision check %+v", rec.Jobs[0], rec.Incident.State, rec.DecisionCheck)
	}
	if checks := h.evidence.requestChecks(); len(checks) != 0 {
		t.Errorf("request checks = %d, want none", len(checks))
	}
	audit := strings.Join(actionResults(rec), "\n")
	if !strings.Contains(audit, "the case is about failed sign-ins, which no receipt can explain, so its page went out at detection") ||
		strings.Contains(audit, "before the deadline") || strings.Contains(h.logs.String(), "deadline passed") {
		t.Errorf("audit:\n%s", audit)
	}
	if d := rec.Deliveries; len(d) != 1 || d[0].TriageHold != "" {
		t.Errorf("deliveries = %+v, want only the page of detection", d)
	}
}
