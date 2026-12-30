package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// signInWithContainment opens the sign-in case of openSignInCase with
// containment on for the demo app's sessions and a fake responder.
func signInWithContainment(t *testing.T) (*signInHarness, *fakeResponder, cases.Incident) {
	t.Helper()
	s := newSignInHarness(t)
	s.w.containment = sessionContainment(demoApp)
	f := &fakeResponder{}
	s.w.responder = f
	return s, f, openSignInCase(t, s)
}

// detectorUnknowns returns the codes of the detector's own unknowns in the
// case's latest answer.
func detectorUnknowns(t *testing.T, rec cases.CaseRecord) (*signInDisplay, []string) {
	t.Helper()
	r := rec.Jobs[len(rec.Jobs)-1].Result
	if r == nil {
		t.Fatal("the job has no result")
	}
	d := decodeSignInDisplay(r.DisplayedReport)
	if d == nil {
		t.Fatalf("displayed report = %s", r.DisplayedReport)
	}
	var codes []string
	for _, u := range d.DetectorUnknowns {
		codes = append(codes, u.Code)
	}
	return d, codes
}

// The story of the demo, all from the demo app's session source: 16
// sessions, 3 followed, one export of 847 distinct records. The detector
// verifies the report, sends the investigator its count of 3 successful
// sign-ins, adds no unknown of its own, and proposes invalidate_session for
// the export session without a stub.
func TestSignInStoryProposesInvalidation(t *testing.T) {
	s, _, inc := signInWithContainment(t)
	h := s.harness
	h.evidence.setRows(signInRows())
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()

	job := h.investigator.received()[0].job
	if n := job.Signal.SuccessfulSignIns; n == nil || *n != 3 {
		t.Errorf("job signal successful_sign_ins = %v, want 3", n)
	}
	rec := h.record(inc.ID)
	d, codes := detectorUnknowns(t, rec)
	if rec.Jobs[0].Result.Verification != cases.Verified || d.Assessment != report.AssessmentPossibleTakeover ||
		d.SessionsStarted.Sessions != signInStarted || len(d.FollowedSessions) != 3 || len(codes) != 0 ||
		d.SuccessfulSignIns == nil || *d.SuccessfulSignIns != 3 || d.SessionCoverage != "complete" {
		t.Fatalf("result %+v, displayed %+v, unknowns %v", rec.Jobs[0].Result, d, codes)
	}
	export := d.FollowedSessions[2].Operations[1]
	if export.DistinctRecords == nil || *export.DistinctRecords != signInExported || !export.NewForAccount {
		t.Errorf("export = %+v", export)
	}

	s.w.runContainment(ctx)
	c := h.caseJSON("/v1/incidents/" + inc.CaseID()).Containment
	if c == nil || c.State != ContainmentProposed || c.Action != actionsig.KindInvalidateSession ||
		c.SessionRef != signInSessionRef(signInExport) || c.Operation != "GET "+customersExport {
		t.Errorf("containment = %+v, want invalidate_session for the export session", c)
	}
}

// Another application's session evidence for the watched feed: the rows
// name the session source of the bookings app. The detector uses none of them,
// rejects the report, shows the rule-based report and its own unknowns,
// and offers no invalidation.
func TestSignInRefusesAnotherSourcesSessions(t *testing.T) {
	s, f, inc := signInWithContainment(t)
	h := s.harness
	other := map[string]any{"name": "bookings-app", "service": "nw-bookings", "environment": "production"}
	h.evidence.setRows(signInRowsOf(other))
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()

	rec := h.record(inc.ID)
	r := rec.Jobs[0].Result
	if r.Verification != cases.Rejected || !slices.Contains(r.Problems, problemSessionSource) {
		t.Fatalf("result = %+v, want rejected with %s", r, problemSessionSource)
	}
	d, codes := detectorUnknowns(t, rec)
	if d.Source != report.SourceDeterministic || d.Assessment != report.AssessmentSessionsUnknown || d.SessionsStarted.Sessions != 0 ||
		len(d.FollowedSessions) != 0 || d.ReviewSession != "" || d.Review != nil {
		t.Errorf("displayed = %+v", d)
	}
	want := []string{unknownSessionSource, unknownSessionSource, unknownSessionSource, unknownSessionSource, unknownFewerSessions}
	if !slices.Equal(codes, want) {
		t.Errorf("unknowns = %v, want %v", codes, want)
	}
	if text := d.DetectorUnknowns[0].Text; !strings.Contains(text, "Evidence E2 holds sessions of the session source bookings-app for nw-bookings") {
		t.Errorf("first unknown = %q", text)
	}
	if _, ok := signInReviewTarget(rec); ok {
		t.Error("the case offers a review target")
	}

	s.w.runContainment(ctx)
	if c := h.record(inc.ID).Containment; c == nil || c.State != cases.ContainmentNone {
		t.Errorf("containment = %+v, want evaluated with nothing offered", c)
	}
	if len(f.calls()) != 0 {
		t.Error("the responder ran")
	}
	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if v.Containment != nil || !slices.Contains(v.Problems, problemSessionSource) ||
		!slices.ContainsFunc(v.Unknowns, func(u string) bool { return strings.HasPrefix(u, "3 sign-ins succeeded") }) {
		t.Errorf("case view: containment %+v, problems %v, unknowns %v", v.Containment, v.Problems, v.Unknowns)
	}
}

// quietRows are the rows of a job that listed n sessions of familiar
// accounts and followed each of them, all from the demo app's source.
func quietRows(n int) []client.OperatorEvidence {
	win := []map[string]any{{"start": atMinute(70), "end": atMinute(71)}}
	signal := map[string]any{"code": "baseline_sign_in_failures", "service": demoApp, "environment": "production",
		"window_start": atMinute(70), "window_end": atMinute(71), "observed_requests": 2844, "expected_requests": 1, "operation": signInOp}
	rows := []client.OperatorEvidence{row(1, "", "ok", "complete", json.RawMessage(`{}`), signal, map[string]any{"signal": signal})}
	entries, private := []map[string]any{}, []map[string]any{}
	for i := range n {
		e := map[string]any{"session_ref": signInSessionRef(i + 1), "account_ref": signInAccountOf(i + 1), "started_at": atMinute(70),
			"earlier_sessions": 100}
		entries = append(entries, e)
		p := map[string]any{"source": "demo-app", "request_ref": fmt.Sprintf("signin-%d", i+1), "region_ref": "fly-iad"}
		for k, v := range e {
			p[k] = v
		}
		private = append(private, p)
	}
	rows = append(rows, row(2, report.ToolSessionsStarted, "ok", "complete",
		rawJSON(map[string]any{"args": map[string]any{}, "effective": map[string]any{"windows": win}}),
		map[string]any{"windows": win, "sessions": n, "listed": n, "entries": entries},
		map[string]any{"session_source": demoSessionSource, "windows": win, "sessions": n, "listed": n, "entries": private}))
	for i := range n {
		ref := signInSessionRef(i + 1)
		read := map[string]any{"operation_ref": "O1", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0, "rows": 0, "distinct_records": 0}
		privateRead := map[string]any{"operation": "GET " + accountRoute, "requests_without_record_refs": 0}
		for k, v := range read {
			privateRead[k] = v
		}
		strict := map[string]any{"session_ref": ref, "account_ref": signInAccountOf(i + 1), "started_at": atMinute(70), "requests": 1,
			"operations": []map[string]any{read}, "earlier_sessions": 100,
			"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": 100, "requests": 100}}}
		operator := map[string]any{"source": "demo-app", "session_source": demoSessionSource, "session_ref": ref,
			"account_ref": signInAccountOf(i + 1), "started_at": atMinute(70), "windows": win, "requests": 1,
			"operations": []map[string]any{privateRead}, "earlier_sessions": 100,
			"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": 100, "requests": 100, "operation": "GET " + accountRoute}}}
		rows = append(rows, row(3+i, report.ToolSessionActivity, "ok", "complete",
			rawJSON(map[string]any{"args": map[string]any{"session_ref": ref}, "effective": map[string]any{"session_ref": ref, "windows": win}}),
			strict, operator))
	}
	return rows
}

// Two sessions arrived for the three sign-ins that succeeded. The detector's
// unknown says so, and a report that calls the window quiet fails the
// check, although it followed every session that arrived.
func TestSignInFewerSessionsThanSignIns(t *testing.T) {
	s, _, inc := signInWithContainment(t)
	h := s.harness
	rows := quietRows(2)
	h.evidence.setRows(rows)
	items, _ := signInItems(inc.CaseID(), rows, sessionScope{service: demoApp, environment: "production"})
	quiet := report.DeterministicSignIn(report.BuildFacts(report.Signal{EvidenceID: "E1", SuccessfulSignIns: new(2)}, items))
	if quiet.Assessment != report.AssessmentNoUnusualSessions {
		t.Fatalf("the model's report = %+v, want a quiet one", quiet)
	}
	quiet.Source = report.SourceModel
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, quiet)))
	h.dispatch()

	rec := h.record(inc.ID)
	r := rec.Jobs[0].Result
	if r.Verification != cases.Rejected || !slices.Contains(r.Problems, "assessment") {
		t.Fatalf("result = %+v, want the quiet report rejected", r)
	}
	d, codes := detectorUnknowns(t, rec)
	if d.Assessment != report.AssessmentSessionsUnknown || !strings.HasPrefix(d.Summary, "3 sign-ins succeeded, but only 2 session records arrived.") ||
		!slices.Equal(codes, []string{unknownFewerSessions}) {
		t.Errorf("displayed %+v, unknowns %v", d, codes)
	}
	wantText := "3 sign-ins succeeded, but only 2 session records arrived. Nightwatch cannot determine what the users without a session record accessed."
	if d.DetectorUnknowns[0].Text != wantText || !slices.Contains(d.Unknowns, wantText) {
		t.Errorf("unknown = %q, report unknowns %q", d.DetectorUnknowns[0].Text, d.Unknowns)
	}
}

// A verified report names a session of the demo app's source, but the
// containment section names another application for the feed. The detector
// records why and offers no invalidation.
func TestSignInSessionOfAnotherAppOffersNothing(t *testing.T) {
	s, f, inc := signInWithContainment(t)
	s.w.containment.Apps[0].App = "nightwatch-demo"
	h := s.harness
	h.evidence.setRows(signInRows())
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()

	rec := h.record(inc.ID)
	d, codes := detectorUnknowns(t, rec)
	if rec.Jobs[0].Result.Verification != cases.Verified || d.Review == nil || !slices.Equal(codes, []string{unknownSessionApp}) ||
		!strings.Contains(d.DetectorUnknowns[0].Text, "which is not the application nightwatch-demo") {
		t.Fatalf("displayed %+v, unknowns %+v", d, d.DetectorUnknowns)
	}
	s.w.runContainment(ctx)
	if c := h.record(inc.ID).Containment; c == nil || c.State != cases.ContainmentNone || len(f.calls()) != 0 {
		t.Errorf("containment = %+v, want nothing offered", c)
	}
}

// At execution, the detector checks the session's source again: when the
// containment section names another application by then, nothing goes
// out.
func TestSessionContainmentRechecksTheSource(t *testing.T) {
	s, f, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	if status, body := s.approveTarget(id, reviewSession); status != 200 {
		t.Fatalf("approve = %d %s", status, body)
	}
	r := demoReview(reviewSession)
	r.Service = "nw-bookings"
	stubReview(t, r, true)
	s.clock.Advance(time.Second)
	s.w.executeContainment(ctx)
	if len(f.calls()) != 0 {
		t.Error("the responder ran")
	}
	if c := s.caseJSON("/v1/incidents/" + id).Containment; c == nil || c.State != ContainmentFailed || c.ErrorCode != cases.CodeTargetChanged {
		t.Errorf("card = %+v", c)
	}
}
