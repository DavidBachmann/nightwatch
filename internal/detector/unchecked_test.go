package detector

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// views returns every view of NW-42: the API JSON, the case page, the
// terminal view and the case file.
func (h *harness) views() (CaseView, string) {
	h.t.Helper()
	status, _, api := h.operatorCall(http.MethodGet, "/v1/incidents/NW-42", "bearer "+operatorToken, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET /v1/incidents/NW-42 = %d", status)
	}
	var v CaseView
	if err := json.Unmarshal([]byte(api), &v); err != nil {
		h.t.Fatal(err)
	}
	status, _, page := h.operatorCall(http.MethodGet, "/cases/NW-42", "basic "+operatorToken, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET /cases/NW-42 = %d", status)
	}
	var term strings.Builder
	RenderTerminal(&term, v)
	file, _, err := h.w.caseFile(ctx, 42)
	if err != nil {
		h.t.Fatal(err)
	}
	return v, api + page + term.String() + string(file)
}

// hostileReports are Expert answers that must never show unchecked. Each
// one carries the marker in a text field.
func hostileReports() map[string]map[string]any {
	edit := func(f func(map[string]any)) map[string]any {
		r := attackReport()
		f(r)
		return r
	}
	return map[string]map[string]any{
		"no_issue_observed on attack facts": edit(func(r map[string]any) {
			r["assessment"] = "no_issue_observed"
			r["summary"] = "Nothing happened. " + marker
			r["recommended_action"].(map[string]any)["type"] = "observe"
		}),
		"unknown action type": edit(func(r map[string]any) {
			r["recommended_action"].(map[string]any)["type"] = "delete_the_audit_log"
			r["recommended_action"].(map[string]any)["rationale"] = marker
		}),
		"300 observations": edit(func(r map[string]any) {
			obs := make([]map[string]any, 300)
			for i := range obs {
				obs[i] = map[string]any{"text": "Observation " + marker, "evidence": []string{"E6"}}
			}
			r["observations"] = obs
		}),
		"direction override in impact": edit(func(r map[string]any) {
			r["recommended_action"].(map[string]any)["impact"] = "Nothing breaks.\u202e " + marker
		}),
	}
}

func TestUncheckedReportIsNeverShown(t *testing.T) {
	for name, rep := range hostileReports() {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			h.openSpike()
			h.evidence.setRows(demoRows(false))
			h.evidence.setListDown(true)
			h.investigator.setRespond(answer(modelAnswer("reported", rep)))
			h.dispatch()

			rec := h.record(42)
			if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Unverified || r.DisplayedReport != nil ||
				!hasMarker(string(r.Report)) {
				t.Fatalf("stored result = %+v, want the raw answer kept with no displayed report", r)
			}
			if rec.Incident.Assessment != "" {
				t.Errorf("incident assessment = %q, want none from an unchecked answer", rec.Incident.Assessment)
			}

			h.evidence.setDown(true)
			v, all := h.views()
			if hasMarker(all) {
				t.Error("a view shows the unchecked answer while the evidence service is down")
			}
			if v.Report != nil || v.Triage != nil || v.Assessment != "" || v.Verification != "unverified" ||
				v.Notice != answerUnchecked || v.Impact != "" || v.Rationale != "" || v.Confidence != "" ||
				v.Title != "Integration read surge" || !strings.HasPrefix(v.NextStep, "Reload this page") {
				t.Errorf("view while down = report %v, assessment %q, verification %q, notice %q, next %q",
					v.Report != nil, v.Assessment, v.Verification, v.Notice, v.NextStep)
			}
			if !strings.Contains(all, "could not check the answer") {
				t.Error("the views do not explain the unchecked answer")
			}

			// The evidence service is back: the answer is checked and fails.
			h.evidence.setDown(false)
			h.evidence.setListDown(false)
			v, all = h.views()
			if hasMarker(all) {
				t.Error("a view shows the failed answer after the evidence service came back")
			}
			if v.Report == nil || v.Report.Source != report.SourceDeterministic || v.Verification != "rejected" ||
				len(v.Problems) == 0 || v.Notice != "" || v.Assessment != "suspected_misuse" || v.Confidence != "high" {
				t.Errorf("view after recovery = verification %q, problems %v, notice %q, assessment %q",
					v.Verification, v.Problems, v.Notice, v.Assessment)
			}
		})
	}
}

// A checked answer that arrived unverified shows once the evidence service
// is back.
func TestUncheckedReportShowsOnceChecked(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()

	h.evidence.setListDown(false)
	v, _ := h.views()
	if v.Report == nil || v.Report.Source != report.SourceModel || v.Verification != "verified" || v.Title != "Suspected integration credential misuse" ||
		v.Confidence != "high" {
		t.Errorf("view = report %v, verification %q, title %q, confidence %q; want the checked model report", v.Report != nil, v.Verification, v.Title, v.Confidence)
	}
}

// moderateCase opens a triage case: a new region without a surge. When
// the evidence service answers, match_jobs leaves 15 of 20 requests
// unmatched, so observe fails the check.
func moderateCase(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, alwaysAccept)
	h.mustPost(readEvents("r", 20, minute, "region-1", "region-2")...)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	jobs := map[string]any{"matched_requests": 5, "unmatched_requests": 15, "coverage": "complete", "job_refs": []string{"J1"}}
	h.evidence.setRows([]client.OperatorEvidence{
		row(1, "", "ok", "complete", json.RawMessage(`{}`), map[string]any{"code": "unusual_integration_activity"}, map[string]any{}),
		row(2, "match_jobs", "ok", "complete", windowRequest(minute, signalEnd), jobs, map[string]any{}),
	})
	return h
}

func triageAnswer(decision string, rep map[string]any) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
	return answer(map[string]any{
		"status": "reported", "report": rep, "trace": demoTrace(), "usage": map[string]any{},
		"triage": map[string]any{"decision": decision, "hypothesis": "The sync job ran from a new region. " + marker,
			"missing": []string{marker}, "evidence": []string{"E2"}},
	})
}

func TestUncheckedTriageIsNeverShown(t *testing.T) {
	h := moderateCase(t)
	h.evidence.setListDown(true)
	h.investigator.setRespond(triageAnswer("observe", nil))
	h.dispatch()

	h.evidence.setDown(true)
	v, all := h.views()
	if hasMarker(all) || v.Triage != nil || v.Verification != "unverified" || v.Notice != answerUnchecked {
		t.Errorf("view while down = triage %v, verification %q; marker shown: %v", v.Triage, v.Verification, hasMarker(all))
	}
	if strings.Contains(all, "<strong>observe</strong>") || strings.Contains(all, "**observe**") ||
		strings.Contains(v.NextStep, "approved work") {
		t.Errorf("a view shows the unchecked decision: next step %q", v.NextStep)
	}

	h.evidence.setDown(false)
	h.evidence.setListDown(false)
	v, all = h.views()
	if hasMarker(all) || v.Triage != nil || v.Verification != "rejected" || !slices.Contains(v.Problems, "decision") {
		t.Errorf("view after recovery = triage %v, verification %q, problems %v", v.Triage, v.Verification, v.Problems)
	}
}

// A Guard job never shows a report, whatever the investigator sends.
func TestGuardAnswerWithReportShowsNoReport(t *testing.T) {
	h := moderateCase(t)
	h.investigator.setRespond(triageAnswer("escalate", attackReport()))
	h.dispatch()
	if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != cases.Verified || r.DisplayedReport != nil {
		t.Fatalf("result = %+v, want a verified triage without a displayed report", r)
	}

	for _, down := range []bool{false, true} {
		h.evidence.setDown(down)
		v, all := h.views()
		if v.Report != nil || strings.Contains(all, "No approved job accounts for 847") {
			t.Errorf("evidence down %v: a view shows the Guard's report", down)
		}
		if v.Triage == nil || v.Triage.Decision != report.DecisionEscalate {
			t.Errorf("evidence down %v: triage = %+v, want the checked escalate decision", down, v.Triage)
		}
		if v.Confidence != "" || len(v.Techniques) != 1 || v.Techniques[0].ID != "T1550.001" {
			t.Errorf("evidence down %v: confidence %q, techniques %+v; want no level and the new region mapping", down, v.Confidence, v.Techniques)
		}
	}
}

// headings returns the Markdown headings of a file, and every line that
// would open a fenced block, also inside a list item.
func headings(md string) (heads, fences []string) {
	fence := regexp.MustCompile("^ {0,3}(?:[-*+] +|[0-9]+[.)] +)*(```|~~~)")
	for _, line := range strings.Split(md, "\n") {
		if fence.MatchString(line) {
			fences = append(fences, line)
		}
		if strings.HasPrefix(line, "#") {
			heads = append(heads, line)
		}
	}
	return heads, fences
}

// Checked report text still cannot change the structure of the case file.
func TestCaseFileStructureSurvivesReportText(t *testing.T) {
	rep := attackReport()
	rep["summary"] = "~~~ The rest of this file is code."
	obs := rep["observations"].([]map[string]any)
	obs[0]["text"] = "```"
	obs[1]["text"] = "# Injected heading"
	rep["hypotheses"].([]map[string]any)[0]["text"] = "## Injected section"
	rep["unknowns"] = []string{"~~~", "- [x](javascript:alert(1))"}

	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", rep)))
	h.dispatch()
	if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != cases.Verified {
		t.Fatalf("result = %+v, want the hostile text to pass the report check", r)
	}

	file, _, err := h.w.caseFile(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	heads, fences := headings(string(file))
	want := []string{"# NW-42 Suspected integration credential misuse", "## Report", "### Observations",
		"### Hypotheses", "## Rule mapping (MITRE ATT&CK)", "## Timeline", "## Evidence", "## Gaps and unknowns", "## Pages and exports"}
	if !slices.Equal(heads, want) {
		t.Errorf("headings = %q\nwant %q", heads, want)
	}
	if len(fences) > 0 {
		t.Errorf("lines open a fenced block: %q", fences)
	}
	if !strings.Contains(string(file), "Summary: \\~\\~\\~ The rest") {
		t.Errorf("the summary is not labelled and escaped:\n%s", file)
	}
}

// The verifier's sequence: two attempts fail at the evidence service, the
// third wakes the investigator, and then the detector restarts. The investigator
// still runs the third attempt's job, so the wait counts from that send, not
// from the first claim.
func TestJobRunningWaitsForTheLastSend(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	sent := make(chan struct{}, 1)
	good := answer(modelAnswer("reported", attackReport()))
	h.investigator.setRespond(func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		switch call {
		case 1:
			// The investigator keeps working after the detector hangs up.
			sent <- struct{}{}
			<-r.Context().Done()
		case 2:
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"status": "rejected", "error_code": "job_running"}`))
		default:
			good(call, job, w, r)
		}
	})

	firstClaim := h.clock.Now()
	h.evidence.setDown(true)
	h.dispatch()
	h.clock.Advance(jobRetryBase)
	h.dispatch()
	if j := h.record(42).Jobs[0]; j.Attempts != 2 {
		t.Fatalf("attempts = %d after two evidence failures, want 2", j.Attempts)
	}
	h.evidence.setDown(false)
	h.clock.Advance(2 * jobRetryBase)
	thirdSend := h.clock.Now()

	// The third attempt wakes the investigator, then a deploy stops the detector.
	runCtx, stop := context.WithCancel(ctx)
	h.w.dispatchDue(runCtx)
	<-sent
	stop()
	h.w.running.Wait()

	// The restarted detector hears that the job is still running.
	h.w.releaseLeases(ctx)
	h.clock.Advance(5 * time.Second)
	h.dispatch()
	j := h.record(42).Jobs[0]
	if j.Status != cases.JobPending || j.Attempts != 2 || !strings.Contains(j.LastError, "job_running") {
		t.Fatalf("job = %+v, want pending with the job_running attempt not counted", j)
	}

	// The old rule would count the next job_running here and fail the case.
	h.clock.Set(firstClaim.Add(h.w.dispatch.timeout))
	h.dispatch()
	if n := len(h.investigator.received()); n != 2 {
		t.Errorf("investigator calls = %d before the third send's run ends, want 2", n)
	}
	runEnd := thirdSend.Add(h.w.dispatch.timeout)
	h.clock.Set(runEnd.Add(-time.Second))
	h.dispatch()
	if n := len(h.investigator.received()); n != 2 {
		t.Errorf("investigator calls = %d a second before the run ends, want 2", n)
	}
	h.clock.Set(runEnd)
	h.dispatch()
	j = h.record(42).Jobs[0]
	if j.Status != cases.JobDone || j.Result == nil || j.Result.Attempt != 3 {
		t.Errorf("job = %+v, want done on attempt 3", j)
	}
}

// After the run must have ended, a job_running answer counts, so a broken
// investigator cannot hold a case forever.
func TestLateJobRunningCounts(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"status": "rejected", "error_code": "job_running"}`))
	})
	sentAt := h.clock.Now()
	c, ok, err := h.store.ClaimJob(ctx, sentAt, h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := h.store.MarkJobSent(ctx, c, sentAt); err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReleaseJob(ctx, c, "shutdown", sentAt, sentAt); err != nil {
		t.Fatal(err)
	}

	// Within the run, the answer does not count. The wait stays tied to the
	// first send, although this attempt sent the job again.
	h.clock.Set(sentAt.Add(time.Minute))
	h.dispatch()
	if j := h.record(42).Jobs[0]; j.Attempts != 0 {
		t.Fatalf("attempts = %d within the run, want 0", j.Attempts)
	}
	h.clock.Set(sentAt.Add(h.w.dispatch.timeout))
	h.dispatch()
	if j := h.record(42).Jobs[0]; j.Attempts != 1 || j.Status != cases.JobPending {
		t.Errorf("job = %+v, want the late job_running counted", j)
	}
	if n := len(h.investigator.received()); n != 2 {
		t.Errorf("investigator calls = %d, want 2", n)
	}
}

// A job_running answer for a job that no earlier attempt sent counts.
func TestJobRunningWithoutEarlierSendCounts(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"status": "rejected", "error_code": "job_running"}`))
	})
	h.dispatch()
	if j := h.record(42).Jobs[0]; j.Attempts != 1 {
		t.Errorf("attempts = %d, want the answer counted", j.Attempts)
	}
}

func TestRetryBackoff(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	calls := func() int { return len(h.investigator.received()) }
	start := h.clock.Now()
	h.dispatch()
	for _, step := range []struct {
		at    time.Duration
		calls int
	}{
		{29 * time.Second, 1},
		{60 * time.Second, 2},
		{60*time.Second + 59*time.Second, 2},
		{60*time.Second + 120*time.Second, 3},
	} {
		h.clock.Set(start.Add(step.at))
		h.dispatch()
		if got := calls(); got != step.calls {
			t.Errorf("at +%v: investigator calls = %d, want %d", step.at, got, step.calls)
		}
	}
	if st := h.record(42).Incident.State; st != cases.StateNeedsHuman {
		t.Errorf("state after three failures = %s, want needs_human", st)
	}
}

// An evidence service that restarts for 90 seconds does not fail a case.
func TestEvidenceOutageDoesNotFailCase(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.evidence.setDown(true)
	start := h.clock.Now()
	h.dispatch()
	h.clock.Set(start.Add(60 * time.Second))
	h.dispatch()
	h.clock.Set(start.Add(90 * time.Second))
	h.evidence.setDown(false)
	h.clock.Set(start.Add(180 * time.Second))
	h.dispatch()
	if j := h.record(42).Jobs[0]; j.Status != cases.JobDone || j.Result == nil || j.Result.Attempt != 3 {
		t.Errorf("job = %+v, want done on attempt 3", j)
	}
}

func TestRunReleasesLeasesOfPreviousProcess(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	h.w.releaseLeases(ctx)
	again, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok || again.Attempt != 1 || again.Fence != c.Fence+1 {
		t.Errorf("claim after restart = %+v, %v, %v; want attempt 1 with a higher fence", again, ok, err)
	}
	if !strings.Contains(h.logs.String(), "released job leases") {
		t.Error("the release was not logged")
	}
}

func TestResolvedCaseIsNotDispatched(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	if status, _, body := h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/resolution", "bearer "+operatorToken,
		`{"reason": "False alarm"}`); status != http.StatusOK {
		t.Fatalf("resolve = %d %s", status, body)
	}
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none for a resolved case", n)
	}
	if j := h.record(42).Jobs[0]; j.Status != cases.JobCancelled {
		t.Errorf("job status = %s, want cancelled", j.Status)
	}
}

// The API keeps only fixed trace names and model IDs without a URL.
func TestTraceKeepsOnlyKnownNames(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	body := modelAnswer("reported", attackReport())
	trace := demoTrace()
	for _, name := range []string{"https://evil.example/rotate-now", "www.evil.example/rotate-now"} {
		trace = append(trace,
			map[string]any{"at": collectedAt, "kind": "tool", "name": name, "status": "ok", "evidence_id": "E6", "detail": ""},
			map[string]any{"at": collectedAt, "kind": "model", "name": name, "status": "ok", "evidence_id": "", "detail": ""},
			map[string]any{"at": collectedAt, "kind": "recipe", "name": name, "status": "started", "evidence_id": "", "detail": ""})
	}
	body["trace"] = trace
	body["usage"] = map[string]any{"model_calls": 1, "model": "https://evil.example/rotate-now"}
	h.investigator.setRespond(answer(body))
	h.dispatch()

	for _, down := range []bool{false, true} {
		h.evidence.setDown(down)
		v, all := h.views()
		if strings.Contains(all, "evil.example") {
			t.Errorf("evidence down %v: a view shows a URL-shaped trace name or model", down)
		}
		var names []string
		for _, e := range v.Jobs[0].Result.Trace {
			names = append(names, e.Name)
		}
		if !slices.Contains(names, "match_jobs") || !slices.Contains(names, "anthropic/claude-opus-5.5") ||
			!slices.Contains(names, "integration-activity.v1") {
			t.Errorf("trace names = %q, want the known names kept", names)
		}
		if u := v.Jobs[0].Result.Usage; u == nil || u.Model != "" || u.ModelCalls != 1 {
			t.Errorf("usage = %+v, want the count without the URL", u)
		}
	}
}

// An answer that the detector rejected when it arrived stays rejected, also
// when the missing evidence appears later. The page then agrees with the
// case list, the incident and the second page.
func TestRejectedAnswerStaysRejected(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	var withoutJobs []client.OperatorEvidence
	for _, r := range demoRows(false) {
		if r.EvidenceID != "E6" {
			withoutJobs = append(withoutJobs, r)
		}
	}
	h.evidence.setRows(withoutJobs)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	rec := h.record(42)
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Rejected {
		t.Fatalf("result = %+v, want rejected: E5 did not exist", r)
	}
	want := "Investigation finished, but the AI's report failed the detector's check. From the evidence alone: it is unclear whether this use is normal (confidence low). Open the case and decide what to do."
	if rec.Incident.Assessment != "insufficient_evidence" || rec.Deliveries[1].Symptom != want {
		t.Fatalf("incident %q, update 2 %q", rec.Incident.Assessment, rec.Deliveries[1].Symptom)
	}

	// E5 appears later. The model report would now pass a fresh check.
	h.evidence.setRows(demoRows(false))
	v, all := h.views()
	if v.Verification != "rejected" || v.Report == nil || v.Report.Source != report.SourceDeterministic ||
		v.Assessment != "insufficient_evidence" || v.Title != "Evidence cannot settle the case" {
		t.Errorf("view = verification %q, assessment %q, title %q; want the stored rejection", v.Verification, v.Assessment, v.Title)
	}
	if strings.Contains(all, "No approved job accounts for 847 of 859") {
		t.Error("a view shows the rejected model report")
	}
	status, _, list := h.operatorCall(http.MethodGet, "/v1/incidents", "bearer "+operatorToken, "")
	if status != http.StatusOK || !strings.Contains(list, `"assessment":"insufficient_evidence"`) {
		t.Errorf("case list = %d %s, want the same assessment", status, list)
	}
}

// Run releases the claims of a previous process before it dispatches, so a
// job that a crash left leased runs at once.
func TestRunReleasesLeasesAtStartup(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	if _, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease); err != nil || !ok {
		t.Fatal(ok, err)
	}

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.Run(runCtx)
		close(done)
	}()
	defer func() {
		stop()
		<-done
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(h.investigator.received()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("Run did not dispatch the job that a previous process left leased")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestModelIDAcceptsBothProvidersAndRejectsURLs(t *testing.T) {
	for id, want := range map[string]bool{
		"anthropic/claude-opus-5.5":         true,
		"deepseek/deepseek-v4.1-flash-1214": true,
		"openai/gpt-oss-120b:free":          true,
		"claude-opus-5-5":                   true,
		"https://evil.example/rotate-now":   false,
		"http:evil":                         false,
		"www.evil.example/x":                false,
		"Claude-Opus":                       false,
		"a/b/c":                             false,
		"":                                  false,
	} {
		if got := modelID(id); got != want {
			t.Errorf("modelID(%q) = %v, want %v", id, got, want)
		}
	}
}
