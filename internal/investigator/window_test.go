package investigator

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The three tests below repeat probes that once let a model-chosen window
// stand in for the signal window. In the attack minute the crawl runs in
// the first 30 seconds, and sync requests come every 4 seconds.

// syncOnlyWindow holds 4 sync requests and none of the crawl.
func (e *env) syncOnlyWindow() windowArgs {
	return windowArgs{WindowStart: e.minute.Add(30 * time.Second), WindowEnd: e.minute.Add(time.Minute)}
}

// emptyWindow holds no requests at all.
func (e *env) emptyWindow() windowArgs {
	return windowArgs{WindowStart: e.minute.Add(50 * time.Second), WindowEnd: e.minute.Add(time.Minute)}
}

// openWith calls match_jobs for w and compare_activity for the signal
// window, and then asks for the other required tools.
func (e *env) openWith(w windowArgs) []fake.Step {
	return []fake.Step{
		toolTurn(call("w1", toolMatchJobs, w), call("w2", toolCompareActivity, e.window())),
		toolTurn(call("w3", toolSummarizeExposure, e.window()), call("w4", toolCheckAdvisory, e.window())),
	}
}

// wantClosedOpening checks that match_jobs has not answered for the signal
// window: the recipe refuses the turn after the opening, and then the
// submission.
func wantClosedOpening(t *testing.T, p *fake.Provider) {
	t.Helper()
	reqs := p.Requests()
	if len(reqs) < 4 {
		t.Fatalf("model got %d requests, want at least 4", len(reqs))
	}
	for _, r := range lastResults(t, reqs[2]) {
		if !r.IsError || !strings.Contains(string(r.Content), "first_tool_required") {
			t.Errorf("call %s after the opening = %s", r.CallID, r.Content)
		}
	}
	results := lastResults(t, reqs[3])
	var msg struct {
		Error   string   `json:"error"`
		Missing []string `json:"missing"`
	}
	if len(results) != 1 || json.Unmarshal(results[0].Content, &msg) != nil || msg.Error != "required_evidence_missing" ||
		!slices.Equal(msg.Missing, []string{toolMatchJobs, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("submission answer = %+v", results)
	}
}

// wantSignalAttribution checks that the final report rests on match_jobs
// for the signal window: 12 sync requests matched, 30 crawl requests not.
func wantSignalAttribution(t *testing.T, res Result) {
	t.Helper()
	if res.Report == nil || res.Report.Assessment != report.AssessmentSuspectedMisuse ||
		res.Report.Attribution != (report.Attribution{MatchedRequests: 12, UnmatchedRequests: 30, Coverage: report.CoverageComplete}) {
		t.Fatalf("report = %+v", res.Report)
	}
}

func TestNarrowWindowCannotAttributeTheCrawl(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	s := attackSubmission()
	s.Assessment = report.AssessmentAttributed
	s.Summary = "Signed job receipts account for every request."
	s.RecommendedAction.Type = report.ActionReviewProviderGuidance
	s.Attribution = report.Attribution{MatchedRequests: 4, Coverage: report.CoverageComplete}
	p.Push(append(e.openWith(e.syncOnlyWindow()), submit("s1", s))...)

	res, _ := e.run(e.job("job-narrow", RoleExpert))

	wantClosedOpening(t, p)
	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
}

func TestNarrowWindowThenOutageFetchesTheSignalWindow(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(append(e.openWith(e.syncOnlyWindow()), fake.Step{Err: errUnavailable()})...)

	res, _ := e.run(e.job("job-narrow-outage", RoleExpert))

	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
	if res.Usage.ToolCalls != 5 {
		t.Errorf("tool calls = %d, want the opening pair and the fallback's 3, match_jobs for the signal window among them", res.Usage.ToolCalls)
	}
}

func TestEmptyWindowCannotClearTheSignal(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	s := attackSubmission()
	s.Assessment = report.AssessmentNoIssueObserved
	s.Summary = "The evidence shows no requests in the window."
	s.RecommendedAction.Type = report.ActionReviewProviderGuidance
	s.Attribution = report.Attribution{Coverage: report.CoverageComplete}
	p.Push(append(e.openWith(e.emptyWindow()), submit("s1", s))...)

	res, _ := e.run(e.job("job-empty", RoleExpert))

	wantClosedOpening(t, p)
	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
}

func TestClampedWindowIsNotAFact(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	wide := windowArgs{WindowStart: e.minute.Add(-time.Minute), WindowEnd: e.minute.Add(2 * time.Minute)}
	p.Push(append(e.openWith(wide), fake.Step{Err: errUnavailable()})...)

	res, _ := e.run(e.job("job-clamped", RoleExpert))

	// The grant clamps the wide window to the signal window, but the
	// envelope only says it clamped, so the fallback asks again.
	wantSignalAttribution(t, res)
	if res.Usage.ToolCalls != 5 {
		t.Errorf("tool calls = %d, want 5", res.Usage.ToolCalls)
	}
}

func TestFewerRequestsThanTheSignalNeedReview(t *testing.T) {
	e := newEnv(t, setup{})
	e.seedSyncOnly()

	res, _ := e.run(e.job("job-short", RoleExpert))

	wantFallback(t, res, reasonNotConnected)
	r := res.Report
	if r.Assessment != report.AssessmentInsufficientEvidence || r.RecommendedAction.Type != report.ActionPreserveAndEscalate ||
		r.Attribution != (report.Attribution{MatchedRequests: 12, Coverage: report.CoverageComplete}) {
		t.Errorf("report = %+v", r)
	}
}

func TestShortfallRefusesAttributedAndObserve(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedSyncOnly()
	s := attackSubmission()
	s.Assessment = report.AssessmentAttributed
	s.Summary = "Signed job receipts account for every request."
	s.RecommendedAction.Type = report.ActionObserve
	s.Attribution = report.Attribution{MatchedRequests: 12, Coverage: report.CoverageComplete}
	p.Push(e.gather(submit("s1", s))...)

	res, _ := e.run(e.job("job-short-model", RoleExpert))

	results := lastResults(t, p.Requests()[3])
	if len(results) != 1 || !strings.Contains(string(results[0].Content),
		`"field":"assessment","message":"must be insufficient_evidence, because the evidence for the signal window holds fewer requests than the signal counted"`) {
		t.Errorf("rejection = %+v", results)
	}
	wantFallback(t, res, reasonModelError)
	if res.Report.Assessment != report.AssessmentInsufficientEvidence {
		t.Errorf("fallback assessment = %s", res.Report.Assessment)
	}
}

// unavailableOnce answers the first match_jobs call as the evidence service
// does when its store fails, and passes every other call through.
type unavailableOnce struct {
	matchJobs atomic.Int32
}

func (u *unavailableOnce) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/v1/tools/"+toolMatchJobs && u.matchJobs.Add(1) == 1 {
		body := `{"status":"missing","evidence_id":"","collected_at":"2026-12-27T03:43:00Z","coverage":"not_applicable","truncated":false,` +
			`"data":{},"gaps":[{"code":"evidence_unavailable","detail":"The evidence store did not answer or did not record the call."}],` +
			`"error_code":"evidence_unavailable"}`
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestUnavailableStoreIsNotAnAnswer(t *testing.T) {
	tr := &unavailableOnce{}
	p := fake.New()
	e := newEnv(t, setup{provider: p, evidenceHTTP: &http.Client{Transport: tr}})
	e.seedAttack()
	p.Push(append(e.openWith(e.window()), submit("s1", attackSubmission()))...)

	res, _ := e.run(e.job("job-store-down", RoleExpert))

	wantClosedOpening(t, p)
	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
	if n := tr.matchJobs.Load(); n != 2 {
		t.Errorf("match_jobs ran %d times, want 2: the fallback asks once more", n)
	}
}
