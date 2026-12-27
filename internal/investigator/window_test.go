package investigator

import (
	"encoding/json"
	"slices"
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

// gatherWith calls match_jobs for w and the other required tools for the
// signal window.
func (e *env) gatherWith(w windowArgs) fake.Step {
	return toolTurn(
		call("w1", toolMatchJobs, w),
		call("w2", toolSummarizeExposure, e.window()),
		call("w3", toolCheckAdvisory, e.window()),
	)
}

// wantMissingMatchJobs checks that the submission was refused because
// match_jobs has not answered for the signal window.
func wantMissingMatchJobs(t *testing.T, p *fake.Provider) {
	t.Helper()
	reqs := p.Requests()
	if len(reqs) < 3 {
		t.Fatalf("model got %d requests, want at least 3", len(reqs))
	}
	results := lastResults(t, reqs[2])
	var msg struct {
		Error   string   `json:"error"`
		Missing []string `json:"missing"`
	}
	if len(results) != 1 || json.Unmarshal(results[0].Content, &msg) != nil ||
		msg.Error != "required_evidence_missing" || !slices.Equal(msg.Missing, []string{toolMatchJobs}) {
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
	p.Push(e.gatherWith(e.syncOnlyWindow()), submit("s1", s))

	res, _ := e.run(e.job("job-narrow", RoleExpert))

	wantMissingMatchJobs(t, p)
	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
}

func TestNarrowWindowThenOutageFetchesTheSignalWindow(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gatherWith(e.syncOnlyWindow()), fake.Step{Err: errUnavailable()})

	res, _ := e.run(e.job("job-narrow-outage", RoleExpert))

	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
	if res.Usage.ToolCalls != 4 {
		t.Errorf("tool calls = %d; the fallback must fetch match_jobs for the signal window and reuse the rest", res.Usage.ToolCalls)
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
	p.Push(e.gatherWith(e.emptyWindow()), submit("s1", s))

	res, _ := e.run(e.job("job-empty", RoleExpert))

	wantMissingMatchJobs(t, p)
	wantFallback(t, res, reasonModelError)
	wantSignalAttribution(t, res)
}

func TestClampedWindowIsNotAFact(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	wide := windowArgs{WindowStart: e.minute.Add(-time.Minute), WindowEnd: e.minute.Add(2 * time.Minute)}
	p.Push(e.gatherWith(wide), fake.Step{Err: errUnavailable()})

	res, _ := e.run(e.job("job-clamped", RoleExpert))

	// The grant clamps the wide window to the signal window, but the
	// envelope only says it clamped, so the fallback asks again.
	wantSignalAttribution(t, res)
	if res.Usage.ToolCalls != 4 {
		t.Errorf("tool calls = %d, want 4", res.Usage.ToolCalls)
	}
}
