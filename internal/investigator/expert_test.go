package investigator

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// entries returns the trace entries of one kind.
func entries(res Result, kind string) []TraceEntry {
	var out []TraceEntry
	for _, e := range res.Trace {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func statuses(es []TraceEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Status
	}
	return out
}

// lastResults returns the tool results in the last message of a request.
func lastResults(t *testing.T, req model.Request) []model.ToolResult {
	t.Helper()
	m := req.Messages[len(req.Messages)-1]
	if m.Role != model.RoleUser {
		t.Fatalf("last message role = %s", m.Role)
	}
	var out []model.ToolResult
	for _, p := range m.Parts {
		if r, ok := p.(model.ToolResult); ok {
			out = append(out, r)
		}
	}
	return out
}

func wantFallback(t *testing.T, res Result, reason string) {
	t.Helper()
	fb := entries(res, TraceFallback)
	if len(fb) != 1 || fb[0].Status != reason {
		t.Fatalf("fallback entries = %+v, want one with status %s", fb, reason)
	}
	if res.Status != StatusNeedsHuman || res.Report == nil || res.Report.Source != report.SourceDeterministic {
		t.Fatalf("status %s, report %+v; want needs_human with a deterministic report", res.Status, res.Report)
	}
	if res.ResponseModel != "" {
		t.Errorf("response model = %q; a fallback report credits no model", res.ResponseModel)
	}
}

// The result names the served model of the turn that submitted the
// accepted report, and only a plain model ID: a provider's response is
// untrusted.
func TestResultNamesTheResponseModel(t *testing.T) {
	for _, tt := range []struct{ served, want string }{
		{"anthropic/claude-opus-5.5-fallback", "anthropic/claude-opus-5.5-fallback"},
		{"", ""},
		{"<b>model</b>", ""},
		{strings.Repeat("m", 200), ""},
	} {
		p := fake.New()
		e := newEnv(t, setup{provider: p})
		e.seedAttack()
		last := submit("s1", attackSubmission())
		last.Response.Model = tt.served
		p.Push(e.gather(last)...)
		res, raw := e.run(e.job("job-model", RoleExpert))
		if res.Status != StatusReported || res.ResponseModel != tt.want {
			t.Errorf("served %q: result = %s, want response_model %q", tt.served, raw, tt.want)
		}
	}
}

func TestAttackScenarioReportsSuspectedMisuse(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gather(submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-attack", RoleExpert))

	if res.Status != StatusReported || res.Report == nil {
		t.Fatalf("result = %s", raw)
	}
	r := res.Report
	if r.Source != report.SourceModel || r.Assessment != report.AssessmentSuspectedMisuse {
		t.Errorf("source %s, assessment %s", r.Source, r.Assessment)
	}
	if want := (report.Attribution{MatchedRequests: 12, UnmatchedRequests: 30, Coverage: report.CoverageComplete}); r.Attribution != want {
		t.Errorf("attribution = %+v, want %+v", r.Attribution, want)
	}
	if res.Triage != nil {
		t.Errorf("triage = %+v", res.Triage)
	}
	if res.ResponseModel != expertModel {
		t.Errorf("response model = %q, want %q", res.ResponseModel, expertModel)
	}
	if res.Usage.ModelCalls != 3 || res.Usage.ToolCalls != 6 || res.Usage.InputTokens != 3000 || res.Usage.OutputTokens != 600 ||
		res.Usage.Model != expertModel {
		t.Errorf("usage = %+v", res.Usage)
	}
	if want := 3 * (1000*4.0 + 200*20.0) / 1e6; res.Usage.CostUSD < want-1e-12 || res.Usage.CostUSD > want+1e-12 {
		t.Errorf("cost = %v, want %v", res.Usage.CostUSD, want)
	}

	rec := entries(res, TraceRecipe)
	if len(rec) != 1 || rec[0].Name != RecipeActivity || !strings.Contains(rec[0].Detail, "prompt_version=expert.v7") {
		t.Errorf("recipe trace = %+v", rec)
	}
	tools := entries(res, TraceTool)
	ids := map[string]bool{}
	for _, te := range tools {
		if te.Status != "ok" || te.EvidenceID == "" {
			t.Errorf("tool trace %+v", te)
		}
		ids[te.EvidenceID] = true
	}
	if len(tools) != 6 || len(ids) != 6 {
		t.Errorf("tool trace = %+v", tools)
	}
	if got := statuses(entries(res, TraceValidation)); !slices.Equal(got, []string{"accepted"}) {
		t.Errorf("validation trace = %v", got)
	}
	if got := entries(res, TraceModel); len(got) != 3 || got[0].Status != "tool_use" || got[0].Name != expertModel ||
		got[0].Detail != "input_tokens=1000 output_tokens=200" {
		t.Errorf("model trace = %+v", got)
	}

	reqs := p.Requests()
	if len(reqs) != 3 {
		t.Fatalf("model got %d requests, want 3", len(reqs))
	}
	first := reqs[0]
	if first.Model != expertModel || first.MaxOutputTokens != expertMaxOutputTokens || first.System != expertPrompt {
		t.Errorf("request model %s, max tokens %d", first.Model, first.MaxOutputTokens)
	}
	var names []string
	for _, tl := range first.Tools {
		names = append(names, tl.Name)
	}
	if want := append(slices.Clone(allTools), toolCompareResponseShape, toolSubmitReport); !slices.Equal(names, want) {
		t.Errorf("tools = %v, want %v", names, want)
	}
	var opening struct {
		CaseID string `json:"case_id"`
		Signal Signal `json:"signal"`
	}
	if err := json.Unmarshal([]byte(first.Messages[0].Parts[0].(model.Text).Text), &opening); err != nil ||
		opening.CaseID != caseID || opening.Signal.EvidenceID != "E1" || opening.Signal.ObservedRequests != 42 {
		t.Errorf("first message = %+v, %v", opening, err)
	}

	var results []model.ToolResult
	for i, calls := range []int{2, 4} {
		next := reqs[i+1]
		turn := next.Messages[2*i+1]
		if turn.Role != model.RoleAssistant || string(turn.Replay.Data) != replayData || turn.Replay.Provider != "fake" || len(turn.Parts) != calls {
			t.Errorf("assistant turn %d was not passed back unchanged: %+v", i+1, turn)
		}
		results = append(results, lastResults(t, next)...)
	}
	if len(results) != 6 {
		t.Fatalf("got %d tool results, want 6", len(results))
	}
	for i, r := range results {
		if want := []string{"c1", "c2", "c3", "c4", "c5", "c6"}[i]; r.CallID != want || r.IsError {
			t.Errorf("result %d: call %s, error %t", i, r.CallID, r.IsError)
		}
		if strings.Contains(string(r.Content), "detail") {
			t.Errorf("result %s carries gap detail text: %s", r.CallID, r.Content)
		}
	}
	var jobs struct {
		Status string   `json:"status"`
		Data   jobsView `json:"data"`
	}
	if err := json.Unmarshal(results[0].Content, &jobs); err != nil || jobs.Status != "ok" ||
		jobs.Data.MatchedRequests != 12 || jobs.Data.UnmatchedRequests != 30 || jobs.Data.Coverage != "complete" ||
		!slices.Equal(jobs.Data.JobRefs, []string{"J1"}) {
		t.Errorf("match_jobs result = %s (%v)", results[0].Content, err)
	}

	if strings.Contains(string(raw), "REASONINGMARK") || strings.Contains(e.logs.String(), "REASONINGMARK") {
		t.Error("model reasoning reached the response or the log")
	}
}

func TestControlScenarioAttributesToApprovedJob(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	e.addBackfill()
	s := attackSubmission()
	s.Assessment = report.AssessmentAttributed
	s.Summary = "Signed job receipts account for all 42 requests through analytics-sync. A provider advisory still needs review."
	s.Observations[1].Text = "Signed job receipts account for every request, and coverage is complete."
	s.Hypotheses[0].Status = report.HypothesisSupported
	s.RecommendedAction = report.Action{Type: report.ActionReviewProviderGuidance, Rationale: "An advisory overlaps the window.",
		Impact: "No change to the integration.", Evidence: []string{"E2", "E4"}}
	s.Attribution = report.Attribution{MatchedRequests: 42, Coverage: report.CoverageComplete}
	p.Push(e.gather(submit("s1", s))...)

	res, raw := e.run(e.job("job-control", RoleExpert))

	if res.Status != StatusReported || res.Report.Assessment != report.AssessmentAttributed ||
		res.Report.Attribution != s.Attribution {
		t.Fatalf("result = %s", raw)
	}
}

func TestInventedEvidenceIDIsRepaired(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	bad := attackSubmission()
	bad.Observations[0].Evidence = []string{"E1", "E99"}
	p.Push(e.gather(submit("s1", bad), submit("s2", attackSubmission()))...)

	res, raw := e.run(e.job("job-repair", RoleExpert))

	if res.Status != StatusReported || res.Report.Source != report.SourceModel {
		t.Fatalf("result = %s", raw)
	}
	if got := statuses(entries(res, TraceValidation)); !slices.Equal(got, []string{"rejected", "accepted"}) {
		t.Errorf("validation trace = %v", got)
	}
	reqs := p.Requests()
	results := lastResults(t, reqs[3])
	if len(results) != 1 || !results[0].IsError || !strings.Contains(string(results[0].Content), "E99 does not exist in this case") ||
		!strings.Contains(string(results[0].Content), "observations[0].evidence[1]") {
		t.Errorf("repair message = %+v", results)
	}
}

func TestTwoInvalidReportsEndDeterministic(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	bad := attackSubmission()
	bad.Observations[0].Evidence = []string{"E99"}
	worse := attackSubmission()
	worse.Unknowns = nil
	p.Push(e.gather(submit("s1", bad), submit("s2", worse))...)

	res, _ := e.run(e.job("job-invalid", RoleExpert))

	wantFallback(t, res, reasonValidation)
	if res.Report.Assessment != report.AssessmentSuspectedMisuse || res.Usage.ModelCalls != 4 {
		t.Errorf("assessment %s, usage %+v", res.Report.Assessment, res.Usage)
	}
	if res.Usage.ToolCalls != 6 {
		t.Errorf("tool calls = %d; the fallback must reuse the gathered evidence", res.Usage.ToolCalls)
	}
	if got := statuses(entries(res, TraceValidation)); !slices.Equal(got, []string{"rejected", "rejected"}) {
		t.Errorf("validation trace = %v", got)
	}
}

func TestAttributedWithUnmatchedRequestsIsRejected(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	s := attackSubmission()
	s.Assessment = report.AssessmentAttributed
	p.Push(e.gather(submit("s1", s))...)

	res, _ := e.run(e.job("job-misattributed", RoleExpert))

	v := entries(res, TraceValidation)
	if len(v) != 1 || v[0].Status != "rejected" || !strings.Contains(v[0].Detail, "assessment") {
		t.Fatalf("validation trace = %+v", v)
	}
	reqs := p.Requests()
	if len(reqs) != 4 {
		t.Fatalf("model got %d requests, want 4", len(reqs))
	}
	results := lastResults(t, reqs[3])
	if len(results) != 1 || !strings.Contains(string(results[0].Content), `"field":"assessment","message":"must be suspected_misuse or insufficient_evidence`) {
		t.Errorf("rejection = %+v", results)
	}
	// The script ends, so the fourth call fails and the job falls back.
	wantFallback(t, res, reasonModelError)
	if res.Report.Assessment != report.AssessmentSuspectedMisuse {
		t.Errorf("fallback assessment = %s", res.Report.Assessment)
	}
}

func TestSubmitBeforeEvidenceIsToldWhatIsMissing(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(submit("s0", attackSubmission()))
	p.Push(e.gather(submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-early", RoleExpert))

	if res.Status != StatusReported {
		t.Fatalf("result = %s", raw)
	}
	results := lastResults(t, p.Requests()[1])
	if len(results) != 1 || !results[0].IsError {
		t.Fatalf("results = %+v", results)
	}
	var msg struct {
		Error   string   `json:"error"`
		Missing []string `json:"missing"`
	}
	if err := json.Unmarshal(results[0].Content, &msg); err != nil || msg.Error != "required_evidence_missing" ||
		!slices.Equal(msg.Missing, []string{toolMatchJobs, toolCompareActivity, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("missing message = %s (%v)", results[0].Content, err)
	}
	if got := statuses(entries(res, TraceValidation)); !slices.Equal(got, []string{"missing_evidence", "accepted"}) {
		t.Errorf("validation trace = %v", got)
	}
}

func TestModelOutageGathersEvidenceDeterministically(t *testing.T) {
	outage := fake.Step{Err: &model.Error{Kind: model.ErrUnavailable, Provider: "openrouter", StatusCode: 503}}
	p := fake.New(outage, outage, outage)
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	res, _ := e.run(e.job("job-outage", RoleExpert))

	wantFallback(t, res, reasonModelError)
	want := []string{"unavailable", "retry", "unavailable", "retry", "unavailable"}
	if got := statuses(entries(res, TraceModel)); !slices.Equal(got, want) {
		t.Errorf("model trace = %v, want %v", got, want)
	}
	if got := e.waits.all(); !slices.Equal(got, []time.Duration{2 * time.Second, 5 * time.Second}) || res.Usage.ModelCalls != 1 {
		t.Errorf("waits %v, model calls %d; want 2s and 5s for one call", got, res.Usage.ModelCalls)
	}
	var called []string
	for _, te := range entries(res, TraceTool) {
		if te.Status != "ok" {
			t.Errorf("tool trace %+v", te)
		}
		called = append(called, te.Name)
	}
	if want := []string{toolMatchJobs, toolSummarizeExposure, toolCheckAdvisory}; !slices.Equal(called, want) {
		t.Errorf("fallback called %v, want %v in that order", called, want)
	}
	r := res.Report
	if r.Assessment != report.AssessmentSuspectedMisuse || r.Attribution.UnmatchedRequests != 30 || r.RecommendedAction.Type != report.ActionReviewSuspension {
		t.Errorf("report = %+v", r)
	}
	// A failed call without usage keeps its reservation.
	if res.Usage.CostUSD <= 0 {
		t.Errorf("cost = %v; the failed call's reservation must stay charged", res.Usage.CostUSD)
	}
}

func TestBudgetCapEndsDeterministic(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	step := toolTurn(call("c1", toolMatchJobs, e.window()))
	step.Response.Usage = model.Usage{InputTokens: 9000, OutputTokens: 4000, CostUSD: 0.95, CostKnown: true}
	p.Push(step)

	res, _ := e.run(e.job("job-budget", RoleExpert))

	wantFallback(t, res, reasonBudget)
	if n := len(p.Requests()); n != 1 {
		t.Errorf("model got %d requests; the budget must stop the second call", n)
	}
	if res.Usage.CostUSD != 0.95 || res.Usage.ToolCalls != 3 {
		t.Errorf("usage = %+v", res.Usage)
	}
}

func TestBudgetCapBelowFirstEstimate(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, editConfig: func(c *Config) { c.CostCapUSD = 0.01 }})
	e.seedAttack()

	res, _ := e.run(e.job("job-tiny-budget", RoleExpert))

	wantFallback(t, res, reasonBudget)
	if len(p.Requests()) != 0 || res.Usage.ModelCalls != 0 {
		t.Errorf("a call ran over the cap: %+v", res.Usage)
	}
}

func TestToolCallLimitEndsDeterministic(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	var calls []model.ToolCall
	for i := range 13 {
		calls = append(calls, call("a"+string(rune('a'+i)), toolCompareActivity, e.window()))
	}
	p.Push(toolTurn(calls...), toolTurn(call("z1", toolCompareActivity, e.window())))

	res, _ := e.run(e.job("job-tools", RoleExpert))

	wantFallback(t, res, reasonToolCallLimit)
	reqs := p.Requests()
	if len(reqs) != 2 {
		t.Fatalf("model got %d requests, want 2", len(reqs))
	}
	results := lastResults(t, reqs[1])
	if len(results) != 13 {
		t.Fatalf("got %d results, want 13", len(results))
	}
	for i, r := range results[:12] {
		if r.IsError {
			t.Errorf("result %d is an error: %s", i, r.Content)
		}
	}
	if last := results[12]; !last.IsError || !strings.Contains(string(last.Content), "tool_call_limit") {
		t.Errorf("13th result = %s", last.Content)
	}
	if res.Usage.ToolCalls != 15 {
		t.Errorf("tool calls = %d, want 12 from the model and 3 from the fallback", res.Usage.ToolCalls)
	}
}

// gateProvider blocks every call until its context ends or the test
// releases it.
type gateProvider struct {
	once    sync.Once
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
}

func newGate() *gateProvider {
	return &gateProvider{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateProvider) Complete(ctx context.Context, _ model.Request) (model.Response, error) {
	g.calls.Add(1)
	g.once.Do(func() { close(g.started) })
	select {
	case <-ctx.Done():
		return model.Response{}, &model.Error{Kind: model.ErrTimeout, Err: ctx.Err()}
	case <-g.release:
		return model.Response{}, &model.Error{Kind: model.ErrUnavailable}
	}
}

func TestDeadlineEndsDeterministic(t *testing.T) {
	e := newEnv(t, setup{provider: newGate()})
	e.seedAttack()
	job := e.job("job-deadline", RoleExpert)
	job.DeadlineSeconds = 2

	start := time.Now()
	res, _ := e.run(job)

	wantFallback(t, res, reasonDeadline)
	if d := time.Since(start); d < time.Second || d > 3*time.Second {
		t.Errorf("job took %s; the model loop has half of a 2 s deadline", d)
	}
	if res.Usage.ToolCalls != 3 || res.Report.Assessment != report.AssessmentSuspectedMisuse {
		t.Errorf("usage %+v, assessment %s", res.Usage, res.Report.Assessment)
	}
}

func TestEndTurnGetsOneNudge(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gather(
		fake.Step{Response: model.Response{Text: "I have enough evidence.", StopReason: model.StopEndTurn}},
		submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-nudge", RoleExpert))

	if res.Status != StatusReported {
		t.Fatalf("result = %s", raw)
	}
	nudge := p.Requests()[3].Messages[6]
	if txt, ok := nudge.Parts[0].(model.Text); !ok || txt.Text != "Call submit_report now." {
		t.Errorf("nudge = %+v", nudge)
	}
}

func TestModelNotConnectedRunsDeterministic(t *testing.T) {
	e := newEnv(t, setup{})
	e.seedAttack()
	e.addBackfill()

	res, _ := e.run(e.job("job-offline", RoleExpert))

	wantFallback(t, res, reasonNotConnected)
	if rec := entries(res, TraceRecipe); len(rec) != 1 || !strings.Contains(rec[0].Detail, "model=none") {
		t.Errorf("recipe trace = %+v", rec)
	}
	r := res.Report
	if r.Assessment != report.AssessmentAttributed || r.RecommendedAction.Type != report.ActionReviewProviderGuidance ||
		r.Attribution != (report.Attribution{MatchedRequests: 42, Coverage: report.CoverageComplete}) {
		t.Errorf("report = %+v", r)
	}
	if res.Usage.ModelCalls != 0 || res.Usage.Model != "" {
		t.Errorf("usage = %+v", res.Usage)
	}
}

func TestUnreachableEvidenceFails(t *testing.T) {
	e := newEnv(t, setup{editConfig: func(c *Config) { c.EvidenceBaseURL = "http://127.0.0.1:1" }})
	job := e.job("job-unreachable", RoleExpert)

	res, raw := e.run(job)

	if res.Status != StatusFailed || res.Report != nil || res.Triage != nil {
		t.Fatalf("result = %s", raw)
	}
	if got := statuses(entries(res, TraceTool)); !slices.Equal(got, []string{"error", "error", "error"}) {
		t.Errorf("tool trace = %v", got)
	}
	// A failed job is not stored, so a retry investigates again.
	again, _ := e.run(job)
	if again.Status != StatusFailed || len(entries(again, TraceTool)) != 3 {
		t.Errorf("retry = %+v", again)
	}
}
