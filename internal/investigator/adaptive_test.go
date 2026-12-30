package investigator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

func withV6(c *Config) { c.ActivityPrompt = PromptExpertV6 }

// ledger reads every evidence row of a case as the detector does.
func (e *env) ledger(caseID string) []client.OperatorEvidence {
	e.t.Helper()
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		e.t.Fatal(err)
	}
	rows, err := ev.WithToken(detectorToken).Evidence(context.Background(), caseID)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// origins maps each tool row of the ledger to its origin. It fails the test
// when a tool appears twice or a tool row has no origin.
func origins(t *testing.T, rows []client.OperatorEvidence) map[string]client.Origin {
	t.Helper()
	out := map[string]client.Origin{}
	for _, r := range rows {
		if r.Kind != "tool" {
			if r.Origin != nil {
				t.Errorf("%s row %s has an origin: %+v", r.Kind, r.EvidenceID, r.Origin)
			}
			continue
		}
		if r.Origin == nil {
			t.Errorf("%s row %s has no origin", r.Tool, r.EvidenceID)
			continue
		}
		if _, dup := out[r.Tool]; dup {
			t.Errorf("%s was called twice", r.Tool)
		}
		out[r.Tool] = *r.Origin
	}
	return out
}

func modelCall(turn int, need, prompt string) client.Origin {
	return client.Origin{Turn: turn, Initiator: initiatorModel, Need: need, Prompt: prompt}
}

func fallbackCall(prompt string) client.Origin {
	return client.Origin{Initiator: initiatorFallback, Need: needRequired, Prompt: prompt}
}

// noOriginInResults fails the test when a tool result that the model saw
// names the origin.
func noOriginInResults(t *testing.T, reqs []model.Request) {
	t.Helper()
	for _, req := range reqs {
		for _, m := range req.Messages {
			for _, p := range m.Parts {
				if r, ok := p.(model.ToolResult); ok && (strings.Contains(string(r.Content), "origin") ||
					strings.Contains(string(r.Content), "prescribed") || strings.Contains(string(r.Content), "expert.v")) {
					t.Errorf("a tool result names the origin: %s", r.Content)
				}
			}
		}
	}
}

func TestV5CallsCarryTheirOrigin(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gatherAll(), submit("s1", attackSubmission()))

	res, raw := e.run(e.job("job-origin-v5", RoleExpert))

	if res.Status != StatusReported {
		t.Fatalf("result = %s", raw)
	}
	want := map[string]client.Origin{
		toolMatchJobs:         modelCall(1, needRequired, PromptExpertV5),
		toolSummarizeExposure: modelCall(1, needRequired, PromptExpertV5),
		toolCheckAdvisory:     modelCall(1, needRequired, PromptExpertV5),
		toolCompareActivity:   modelCall(1, needPrescribed, PromptExpertV5),
		toolIdentityHistory:   modelCall(1, needPrescribed, PromptExpertV5),
		toolGetDeployment:     modelCall(1, needPrescribed, PromptExpertV5),
	}
	if got := origins(t, e.ledger(caseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
	noOriginInResults(t, p.Requests())
}

func mapsEqual(a, b map[string]client.Origin) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// A model that asks for all six tools at once gets the opening pair and a
// clear refusal for the rest, and finishes on the next turns.
func TestV6RefusesEveryCallBeforeTheOpeningPair(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, editConfig: withV6})
	e.seedAttack()
	w := e.window()
	p.Push(e.gatherAll(),
		toolTurn(call("d1", toolSummarizeExposure, w), call("d2", toolCheckAdvisory, w),
			call("d3", toolGetDeployment, map[string]any{"at": e.minute})),
		submit("s1", attackSubmission()))

	res, raw := e.run(e.job("job-v6-all", RoleExpert))

	if res.Status != StatusReported || res.Report.Assessment != report.AssessmentSuspectedMisuse {
		t.Fatalf("result = %s", raw)
	}
	reqs := p.Requests()
	if reqs[0].System != expertPromptV6 || !strings.Contains(reqs[0].Tools[len(reqs[0].Tools)-1].Description, "compare_activity, summarize_exposure") {
		t.Errorf("the v6 job did not get the v6 prompt and submit description")
	}
	for _, r := range lastResults(t, reqs[1]) {
		refused := r.CallID != "c1" && r.CallID != "c4"
		if refused != r.IsError {
			t.Errorf("result %s: error %t: %s", r.CallID, r.IsError, r.Content)
		}
		if refused && (!strings.Contains(string(r.Content), "first_tool_required") ||
			!strings.Contains(string(r.Content), "Call match_jobs and compare_activity first")) {
			t.Errorf("refusal %s = %s", r.CallID, r.Content)
		}
	}
	// Refused calls never reach the evidence service, but they count.
	want := map[string]client.Origin{
		toolMatchJobs:         modelCall(1, needRequired, PromptExpertV6),
		toolCompareActivity:   modelCall(1, needRequired, PromptExpertV6),
		toolSummarizeExposure: modelCall(2, needRequired, PromptExpertV6),
		toolCheckAdvisory:     modelCall(2, needRequired, PromptExpertV6),
		toolGetDeployment:     modelCall(2, needOptional, PromptExpertV6),
	}
	if got := origins(t, e.ledger(caseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
	if res.Usage.ToolCalls != 5 {
		t.Errorf("usage = %+v, want 5 evidence calls", res.Usage)
	}
	if rec := entries(res, TraceRecipe); len(rec) != 1 || !strings.Contains(rec[0].Detail, "prompt_version=expert.v6") {
		t.Errorf("recipe trace = %+v", rec)
	}
	noOriginInResults(t, reqs)
}

// On approved work the model still runs the required checks: a submission
// right after the opening names them.
func TestV6SubmitWaitsForTheRequiredChecks(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, editConfig: withV6})
	e.seedAttack()
	e.addBackfill()
	w := e.window()
	s := attackSubmission()
	s.Assessment = report.AssessmentAttributed
	s.Summary = "Signed job receipts account for all 42 requests through analytics-sync. A provider advisory still needs review."
	s.Observations[1].Text = "Signed job receipts account for every request, and coverage is complete."
	s.Hypotheses[0].Status = report.HypothesisSupported
	s.RecommendedAction = report.Action{Type: report.ActionReviewProviderGuidance, Rationale: "An advisory overlaps the window.",
		Impact: "No change to the integration.", Evidence: []string{"E2", "E3"}}
	s.Attribution = report.Attribution{MatchedRequests: 42, Coverage: report.CoverageComplete}
	p.Push(submit("s0", s),
		toolTurn(call("c1", toolMatchJobs, w), call("c2", toolCompareActivity, w)),
		submit("s1", s),
		toolTurn(call("c3", toolSummarizeExposure, w), call("c4", toolCheckAdvisory, w)),
		submit("s2", s))

	res, raw := e.run(e.job("job-v6-backfill", RoleExpert))

	if res.Status != StatusReported || res.Report.Assessment != report.AssessmentAttributed {
		t.Fatalf("result = %s", raw)
	}
	missing := func(req model.Request) []string {
		var msg struct {
			Error   string   `json:"error"`
			Missing []string `json:"missing"`
		}
		rs := lastResults(t, req)
		if len(rs) != 1 || json.Unmarshal(rs[0].Content, &msg) != nil || msg.Error != "required_evidence_missing" {
			t.Fatalf("results = %+v", rs)
		}
		return msg.Missing
	}
	reqs := p.Requests()
	if got := missing(reqs[1]); !slices.Equal(got, []string{toolMatchJobs, toolCompareActivity, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("missing before any call = %v", got)
	}
	if got := missing(reqs[3]); !slices.Equal(got, []string{toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("missing after the opening = %v", got)
	}
	got := origins(t, e.ledger(caseID))
	if len(got) != 4 || got[toolSummarizeExposure] != modelCall(4, needRequired, PromptExpertV6) {
		t.Errorf("origins = %+v; the backfill path chooses no optional call", got)
	}
}

// Refused calls count against the 12 tool calls, and a turn of calls over
// the limit ends in the fallback report.
func TestV6KeepsTheToolCallLimit(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, editConfig: withV6})
	e.seedAttack()
	again := e.gatherAll()
	for i := range again.Response.ToolCalls {
		again.Response.ToolCalls[i].ID += "-again"
	}
	p.Push(e.gatherAll(), again, toolTurn(call("z1", toolGetDeployment, map[string]any{"at": e.minute})))

	res, _ := e.run(e.job("job-v6-limit", RoleExpert))

	wantFallback(t, res, reasonToolCallLimit)
	results := lastResults(t, p.Requests()[2])
	for _, r := range results {
		if r.IsError {
			t.Errorf("second turn result %s is an error: %s", r.CallID, r.Content)
		}
	}
	if res.Usage.ToolCalls != 8 || res.Usage.ModelCalls != 3 {
		t.Errorf("usage = %+v, want 2 + 6 evidence calls and no fallback call", res.Usage)
	}
}

func TestV6FallbackSendsFallbackOrigins(t *testing.T) {
	p := fake.New(fake.Step{Err: &model.Error{Kind: model.ErrUnavailable, Provider: "openrouter", StatusCode: 503}})
	e := newEnv(t, setup{provider: p, editConfig: withV6})
	e.seedAttack()

	res, _ := e.run(e.job("job-v6-outage", RoleExpert))

	wantFallback(t, res, reasonModelError)
	want := map[string]client.Origin{
		toolMatchJobs:         fallbackCall(PromptExpertV6),
		toolSummarizeExposure: fallbackCall(PromptExpertV6),
		toolCheckAdvisory:     fallbackCall(PromptExpertV6),
	}
	if got := origins(t, e.ledger(caseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
}

func TestAccessCallsCarryTheirOrigin(t *testing.T) {
	p := fake.New(fake.Step{Err: &model.Error{Kind: model.ErrUnavailable}})
	e, _ := newAccessEnv(t, p, "", storyLinked)

	res, raw := e.run(e.accessJob("job-access-origin"))

	if res.AccessReport == nil || res.AccessReport.Source != report.SourceDeterministic {
		t.Fatalf("result = %s", raw)
	}
	want := map[string]client.Origin{
		toolLinkRequest: fallbackCall(promptAccess),
		toolJobActivity: fallbackCall(promptAccess),
	}
	if got := origins(t, e.ledger(accessCaseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
}

func TestAccessModelCallsCarryTheirNeed(t *testing.T) {
	p := fake.New()
	e, _ := newAccessEnv(t, p, "", storyLinked)
	w := windowArgs{WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute)}
	p.Push(toolTurn(call("c1", toolLinkRequest, w)), toolTurn(call("c2", toolJobActivity, map[string]string{"job_ref": "W1"})),
		fake.Step{Err: &model.Error{Kind: model.ErrUnavailable}})

	e.run(e.accessJob("job-access-need"))

	got := origins(t, e.ledger(accessCaseID))
	if got[toolLinkRequest] != modelCall(1, needRequired, promptAccess) || got[toolJobActivity] != modelCall(2, needOptional, promptAccess) {
		t.Errorf("origins = %+v", got)
	}
}

// expertV5Digest pins the v5 prompt and its submit description. A change
// to either needs a new prompt version.
const expertV5Digest = "4e2e72e30ec0066b1644e2718b8e62155e0d5621bc19463076a47fa64942d317"

func TestV5StaysAsItIs(t *testing.T) {
	sum := sha256.Sum256([]byte(expertPrompt + "\x00" + submitReportDescription))
	if got := hex.EncodeToString(sum[:]); got != expertV5Digest {
		t.Errorf("the expert.v5 prompt changed: digest %s", got)
	}
	r := activityRecipe(PromptExpertV5)
	if r.promptVersion != PromptExpertV5 || r.system != expertPrompt || r.terminal.Description != submitReportDescription ||
		len(r.opening) != 0 || !slices.Equal(r.required, report.RequiredTools()) {
		t.Errorf("v5 recipe = %+v", r)
	}
	if got := OptionalTools(PromptExpertV5); len(got) != 0 {
		t.Errorf("v5 optional tools = %v, want none", got)
	}
	if got := toolsWithNeed(PromptExpertV5, needPrescribed); !slices.Equal(got, []string{toolIdentityHistory, toolCompareActivity, toolGetDeployment}) {
		t.Errorf("v5 prescribed tools = %v", got)
	}
	// An unknown version falls back to v5, which config validation never
	// lets through.
	if activityRecipe("").promptVersion != PromptExpertV5 {
		t.Error("an empty prompt version did not give v5")
	}
}

// The need table, the recipes and OptionalTools agree for every recipe.
func TestNeedTableMatchesTheRecipes(t *testing.T) {
	for _, r := range []recipe{activityRecipe(PromptExpertV5), activityRecipe(PromptExpertV6), activityRecipe(PromptExpertV7),
		triageRecipe(), accessRecipe(), watchRecipe()} {
		var table []string
		for _, tn := range toolNeeds[r.promptVersion] {
			table = append(table, tn.tool)
			if tn.need != needRequired && tn.need != needPrescribed && tn.need != needOptional {
				t.Errorf("%s: %s has need %q", r.promptVersion, tn.tool, tn.need)
			}
		}
		if !slices.Equal(slices.Sorted(slices.Values(table)), slices.Sorted(slices.Values(r.tools))) {
			t.Errorf("%s: table tools %v, recipe tools %v", r.promptVersion, table, r.tools)
		}
		if !slices.Equal(r.required, toolsWithNeed(r.promptVersion, needRequired)) {
			t.Errorf("%s: required %v", r.promptVersion, r.required)
		}
		for _, tool := range r.opening {
			if needOf(r.promptVersion, tool) != needRequired {
				t.Errorf("%s: opening tool %s is not required", r.promptVersion, tool)
			}
		}
		for _, tool := range OptionalTools(r.promptVersion) {
			if needOf(r.promptVersion, tool) != needOptional || slices.Contains(r.required, tool) {
				t.Errorf("%s: optional tool %s", r.promptVersion, tool)
			}
		}
	}
	if got := OptionalTools(PromptExpertV6); !slices.Equal(got, []string{toolGetDeployment, toolIdentityHistory}) {
		t.Errorf("v6 optional tools = %v", got)
	}
	if got := activityRecipe(PromptExpertV6).required; !slices.Equal(got,
		[]string{toolMatchJobs, toolCompareActivity, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("v6 required tools = %v", got)
	}
	if got := OptionalTools("expert.v99"); got != nil {
		t.Errorf("unknown version = %v", got)
	}
	// The returned list is a copy.
	OptionalTools(PromptExpertV6)[0] = "x"
	if OptionalTools(PromptExpertV6)[0] != toolGetDeployment {
		t.Error("OptionalTools returned the table itself")
	}
}
