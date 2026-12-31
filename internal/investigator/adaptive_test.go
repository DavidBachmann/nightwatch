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

// allAtOnce asks for the opening pair and four more tools in one turn.
func (e *env) allAtOnce() fake.Step {
	turns := e.gather()
	turns[0].Response.ToolCalls = append(turns[0].Response.ToolCalls, turns[1].Response.ToolCalls...)
	return turns[0]
}

// A model that asks for all six tools at once gets the opening pair and a
// clear refusal for the rest, and finishes on the next turns.
func TestEveryCallBeforeTheOpeningPairIsRefused(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	w := e.window()
	p.Push(e.allAtOnce(),
		toolTurn(call("d1", toolSummarizeExposure, w), call("d2", toolCheckAdvisory, w),
			call("d3", toolGetDeployment, map[string]any{"at": e.minute})),
		submit("s1", attackSubmission()))

	res, raw := e.run(e.job("job-surge-all", RoleExpert))

	if res.Status != StatusReported || res.Report.Assessment != report.AssessmentSuspectedMisuse {
		t.Fatalf("result = %s", raw)
	}
	reqs := p.Requests()
	if reqs[0].System != expertPrompt || !strings.Contains(reqs[0].Tools[len(reqs[0].Tools)-1].Description, "compare_activity, summarize_exposure") {
		t.Errorf("the job did not get the expert prompt and submit description")
	}
	for _, r := range lastResults(t, reqs[1]) {
		refused := r.CallID != "c1" && r.CallID != "c2"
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
		toolMatchJobs:         modelCall(1, needRequired, PromptExpert),
		toolCompareActivity:   modelCall(1, needRequired, PromptExpert),
		toolSummarizeExposure: modelCall(2, needRequired, PromptExpert),
		toolCheckAdvisory:     modelCall(2, needRequired, PromptExpert),
		toolGetDeployment:     modelCall(2, needOptional, PromptExpert),
	}
	if got := origins(t, e.ledger(caseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
	if res.Usage.ToolCalls != 5 {
		t.Errorf("usage = %+v, want 5 evidence calls", res.Usage)
	}
	if rec := entries(res, TraceRecipe); len(rec) != 1 || !strings.Contains(rec[0].Detail, "prompt_version=expert.v7") {
		t.Errorf("recipe trace = %+v", rec)
	}
	noOriginInResults(t, reqs)
}

// On approved work the model still runs the required checks: a submission
// right after the opening names them.
func TestSubmitWaitsForTheRequiredChecks(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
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

	res, raw := e.run(e.job("job-surge-backfill", RoleExpert))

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
	if len(got) != 4 || got[toolSummarizeExposure] != modelCall(4, needRequired, PromptExpert) {
		t.Errorf("origins = %+v; the backfill path chooses no optional call", got)
	}
}

// Refused calls count against the 12 tool calls, and a turn of calls over
// the limit ends in the fallback report.
func TestRefusedCallsCountAgainstTheLimit(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	again := e.allAtOnce()
	for i := range again.Response.ToolCalls {
		again.Response.ToolCalls[i].ID += "-again"
	}
	p.Push(e.allAtOnce(), again, toolTurn(call("z1", toolGetDeployment, map[string]any{"at": e.minute})))

	res, _ := e.run(e.job("job-surge-limit", RoleExpert))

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

func TestFallbackSendsFallbackOrigins(t *testing.T) {
	p := fake.New(fake.Step{Err: &model.Error{Kind: model.ErrUnavailable, Provider: "openrouter", StatusCode: 503}})
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	res, _ := e.run(e.job("job-surge-outage", RoleExpert))

	wantFallback(t, res, reasonModelError)
	want := map[string]client.Origin{
		toolMatchJobs:         fallbackCall(PromptExpert),
		toolSummarizeExposure: fallbackCall(PromptExpert),
		toolCheckAdvisory:     fallbackCall(PromptExpert),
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

// expertDigest pins the surge prompt and its submit description. A change
// to either needs a new prompt version.
const expertDigest = "ef0b33173d1648a5af6c618fc1f49245700ab28106a1f81399761227133113e3"

func TestExpertPromptStaysAsItIs(t *testing.T) {
	r := activityRecipe()
	sum := sha256.Sum256([]byte(r.system + "\x00" + r.terminal.Description))
	if got := hex.EncodeToString(sum[:]); got != expertDigest || r.promptVersion != "expert.v7" {
		t.Errorf("the prompt of %s changed: digest %s", r.promptVersion, got)
	}
}

// The need table, the recipes and OptionalTools agree for every recipe.
func TestNeedTableMatchesTheRecipes(t *testing.T) {
	for _, r := range []recipe{activityRecipe(), triageRecipe(), accessRecipe(), watchRecipe(), askRecipe()} {
		var table []string
		for _, tn := range toolNeeds[r.promptVersion] {
			table = append(table, tn.tool)
			if tn.need != needRequired && tn.need != needOptional {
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
	if got := OptionalTools(PromptExpert); !slices.Equal(got, []string{toolGetDeployment, toolIdentityHistory, toolCompareResponseShape}) {
		t.Errorf("optional tools = %v", got)
	}
	if got := activityRecipe().required; !slices.Equal(got,
		[]string{toolMatchJobs, toolCompareActivity, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("required tools = %v", got)
	}
	if got := OptionalTools("expert.v99"); got != nil {
		t.Errorf("unknown version = %v", got)
	}
	// The returned list is a copy.
	OptionalTools(PromptExpert)[0] = "x"
	if OptionalTools(PromptExpert)[0] != toolGetDeployment {
		t.Error("OptionalTools returned the table itself")
	}
}
