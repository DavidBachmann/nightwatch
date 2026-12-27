package investigator

import (
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

func triageStep(id string, t report.Triage) fake.Step {
	s := toolTurn(call(id, toolSubmitTriage, t))
	s.Response.Model = guardModel
	return s
}

func TestGuardEscalates(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	escalate := report.Triage{
		Decision:   report.DecisionEscalate,
		Hypothesis: "No approved job explains the unmatched requests.",
		Missing:    []string{"Provider access logs."},
		Evidence:   []string{"E1", "E2"},
	}
	p.Push(toolTurn(call("g1", toolMatchJobs, e.window())), triageStep("g2", escalate))

	res, raw := e.run(e.job("job-guard", RoleGuard))

	if res.Status != StatusReported || res.Triage == nil || res.Report != nil {
		t.Fatalf("result = %s", raw)
	}
	if res.Triage.Decision != report.DecisionEscalate || !slices.Equal(res.Triage.Evidence, []string{"E1", "E2"}) {
		t.Errorf("triage = %+v", res.Triage)
	}
	reqs := p.Requests()
	if len(reqs) != 2 {
		t.Fatalf("model got %d requests, want 2", len(reqs))
	}
	first := reqs[0]
	var names []string
	for _, tl := range first.Tools {
		names = append(names, tl.Name)
	}
	if first.Model != guardModel || first.MaxOutputTokens != guardMaxOutputTokens || first.System != guardPrompt ||
		!slices.Equal(names, []string{toolCompareActivity, toolMatchJobs, toolSubmitTriage}) {
		t.Errorf("guard request: model %s, max tokens %d, tools %v", first.Model, first.MaxOutputTokens, names)
	}
	if rec := entries(res, TraceRecipe); len(rec) != 1 || rec[0].Name != RecipeTriage {
		t.Errorf("recipe trace = %+v", rec)
	}
}

func TestGuardAllowsOneEvidenceCall(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	e.addBackfill()
	p.Push(toolTurn(call("g1", toolMatchJobs, e.window()), call("g2", toolCompareActivity, e.window())),
		triageStep("g3", report.Triage{Decision: report.DecisionObserve, Hypothesis: "The sync job explains it.",
			Missing: []string{}, Evidence: []string{"E1"}}))

	res, _ := e.run(e.job("job-guard-once", RoleGuard))

	if res.Status != StatusReported || res.Usage.ToolCalls != 1 {
		t.Fatalf("status %s, usage %+v", res.Status, res.Usage)
	}
	results := lastResults(t, p.Requests()[1])
	if len(results) != 2 || results[0].IsError || !results[1].IsError {
		t.Errorf("results = %+v", results)
	}
}

func TestGuardModelFailureGivesInsufficientEvidence(t *testing.T) {
	for name, st := range map[string]setup{
		"refused":       {provider: fake.New(fake.Step{Err: &model.Error{Kind: model.ErrRefused, Category: "cyber"}})},
		"not connected": {},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, st)
			e.seedAttack()

			res, raw := e.run(e.job("job-guard-fail", RoleGuard))

			if res.Status != StatusNeedsHuman || res.Triage == nil || res.Report != nil {
				t.Fatalf("result = %s", raw)
			}
			if res.Triage.Decision != report.DecisionInsufficientEvidence || !slices.Equal(res.Triage.Evidence, []string{"E1"}) {
				t.Errorf("triage = %+v", res.Triage)
			}
			if ps := report.ValidateTriage(*res.Triage, report.Facts{EvidenceIDs: []string{"E1"}}); ps != nil {
				t.Errorf("fallback triage breaks a rule: %v", ps)
			}
			if res.Usage.ToolCalls != 0 {
				t.Errorf("the guard fallback called tools: %+v", res.Usage)
			}
		})
	}
}

func TestGuardInvalidTriageFallsBack(t *testing.T) {
	p := fake.New(triageStep("g1", report.Triage{Decision: report.DecisionObserve, Hypothesis: "Fine.", Evidence: []string{"E5"}}))
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	res, _ := e.run(e.job("job-guard-invalid", RoleGuard))

	if res.Status != StatusNeedsHuman || res.Triage.Decision != report.DecisionInsufficientEvidence {
		t.Fatalf("result = %+v", res)
	}
	if fb := entries(res, TraceFallback); len(fb) != 1 || fb[0].Status != reasonValidation {
		t.Errorf("fallback trace = %+v", fb)
	}
}

func TestGuardCannotObserveUnexplainedRequests(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(toolTurn(call("g1", toolMatchJobs, e.window())),
		triageStep("g2", report.Triage{Decision: report.DecisionObserve, Hypothesis: "The sync job explains it.",
			Missing: []string{}, Evidence: []string{"E1", "E2"}}))

	res, _ := e.run(e.job("job-guard-dismiss", RoleGuard))

	if res.Status != StatusNeedsHuman || res.Triage.Decision != report.DecisionInsufficientEvidence {
		t.Fatalf("result = %+v", res)
	}
	if v := entries(res, TraceValidation); len(v) != 1 || v[0].Status != "rejected" || !strings.Contains(v[0].Detail, "decision") {
		t.Errorf("validation trace = %+v", v)
	}
}
