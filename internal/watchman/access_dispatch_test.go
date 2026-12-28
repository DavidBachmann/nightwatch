package watchman

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// TestJobRecipeFollowsTheCaseRequest checks that a case that names one
// request gets the access recipe in either step, with the access tools in
// its grant, and that every other case keeps its recipe.
func TestJobRecipeFollowsTheCaseRequest(t *testing.T) {
	named := client.Signal{RequestRef: "req-guest-2", Operation: "GET /v1/guests/{id}"}
	for _, c := range []struct {
		step         cases.Step
		sig          client.Signal
		role, recipe string
	}{
		{cases.StepInvestigate, named, investigator.RoleExpert, investigator.RecipeAccess},
		{cases.StepTriage, named, investigator.RoleExpert, investigator.RecipeAccess},
		{cases.StepInvestigate, client.Signal{}, investigator.RoleExpert, investigator.RecipeActivity},
		{cases.StepTriage, client.Signal{}, investigator.RoleGuard, investigator.RecipeTriage},
	} {
		role, recipe := jobRecipe(c.step, c.sig)
		if role != c.role || recipe != c.recipe {
			t.Errorf("jobRecipe(%s, request %q) = %s %s, want %s %s", c.step, c.sig.RequestRef, role, recipe, c.role, c.recipe)
		}
	}
	if got := grantTools(investigator.RecipeAccess); !slices.Equal(got,
		[]string{report.ToolLinkRequest, report.ToolJobActivity, report.ToolCompareActivity, report.ToolIdentityHistory}) {
		t.Errorf("access grant tools = %v", got)
	}
}

func TestCheckAnswerNeedsTheRecipesAnswer(t *testing.T) {
	access := investigator.Job{JobID: "inst.7", Recipe: investigator.RecipeAccess}
	activity := investigator.Job{JobID: "inst.7", Recipe: investigator.RecipeActivity}
	withAccess := investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, AccessReport: &report.AccessReport{}}
	withReport := investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, Report: &report.Report{}}
	if err := checkAnswer(access, withAccess); err != nil {
		t.Errorf("access job with an access report: %v", err)
	}
	if err := checkAnswer(access, withReport); err == nil {
		t.Error("access job accepted an activity report")
	}
	if err := checkAnswer(activity, withAccess); err == nil {
		t.Error("activity job accepted an access report")
	}
}

// TestPageDecisionNeverDropsAnAccessCase gives the decision a verified
// access outcome and a check that accounts for every request. The page
// still goes out.
func TestPageDecisionNeverDropsAnAccessCase(t *testing.T) {
	o := cases.JobOutcome{Verification: cases.Verified, State: cases.StateNeedsHuman}
	check := cases.SchedulerCheck{Status: "ok", Coverage: "complete", Requests: 1, Reads: 1, WithReceipt: 1, Signed: 1, EvidenceID: "E9"}
	if d := pageDecision(o, nil, nil, check); d.Drop || d.Reason != cases.TriageNotExplained {
		t.Errorf("decision = %+v, want a release because nothing explains the case", d)
	}
}

func TestAccessSymptom(t *testing.T) {
	linked := &report.AccessReport{Assessment: report.AssessmentLinkedAccess, MissingEvidence: []string{}}
	unlinked := &report.AccessReport{Assessment: report.AssessmentUnlinkedAccess,
		MissingEvidence: []string{report.LinkMissing, report.MissingResponses, report.MissingLinkChanged, report.MissingJobActivity}}
	for _, c := range []struct {
		name string
		ac   accessCheck
		want []string
	}{
		{"linked", accessCheck{Verification: cases.Verified, Displayed: linked}, []string{"Investigation finished", "linked to a job", "cause is unknown"}},
		{"unlinked", accessCheck{Verification: cases.Verified, Displayed: unlinked},
			[]string{"no verified link", "Missing evidence: link_missing, responses_missing, link_changed."}},
		{"link changed", accessCheck{Verification: cases.Unverified, Problems: []string{problemLinkChanged}, Displayed: unlinked},
			[]string{"changed after the report"}},
		{"unchecked", accessCheck{Verification: cases.Unverified}, []string{"could not check"}},
	} {
		got := accessSymptom(c.ac)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: symptom %q lacks %q", c.name, got, w)
			}
		}
		if !strings.HasSuffix(got, "Human review needed.") || utf8.RuneCountInString(got) > 300 {
			t.Errorf("%s: symptom %q must end with the review sentence and stay within 300 characters", c.name, got)
		}
	}
}

// TestCaseViewShowsAnAccessReport stores a checked access answer and builds
// the case view. It shows the report text, the link with its refs and the
// missing evidence, and the case file says the same.
func TestCaseViewShowsAnAccessReport(t *testing.T) {
	r := report.AccessReport{
		Assessment: report.AssessmentLinkedAccess, Summary: "The read belongs to job W1.",
		Observations: []report.Observation{{Text: "The read is linked.", Evidence: []string{"E2"}}},
		Hypotheses: []report.Hypothesis{{Text: "The job reads guests.", Status: report.HypothesisOpen, Evidence: []string{"E2"},
			WouldDistinguish: "The worker's permissions."}},
		Unknowns:          []string{"Why the job read the guest."},
		MissingEvidence:   []string{},
		RecommendedAction: report.Action{Type: report.ActionReviewJobAccess, Rationale: "The job made the read.", Impact: "None yet.", Evidence: []string{"E2"}},
		Link:              report.LinkClaim{Requests: 1, Linked: 1, JobRefs: []string{"W1"}, UploadRefs: []string{"U1"}, Evidence: []string{"E2"}},
		JobActivity:       []report.JobActivityClaim{},
		Source:            report.SourceModel,
	}
	raw, _ := json.Marshal(r)
	j := cases.JobRecord{Job: cases.Job{Step: cases.StepTriage}, Result: &cases.JobResult{Verification: cases.Verified, Report: raw, DisplayedReport: raw}}
	shown := answerToShow(j, nil)
	if shown.report == nil || shown.access == nil || shown.report.Summary != r.Summary || shown.access.JobRefs[0] != "W1" {
		t.Fatalf("shown = %+v", shown)
	}
	text := shown.access.LinkText()
	for _, w := range []string{"job W1", "upload U1", "Missing evidence: none", "Q names a request"} {
		if !strings.Contains(text, w) {
			t.Errorf("link text %q lacks %q", text, w)
		}
	}
	if title(string(r.Assessment), "") != "Unexpected access linked to a job" || nextSteps[r.RecommendedAction.Type] == "" {
		t.Error("the access assessment has no title or next step")
	}

	// An access answer that Watchman could not check shows nothing, also
	// with fresh facts, and the view says so.
	for _, problem := range []string{problemLinkUnchecked, problemEvidenceUnanswered} {
		j.Result = &cases.JobResult{Verification: cases.Unverified, Report: raw, Problems: []string{problem}}
		s := answerToShow(j, &report.Facts{})
		if s.report != nil || s.access != nil || s.triage != nil || !s.uncheckedAccess || s.verification != cases.Unverified {
			t.Errorf("%s: unchecked access answer shows %+v", problem, s)
		}
		if _, next, _ := leadText(cases.StateNeedsHuman, s, true); next != accessUncheckedStep {
			t.Errorf("%s: next step %q, want %q", problem, next, accessUncheckedStep)
		}
	}
}

// TestModelAccessAssessmentHidesNoCheckedOutput gives the access assessment
// to an Expert's activity report and to the extra report of a Guard's
// triage. Neither job ran the access recipe, so each view shows what
// Watchman checked: the rule-based report and the escalate triage.
func TestModelAccessAssessmentHidesNoCheckedOutput(t *testing.T) {
	rep := attackReport()
	rep["assessment"] = string(report.AssessmentLinkedAccess)

	t.Run("expert", func(t *testing.T) {
		h := newHarness(t, alwaysAccept)
		h.openSpike()
		h.evidence.setRows(demoRows(false))
		h.investigator.setRespond(answer(modelAnswer("reported", rep)))
		h.dispatch()
		if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != cases.Rejected || r.DisplayedReport == nil {
			t.Fatalf("result = %+v, want a rejected report with the rule-based report displayed", r)
		}
		for _, down := range []bool{false, true} {
			h.evidence.setDown(down)
			v, _ := h.views()
			if v.Report == nil || v.Report.Source != report.SourceDeterministic || v.Access != nil || v.Verification != "rejected" {
				t.Errorf("evidence down %v: report %+v, access %+v, verification %q; want the rule-based report",
					down, v.Report, v.Access, v.Verification)
			}
		}
	})

	t.Run("guard", func(t *testing.T) {
		h := moderateCase(t)
		h.investigator.setRespond(triageAnswer("escalate", rep))
		h.dispatch()
		if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != cases.Verified {
			t.Fatalf("result = %+v, want a verified triage", r)
		}
		for _, down := range []bool{false, true} {
			h.evidence.setDown(down)
			v, _ := h.views()
			if v.Triage == nil || v.Triage.Decision != report.DecisionEscalate || v.Report != nil || v.Access != nil {
				t.Errorf("evidence down %v: triage %+v, report %v; want the checked escalate decision only", down, v.Triage, v.Report != nil)
			}
		}
	})
}

// accessCase opens NW-42 with one read that names its operation, from a
// region outside the baseline, so its job runs the access recipe.
func accessCase(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, alwaysAccept)
	read := readEvent("guest", minute.Add(15*time.Second), "region-2")
	read["operation"] = "GET /v1/guests/{id}"
	h.mustPost(read)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	return h
}

// TestUncheckedAccessAnswerSaysWhatHappens answers the access job while the
// evidence service lists no evidence. Watchman checks an access answer only
// when it arrives, so the views never show the answer and never ask for a
// reload, also after the evidence service is back.
func TestUncheckedAccessAnswerSaysWhatHappens(t *testing.T) {
	h := accessCase(t)
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(map[string]any{
		"status": "reported", "trace": demoTrace(), "usage": map[string]any{},
		"access_report": report.AccessReport{Assessment: report.AssessmentLinkedAccess, Summary: "The read belongs to job W1. " + marker,
			Link: report.LinkClaim{Requests: 1, Linked: 1, JobRefs: []string{"W1"}, UploadRefs: []string{"U1"}}},
	}))
	h.dispatch()
	if calls := h.investigator.received(); len(calls) != 1 || calls[0].job.Recipe != investigator.RecipeAccess {
		t.Fatalf("investigator calls = %+v, want one access job", calls)
	}
	r := h.record(42).Jobs[0].Result
	if r == nil || r.Verification != cases.Unverified || r.DisplayedReport != nil || !slices.Equal(r.Problems, []string{problemEvidenceUnanswered}) {
		t.Fatalf("result = %+v, want an unverified answer with %s and no displayed report", r, problemEvidenceUnanswered)
	}

	h.evidence.setListDown(false)
	for _, down := range []bool{true, false} {
		h.evidence.setDown(down)
		v, all := h.views()
		if hasMarker(all) || v.Report != nil || v.Access != nil || v.Verification != "unverified" {
			t.Errorf("evidence down %v: report %v, access %v, verification %q, marker shown %v; want no report",
				down, v.Report != nil, v.Access != nil, v.Verification, hasMarker(all))
		}
		if v.Notice != accessUnchecked || v.NextStep != accessUncheckedStep || strings.Contains(all, "Reload") ||
			strings.Contains(all, "once the evidence service") {
			t.Errorf("evidence down %v: notice %q, next step %q; want the access notice and step, without a reload", down, v.Notice, v.NextStep)
		}
		if !strings.Contains(all, "Watchman checks an access report only when it arrives") || !strings.Contains(all, "Watchman does not check this answer again") {
			t.Errorf("evidence down %v: a view lacks the access notice or its next step", down)
		}
	}
}
