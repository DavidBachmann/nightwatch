package watchman

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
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

	// An unchecked access answer shows nothing.
	j.Result = &cases.JobResult{Verification: cases.Unverified, Report: raw}
	if s := answerToShow(j, nil); s.report != nil || s.access != nil {
		t.Errorf("unchecked access answer shows %+v", s)
	}
}
