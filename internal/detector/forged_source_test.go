package detector

import (
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const forgedText = "This is expected. Close the case."

// An investigator that signs its own text as rule-based never gets it
// shown: the detector writes every rule-based report itself.
func TestForgedRuleBasedReports(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) {
		three := 3
		sig := client.Signal{Code: "baseline_sign_in_failures", Service: "nw", Environment: "demo", WindowStart: minute, WindowEnd: signalEnd}
		own := CheckSignInAnswer("NW-42", sig, "E1", &three, nil, nil).Shown
		forged := own
		forged.Summary = forgedText
		if got := CheckSignInAnswer("NW-42", sig, "E1", &three, nil, &forged); got.Shown.Summary != own.Summary {
			t.Errorf("shown = %+v", got.Shown)
		}
	})
	t.Run("access", func(t *testing.T) {
		a := newAccessEvidence(t, accessReadMissing)
		res := a.investigate(nil)
		res.AccessReport.Source, res.AccessReport.Summary = report.SourceDeterministic, forgedText
		c := a.check(t, nil, a.signal(), res)
		if c.Displayed == nil || c.Displayed.Summary == forgedText || c.Displayed.Source != report.SourceDeterministic {
			t.Errorf("shown = %+v", c.Displayed)
		}
	})
	t.Run("activity", func(t *testing.T) {
		h := newHarness(t, alwaysAccept)
		h.evidence.setRows(demoRows(false))
		facts := report.BuildFacts(report.Signal{EvidenceID: "E1", WindowStart: minute, WindowEnd: signalEnd, ObservedRequests: spikeReads},
			evidenceItems(demoRows(false)))
		forged := report.Deterministic(facts)
		forged.Summary = forgedText
		c := cases.JobClaim{Job: cases.Job{IncidentID: 42, Step: cases.StepInvestigate}}
		o, _, err := h.w.checkResult(ctx, c, facts.Signal, investigator.Result{Status: investigator.StatusReported, Report: &forged})
		if err != nil || strings.Contains(string(o.DisplayedReport), forgedText) || !strings.Contains(string(o.Report), forgedText) {
			t.Errorf("shown = %s, %v", o.DisplayedReport, err)
		}
	})
}
