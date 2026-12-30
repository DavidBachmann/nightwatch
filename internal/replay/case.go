package replay

import (
	"fmt"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

var leadIDs = []string{"count-requests", "count-matched", "count-unexplained", "count-coverage", "count-matches", "count-failed",
	"count-usual", "count-succeeded", "count-attempts", "count-approval", "count-none"}

// PublicCaseLive converts one frame of a case page.
func PublicCaseLive(v watchman.CaseLive, s Scope) (CaseLive, error) {
	c, err := newConv(s)
	if err != nil {
		return CaseLive{}, err
	}
	l := c.caseLive(v)
	return l, c.done()
}

func (c *conv) caseLive(v watchman.CaseLive) CaseLive {
	o := CaseLive{CaseID: c.caseID("case_id", v.CaseID), State: c.oneOf("state", v.State, caseStates),
		Acknowledged: c.operatorStep("acknowledged", v.Acknowledged, false), Resolved: c.operatorStep("resolved", v.Resolved, true),
		Counts: []LeadCount{}, CountEvidenceID: c.optionalEvidenceID("count_evidence_id", v.CountEvidenceID),
		Check: CaseCheck{Verification: c.oneOf("check.verification", v.Check.Verification, verifications), Rules: []string{},
			Notes: []CheckNote{}},
		HasReport: v.HasReport, Gaps: []string{}, Unknowns: []string{}, Timeline: []Event{}, Evidence: []EvidenceRow{},
		UpdatedAt: c.at("updated_at", v.UpdatedAt)}
	o.Investigation = c.investigation("investigation", v.Investigation)
	o.Containment = c.containment("containment", v.Containment)
	w := caseStateWords[o.State]
	o.StateLabel, o.StateTone, o.StateIcon = w[0], w[1], w[2]
	if o.State == "investigating" && o.Investigation != nil && o.Investigation.State == "dispatched" {
		o.StateLabel = investigatorDispatched
	}
	for i, n := range list(c, "counts", v.Counts) {
		p := fmt.Sprintf("counts[%d]", i)
		lc := LeadCount{ID: c.oneOf(p+".id", n.ID, leadIDs), Tone: c.oneOf(p+".tone", n.Tone, tones)}
		if slices.Contains(leadWords, n.Value) || leadValuePattern.MatchString(n.Value) {
			lc.Value = n.Value
		} else {
			c.fail(p+".value", "not a count or a coverage word")
		}
		lc.Label = leadLabels[lc.ID]
		o.Counts = append(o.Counts, lc)
	}
	if v.CountSource != "" {
		o.CountSource = leadSourceText
	}
	o.Page = CasePageState{State: c.oneOf("page.state", v.Page.State, pageStates)}
	pw := pageWords[o.Page.State]
	o.Page.Label, o.Page.Tone = pw[0], pw[1]
	if o.Check.Verification == "rejected" {
		o.Check.Notes = append(o.Check.Notes, CheckNote{Label: rejectedLabel, Text: rejectedText})
	}
	if v.EvidenceError != "" {
		o.EvidenceError = evidenceDown
	}
	for i, e := range list(c, "evidence", v.Evidence) {
		p := fmt.Sprintf("evidence[%d]", i)
		row := EvidenceRow{EvidenceID: c.evidenceID(p+".evidence_id", e.EvidenceID), Tool: c.oneOf(p+".tool", e.Tool, append([]string{""}, tools...)),
			Collected: c.match(p+".collected", e.Collected, clockPattern, "15:04:05"), Status: c.oneOf(p+".status", e.Status, evidenceStates),
			Coverage: c.oneOf(p+".coverage", e.Coverage, coverages), Truncated: e.Truncated, Strict: []Field{}, Operator: []Field{}}
		kind := "tool"
		if row.Tool == "" {
			kind = "signal"
		}
		row.Label = evidenceLabel(kind, row.Tool)
		o.Evidence = append(o.Evidence, row)
	}
	return o
}

// operatorStep keeps the time of an acknowledgement or a resolution. The
// operator's name and reason stay private.
func (c *conv) operatorStep(f string, a *watchman.OperatorAction, withReason bool) *OperatorStep {
	if a == nil {
		return nil
	}
	o := &OperatorStep{By: operatorWord, At: c.at(f+".at", a.At)}
	if withReason {
		o.Reason = reasonPrivate
	}
	return o
}

// PublicCase converts the case view of the operator API.
func PublicCase(v watchman.CaseView, s Scope) (Case, error) {
	c, err := newConv(s)
	if err != nil {
		return Case{}, err
	}
	o := c.caseView(v)
	return o, c.done()
}

func (c *conv) caseView(v watchman.CaseView) Case {
	o := Case{CaseID: c.caseID("case_id", v.CaseID), State: c.oneOf("state", v.State, caseStates),
		Severity: c.oneOf("severity", v.Severity, severities), Signal: c.oneOf("signal", v.Signal, signals),
		Credential: c.s.Names.Vendor, Application: c.s.Names.App, FirstSeen: c.at("first_seen", v.FirstSeen),
		LastSeen: c.at("last_seen", v.LastSeen), OpenedAt: c.at("opened_at", v.OpenedAt),
		Assessment: c.oneOf("assessment", v.Assessment, append([]string{""}, assessments...)),
		Confidence: c.oneOf("confidence", v.Confidence, confidences), Techniques: []Technique{},
		Verification: c.oneOf("verification", v.Verification, verifications),
		Acknowledged: c.operatorStep("acknowledged", v.Acknowledged, false), Resolved: c.operatorStep("resolved", v.Resolved, true),
		JobSourceMissing: v.JobSourceMissing, Evidence: []Evidence{}}
	o.Kind, o.Title, o.StatusLabel = caseKind(o.Signal), caseTitle(o.Signal == "baseline_sign_in_failures", c.s.Names), caseStateWords[o.State][0]
	for i, t := range list(c, "techniques", v.Techniques) {
		p := fmt.Sprintf("techniques[%d]", i)
		o.Techniques = append(o.Techniques, Technique{ID: c.match(p+".id", t.ID, techniquePattern, "T1078.004"),
			Name: c.match(p+".name", t.Name, techniqueName, "a technique name")})
	}
	if r := v.Report; r != nil {
		pr := &Report{Assessment: c.oneOf("report.assessment", string(r.Assessment), assessments),
			RecommendedAction: c.oneOf("report.recommended_action.type", string(r.RecommendedAction.Type), optionalActions),
			Hypotheses:        []Hypothesis{}, Source: c.oneOf("report.source", string(r.Source), sources),
			Attribution: &Attribution{MatchedRequests: c.countInt("report.attribution.matched_requests", r.Attribution.MatchedRequests),
				UnmatchedRequests: c.countInt("report.attribution.unmatched_requests", r.Attribution.UnmatchedRequests),
				Coverage:          c.oneOf("report.attribution.coverage", string(r.Attribution.Coverage), coverages)}}
		pr.ActionLabel, pr.WrittenBy = actionLabels[pr.RecommendedAction], writtenBy(pr.Source)
		for i, h := range list(c, "report.hypotheses", r.Hypotheses) {
			tone := "plain"
			if h.Status == "open" {
				tone = "gap"
			}
			pr.Hypotheses = append(pr.Hypotheses, c.hypothesis(fmt.Sprintf("report.hypotheses[%d]", i), string(h.Status), tone, h.Evidence))
		}
		o.Report = pr
	}
	if t := v.Triage; t != nil {
		o.Triage = &Triage{Decision: c.oneOf("triage.decision", string(t.Decision), decisions), Evidence: c.evidenceIDs("triage.evidence", t.Evidence)}
	}
	for i, e := range list(c, "evidence", v.Evidence) {
		p := fmt.Sprintf("evidence[%d]", i)
		pe := Evidence{EvidenceID: c.evidenceID(p+".evidence_id", e.EvidenceID), Kind: c.oneOf(p+".kind", e.Kind, evidenceKinds),
			Tool: c.oneOf(p+".tool", e.Tool, append([]string{""}, tools...)), Status: c.oneOf(p+".status", e.Status, evidenceStates),
			Coverage: c.oneOf(p+".coverage", e.Coverage, coverages), Truncated: e.Truncated, CollectedAt: c.at(p+".collected_at", e.CollectedAt)}
		pe.Label = evidenceLabel(pe.Kind, pe.Tool)
		o.Evidence = append(o.Evidence, pe)
	}
	if v.EvidenceError != "" {
		o.EvidenceError = evidenceDown
	}
	if h := v.PageHold; h != nil {
		o.PageHold = &PageHold{UpdateNo: c.countInt("page_hold.update_no", h.UpdateNo), State: c.oneOf("page_hold.state", h.State, pageHoldStates),
			Outcome: c.oneOf("page_hold.outcome", h.Outcome, holdOutcomes), Deadline: c.at("page_hold.deadline", h.Deadline),
			DecidedAt: c.atPtr("page_hold.decided_at", h.DecidedAt), Evidence: c.evidenceIDs("page_hold.evidence", h.Evidence)}
		o.PageHold.Text = pageHoldText(*o.PageHold)
	}
	if rc := v.RuleComparison; rc != nil {
		o.RuleComparison = &RuleComparison{AtDetection: c.ruleCheck("rule_comparison.at_detection", rc.AtDetection, "At detection"),
			AtDecision: c.ruleCheck("rule_comparison.at_decision", rc.AtDecision, "At the decision")}
	}
	if b := v.Baseline; b != nil {
		pb := &CaseBaseline{Kind: c.oneOf("baseline.kind", b.Kind, windowKinds), NoCredential: b.NoCredential, SignIn: b.SignIn,
			Period: c.period("baseline.period", b.Period), Members: c.countInt("baseline.members", b.Members), Counted: b.Counted,
			Windows: []BaselineWindow{}}
		for i, w := range list(c, "baseline.windows", b.Windows) {
			p := fmt.Sprintf("baseline.windows[%d]", i)
			pb.Windows = append(pb.Windows, BaselineWindow{Start: c.at(p+".start", w.Start), End: c.at(p+".end", w.End),
				Kind: c.oneOf(p+".kind", w.Kind, windowKinds), Partial: w.Partial, Counted: w.Counted,
				Members: c.countInt(p+".members", w.Members), RecordedAt: c.at(p+".recorded_at", w.RecordedAt)})
		}
		pb.Text = caseBaselineText(*pb)
		o.Baseline = pb
		o.Operation = c.operation(b.Operation)
	}
	o.Containment = c.containment("containment", v.Containment)
	return o
}

var checkStatuses = []string{"ok", "no_answer", "not_connected"}

func (c *conv) ruleCheck(f string, r *watchman.RuleCheck, stage string) *RuleCheck {
	if r == nil {
		return nil
	}
	o := &RuleCheck{Outcome: c.oneOf(f+".outcome", r.Outcome, outcomes), EvidenceID: c.optionalEvidenceID(f+".evidence_id", r.EvidenceID),
		Status: c.oneOf(f+".status", r.Status, checkStatuses), Coverage: c.oneOf(f+".coverage", r.Coverage, coverages),
		Requests: c.countInt(f+".requests", r.Requests), WithReceipt: c.countInt(f+".with_receipt", r.WithReceipt),
		Signed: c.countInt(f+".signed", r.Signed), CheckedAt: c.at(f+".checked_at", r.CheckedAt)}
	o.Text = ruleCheckText(*o, stage)
	return o
}
