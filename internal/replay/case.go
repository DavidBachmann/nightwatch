package replay

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

var leadIDs = []string{"count-requests", "count-matched", "count-unexplained", "count-coverage", "count-matches", "count-failed",
	"count-usual", "count-succeeded", "count-attempts", "count-approval", "count-none"}

// PublicCaseLive converts one frame of a case page.
func PublicCaseLive(v detector.CaseLive, s Scope) (CaseLive, error) {
	c, err := newConv(s)
	if err != nil {
		return CaseLive{}, err
	}
	l := c.caseLive(v)
	return l, c.done()
}

func (c *conv) caseLive(v detector.CaseLive) CaseLive {
	o := CaseLive{CaseID: c.caseID("case_id", v.CaseID), State: c.oneOf("state", v.State, caseStates),
		Acknowledged: c.operatorStep("acknowledged", v.Acknowledged, false), Resolved: c.operatorStep("resolved", v.Resolved, true),
		Counts: []LeadCount{}, CountEvidenceID: c.optionalEvidenceID("count_evidence_id", v.CountEvidenceID),
		Check: CaseCheck{Verification: c.oneOf("check.verification", v.Check.Verification, verifications), Rules: []string{},
			Notes: []CheckNote{}},
		HasReport: v.HasReport, Evidence: []EvidenceRow{}, UpdatedAt: c.at("updated_at", v.UpdatedAt)}
	o.Investigation = c.investigation("investigation", v.Investigation)
	o.Containment = c.containment("containment", v.Containment)
	withRecommendation(o.Investigation, o.Containment)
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
			Coverage: c.oneOf(p+".coverage", e.Coverage, coverages), Truncated: e.Truncated}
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
func (c *conv) operatorStep(f string, a *detector.OperatorAction, withReason bool) *OperatorStep {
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
func PublicCase(v detector.CaseView, s Scope) (Case, error) {
	c, err := newConv(s)
	if err != nil {
		return Case{}, err
	}
	o := c.caseView(v)
	return o, c.done()
}

func (c *conv) caseView(v detector.CaseView) Case {
	o := Case{CaseID: c.caseID("case_id", v.CaseID), State: c.oneOf("state", v.State, caseStates),
		Severity: c.oneOf("severity", v.Severity, severities), Signal: c.oneOf("signal", v.Signal, signals),
		Credential: c.s.Names.Vendor, Application: c.s.Names.App, FirstSeen: c.at("first_seen", v.FirstSeen),
		LastSeen: c.at("last_seen", v.LastSeen), OpenedAt: c.at("opened_at", v.OpenedAt),
		Assessment: c.oneOf("assessment", v.Assessment, append([]string{""}, assessments...)),
		Confidence: c.oneOf("confidence", v.Confidence, confidences), Techniques: []Technique{},
		Verification: c.oneOf("verification", v.Verification, verifications),
		Acknowledged: c.operatorStep("acknowledged", v.Acknowledged, false), Resolved: c.operatorStep("resolved", v.Resolved, true),
		JobSourceMissing: v.JobSourceMissing, Evidence: []Evidence{}}
	o.Kind, o.Title, o.StatusLabel = caseKind(o.Signal), caseTitle(o.Signal == signInSignal, c.s.Names), caseStateWords[o.State][0]
	// The techniques describe the rule behind the signal, so the detector's
	// own table of the checked signal gives them, and the view's list
	// stays unread.
	for _, t := range detect.Signal(o.Signal).Techniques() {
		o.Techniques = append(o.Techniques, Technique{ID: t.ID, Name: t.Name})
	}
	if r := v.Report; r != nil {
		pr := &Report{Assessment: c.oneOf("report.assessment", string(r.Assessment), assessments),
			RecommendedAction: c.oneOf("report.recommended_action.type", string(r.RecommendedAction.Type), optionalActions),
			Hypotheses:        []Hypothesis{}, Source: c.oneOf("report.source", string(r.Source), sources),
			Attribution: &Attribution{MatchedRequests: c.countInt("report.attribution.matched_requests", r.Attribution.MatchedRequests),
				UnmatchedRequests: c.countInt("report.attribution.unmatched_requests", r.Attribution.UnmatchedRequests),
				Coverage:          c.oneOf("report.attribution.coverage", string(r.Attribution.Coverage), coverages)}}
		pr.WrittenBy = writtenBy(pr.Source)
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
	o.SignIn = c.signIn("sign_in", v.SignIn, v.Evidence)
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
	if o.Report != nil {
		o.Report.ActionLabel = recommendation(o.Report.RecommendedAction, o.Containment)
	}
	o.Deliveries = c.deliveries("deliveries", v.Deliveries, v.Timeline, o.Severity)
	return o
}

// The kinds and states of a delivery, and its holds. Test pages and
// notices belong to no case, so a case view holds neither; the replay
// would leave them out.
var (
	deliveryKinds  = []string{string(cases.KindPage), string(cases.KindExport), string(cases.KindTest), string(cases.KindNotice)}
	deliveryStates = []string{string(cases.DeliveryPending), string(cases.DeliveryAccepted), string(cases.DeliveryFailed),
		string(cases.TriageDropped)}
	deliveryHolds = []string{detector.HoldTriage, detector.HoldApproval}
)

// notifierAnswer finds a provider's answer in a Notifier line of the case
// timeline: a page by its update number, or the case file, the result,
// and the provider that accepted it. The rest of the line stays unread,
// because it holds the provider's errors.
var notifierAnswer = regexp.MustCompile(`^(?:Page ([1-9][0-9]{0,8})|Case file export): (accepted|failed)\b(?: by ([^ .;]+))?`)

// answer is a provider's answer to one delivery, at its time.
type answer struct {
	at time.Time
	by string
}

// deliveries converts the emails of a case. The time of each answer comes
// from its Notifier line in the case timeline. The notifier emails every
// case file on cases.ExportRoute, whose receipts name that route as the
// provider. A page that another provider accepted did not go by email, so
// the replay leaves it out. A page without a provider's acceptance has no
// provider yet, and the replay tells it as an email.
func (c *conv) deliveries(f string, ds []detector.DeliveryView, timeline []detector.TimelineEntry, severity string) []Delivery {
	pages, files := map[string]answer{}, map[string][]answer{}
	for i, e := range list(c, "timeline", timeline) {
		m := notifierAnswer.FindStringSubmatch(e.Text)
		if e.Source != "Notifier" || m == nil {
			continue
		}
		a := answer{at: c.at(fmt.Sprintf("timeline[%d].at", i), e.At), by: m[3]}
		if m[1] == "" {
			files[m[2]] = append(files[m[2]], a)
		} else if _, ok := pages[m[1]+" "+m[2]]; !ok {
			pages[m[1]+" "+m[2]] = a
		}
	}
	out := []Delivery{}
	for i, d := range list(c, f, ds) {
		p := fmt.Sprintf("%s[%d]", f, i)
		o := Delivery{Kind: c.oneOf(p+".kind", d.Kind, deliveryKinds), UpdateNo: c.countInt(p+".update_no", d.UpdateNo),
			Status: c.oneOf(p+".status", d.Status, deliveryStates), Holds: []string{}}
		if o.UpdateNo < 1 {
			c.fail(p+".update_no", "not an update number")
		}
		for j, h := range list(c, p+".holds", d.Holds) {
			o.Holds = append(o.Holds, c.oneOf(fmt.Sprintf("%s.holds[%d]", p, j), h, deliveryHolds))
		}
		var a answer
		var ok bool
		switch o.Kind {
		case string(cases.KindPage):
			if a, ok = pages[strconv.Itoa(o.UpdateNo)+" "+o.Status]; ok && a.by != "" && a.by != cases.ExportRoute {
				continue
			}
		case string(cases.KindExport):
			// A case has one case file, so the answers of case files go to
			// them in order.
			if q := files[o.Status]; len(q) > 0 {
				a, ok, files[o.Status] = q[0], true, q[1:]
			}
		default:
			continue
		}
		if ok {
			o.At = &a.at
		}
		o.Label, o.Recipient, o.StatusText = deliveryLabel(o.Kind, o.UpdateNo, severity), recipientText, deliveryStatusText(o)
		out = append(out, o)
	}
	return out
}

var checkStatuses = []string{"ok", "no_answer", "not_connected"}

func (c *conv) ruleCheck(f string, r *detector.RuleCheck, stage string) *RuleCheck {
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
