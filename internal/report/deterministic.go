package report

import (
	"fmt"
	"regexp"
)

// defaultIntegration names the integration in text when its ref is not
// plain.
const defaultIntegration = "the integration"

// plainRef matches a ref that is safe to put in template text as it is.
var plainRef = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// plainText reports a ref that template text may hold. A ref that looks
// like a web address or holds a proof word would make the report fail
// Validate.
func plainText(ref string) bool {
	return plainRef.MatchString(ref) && !hasLink(ref) && proofWord(ref) == ""
}

// Fixed texts that several templates share.
const (
	escalateImpact = "Escalation keeps the integration running while a person reviews the case."
	observeImpact  = "Observing does not change the integration. A person still reviews the case."
	guidanceImpact = "A review of the provider guidance does not change the integration unless the provider asks for a new credential."
	outsiderText   = "Someone outside the approved jobs used the credential."
	outsiderCheck  = "Provider-side access logs that identify the client or network behind the unmatched requests."
)

// Deterministic builds a report from facts alone, with fixed templates. It
// needs f.Signal; with it, the report passes Validate. It takes the
// cautious choice wherever the facts leave room: missing evidence leads to
// escalation, and an unknown advisory counts as one that may apply.
func Deterministic(f Facts) Report {
	attr := f.attribution()
	b := builder{f: f, integration: defaultIntegration}
	if plainText(f.Signal.IntegrationRef) {
		b.integration = f.Signal.IntegrationRef
	}

	r := Report{
		Attribution:  attr,
		Source:       SourceDeterministic,
		Observations: b.observations(),
		Unknowns:     b.unknowns(),
	}

	var jobsID, exposureID, advisoryID string
	if f.Jobs != nil {
		jobsID = f.Jobs.EvidenceID
	}
	if f.Exposure != nil {
		exposureID = f.Exposure.EvidenceID
	}
	if f.Advisory != nil {
		advisoryID = f.Advisory.EvidenceID
	}
	signalID := f.Signal.EvidenceID

	switch {
	case f.Jobs == nil && f.JobSourceMissing:
		// Every request is observed, and none is shown to be approved or
		// unapproved. A count above the baseline is not a count of
		// unapproved requests, so the text gives none.
		r.Assessment = AssessmentInsufficientEvidence
		r.Summary = fmt.Sprintf("%s The requests through %s cannot be checked against approved jobs. A person must review the case.",
			ApprovalUnknown, b.integration)
		r.Hypotheses = []Hypothesis{
			{
				Text:             "Approved work that no connected job history records made the requests.",
				Status:           HypothesisOpen,
				Evidence:         cites(signalID),
				WouldDistinguish: "A job history from the scheduler, connected to the evidence service, that lists the requests.",
			},
			{Text: outsiderText, Status: HypothesisOpen, Evidence: cites(signalID), WouldDistinguish: outsiderCheck},
		}
		r.RecommendedAction = Action{
			Type:      ActionPreserveAndEscalate,
			Rationale: "No job history is connected, so approval of the requests is unknown.",
			Impact:    escalateImpact,
			Evidence:  cites(signalID),
		}

	case f.Jobs == nil:
		r.Assessment = AssessmentInsufficientEvidence
		r.Summary = fmt.Sprintf("The investigator could not check the requests through %s against approved jobs for the signal window. A person must review the case.", b.integration)
		r.Hypotheses = b.openHypotheses(signalID, jobsID)
		r.RecommendedAction = Action{
			Type:      ActionPreserveAndEscalate,
			Rationale: "match_jobs gave no usable result for the signal window, so the requests cannot be attributed to approved work.",
			Impact:    escalateImpact,
			Evidence:  cites(signalID),
		}

	case f.shortfall():
		held, _ := f.heldRequests()
		r.Assessment = AssessmentInsufficientEvidence
		r.Summary = fmt.Sprintf("The evidence service holds fewer requests than the detector counted through %s: %d against %d. A person must review the case.",
			b.integration, held, f.Signal.ObservedRequests)
		r.Hypotheses = []Hypothesis{
			{
				Text:             "The collector did not send response receipts for every request in the signal window.",
				Status:           HypothesisOpen,
				Evidence:         cites(signalID, jobsID),
				WouldDistinguish: "Response receipts from the collector for the signal window.",
			},
			{Text: outsiderText, Status: HypothesisOpen, Evidence: cites(signalID), WouldDistinguish: outsiderCheck},
		}
		r.RecommendedAction = Action{
			Type:      ActionPreserveAndEscalate,
			Rationale: "The evidence service holds fewer requests than the detector counted, so the evidence cannot account for every request.",
			Impact:    escalateImpact,
			Evidence:  cites(signalID, jobsID),
		}

	case attr.Coverage == CoverageComplete && attr.UnmatchedRequests > 0:
		r.Assessment = AssessmentSuspectedMisuse
		r.Summary = fmt.Sprintf("No approved job accounts for %d of %d requests through %s, and scheduler coverage is complete. The evidence cannot identify the caller.",
			attr.UnmatchedRequests, attr.MatchedRequests+attr.UnmatchedRequests, b.integration)
		r.Hypotheses = []Hypothesis{
			{Text: outsiderText, Status: HypothesisSupported, Evidence: cites(signalID, jobsID), WouldDistinguish: outsiderCheck},
			{
				Text:             "An approved job ran without a signed receipt.",
				Status:           HypothesisContradicted,
				Evidence:         cites(jobsID),
				WouldDistinguish: "A signed scheduler receipt that lists the unmatched requests.",
			},
		}
		r.RecommendedAction = Action{
			Type:      ActionReviewSuspension,
			Rationale: fmt.Sprintf("No approved job accounts for %d requests, and the scheduler has reported every approved job for the window.", attr.UnmatchedRequests),
			Impact:    "Pausing the integration delays the work that depends on it until a new credential is in place.",
			Evidence:  cites(jobsID, exposureID),
		}

	case attr.Coverage == CoverageComplete && attr.MatchedRequests > 0:
		r.Assessment = AssessmentAttributed
		r.Summary = fmt.Sprintf("Signed job receipts account for all %d requests through %s in the window.", attr.MatchedRequests, b.integration)
		r.Hypotheses = []Hypothesis{
			{
				Text:             "An approved job accounts for every request in the window.",
				Status:           HypothesisSupported,
				Evidence:         cites(jobsID),
				WouldDistinguish: "Requests in the window that no signed job receipt lists.",
			},
			{
				Text:             "Someone outside the approved jobs used the credential in the window.",
				Status:           HypothesisContradicted,
				Evidence:         cites(jobsID),
				WouldDistinguish: "Requests in the window that no signed job receipt lists.",
			},
		}
		r.RecommendedAction = b.advisoryAction("Signed job receipts account for every request in the window", jobsID, advisoryID)
		if r.RecommendedAction.Type == ActionReviewProviderGuidance {
			r.Summary += " " + b.advisorySentence()
		}

	case attr.Coverage == CoverageComplete:
		r.Assessment = AssessmentNoIssueObserved
		r.Summary = fmt.Sprintf("The evidence service recorded no requests through %s in the window, and scheduler coverage is complete.", b.integration)
		r.Hypotheses = []Hypothesis{{
			Text:             "The credential was not used in the window.",
			Status:           HypothesisSupported,
			Evidence:         cites(jobsID),
			WouldDistinguish: "Response receipts for the window from another collector.",
		}}
		r.RecommendedAction = b.advisoryAction("The evidence service holds no requests for the window", jobsID, advisoryID)

	default:
		coverage := "partial"
		if attr.Coverage != CoveragePartial {
			coverage = "missing"
		}
		r.Assessment = AssessmentInsufficientEvidence
		r.Hypotheses = b.openHypotheses(signalID, jobsID)
		r.RecommendedAction = Action{
			Type:     ActionPreserveAndEscalate,
			Impact:   escalateImpact,
			Evidence: cites(jobsID),
		}
		if attr.UnmatchedRequests == 0 {
			r.Summary = fmt.Sprintf("Signed job receipts account for all %d requests through %s, but scheduler coverage for the window is %s. A person must review the case.",
				attr.MatchedRequests, b.integration, coverage)
			r.RecommendedAction.Rationale = fmt.Sprintf("Scheduler coverage is %s, so the scheduler has not vouched for every approved job in the window.", coverage)
		} else {
			r.Summary = fmt.Sprintf("The evidence cannot attribute %d requests through %s, because scheduler coverage for the window is %s. A person must review the case.",
				attr.UnmatchedRequests, b.integration, coverage)
			r.RecommendedAction.Rationale = fmt.Sprintf("Scheduler coverage is %s, so %d requests are unattributed, not shown to be unapproved.", coverage, attr.UnmatchedRequests)
		}
	}
	return r
}

type builder struct {
	f           Facts
	integration string
}

// advisoryAction recommends observing only when the advisory check ruled
// every advisory out. An advisory that applies, or a check without a clear
// answer, calls for a review of the provider guidance.
func (b builder) advisoryAction(finding, jobsID, advisoryID string) Action {
	if b.f.advisoryRuledOut() {
		return Action{
			Type:      ActionObserve,
			Rationale: finding + ", and no provider advisory overlaps it.",
			Impact:    observeImpact,
			Evidence:  cites(jobsID, advisoryID),
		}
	}
	return Action{
		Type:      ActionReviewProviderGuidance,
		Rationale: finding + ", but " + b.advisoryClause() + ".",
		Impact:    guidanceImpact,
		Evidence:  cites(jobsID, advisoryID),
	}
}

// advisoryClause describes an advisory that applies or may apply.
func (b builder) advisoryClause() string {
	a := b.f.Advisory
	switch {
	case a == nil:
		return "the advisory check gave no usable result"
	case a.Several:
		return "more than one provider advisory overlaps the window"
	default:
		return "a provider advisory overlaps the window"
	}
}

func (b builder) advisorySentence() string {
	if b.f.Advisory == nil {
		return "The advisory check gave no usable result, so the provider guidance needs a review."
	}
	return "A provider advisory overlaps the window and needs a separate review."
}

// cites returns the non-empty IDs as a new citation list, never nil, so that
// lists in one report never share an array.
func cites(ids ...string) []string {
	out := []string{}
	for _, id := range ids {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

func (b builder) openHypotheses(signalID, jobsID string) []Hypothesis {
	return []Hypothesis{
		{
			Text:             "An approved job that the scheduler has not reported yet explains the unmatched requests.",
			Status:           HypothesisOpen,
			Evidence:         cites(jobsID),
			WouldDistinguish: "A later signed receipt or coverage statement from the scheduler for the window.",
		},
		{Text: outsiderText, Status: HypothesisOpen, Evidence: cites(signalID), WouldDistinguish: outsiderCheck},
	}
}

func (b builder) observations() []Observation {
	f := b.f
	var out []Observation
	add := func(id, format string, args ...any) {
		if id != "" {
			out = append(out, Observation{Text: fmt.Sprintf(format, args...), Evidence: []string{id}})
		}
	}

	s := f.Signal
	subject := b.integration
	if subject == defaultIntegration {
		subject = "The integration"
	}
	add(s.EvidenceID, "%s made %d requests in the signal window against a baseline of %d, from %d regions against %d expected.",
		subject, s.ObservedRequests, s.ExpectedRequests, s.RegionsObserved, s.RegionsExpected)

	if a := f.Activity; a != nil {
		add(a.EvidenceID, "The evidence service counted %d requests on the credential against %d expected, from %d regions against %d expected.",
			a.Observed, a.Expected, a.RegionsObserved, a.RegionsExpected)
	}
	if j := f.Jobs; j != nil {
		switch j.Coverage {
		case CoverageComplete:
			add(j.EvidenceID, "The scheduler has reported every approved job for the window. Signed job receipts account for %d requests, and %d requests match no approved job.",
				j.Matched, j.Unmatched)
		case CoveragePartial:
			if j.Unmatched == 0 {
				add(j.EvidenceID, "The scheduler has reported approved jobs for only part of the window. Signed job receipts account for all %d requests.", j.Matched)
			} else {
				add(j.EvidenceID, "The scheduler has reported approved jobs for only part of the window. Signed job receipts account for %d requests; %d requests are unmatched and may belong to jobs not reported yet.",
					j.Matched, j.Unmatched)
			}
		default:
			if j.Unmatched == 0 {
				add(j.EvidenceID, "The scheduler has not reported approved jobs for the window. Signed job receipts account for all %d requests.", j.Matched)
			} else {
				add(j.EvidenceID, "The scheduler has not reported approved jobs for the window. Signed job receipts account for %d requests; %d requests are unattributed, not shown to be unapproved.",
					j.Matched, j.Unmatched)
			}
		}
	}
	if e := f.Exposure; e != nil {
		if e.DistinctRecords != nil {
			add(e.EvidenceID, "Successful responses returned %d distinct records in %d rows.", *e.DistinctRecords, e.RowsReturned)
		} else {
			add(e.EvidenceID, "Successful responses returned %d rows. Some responses did not list their records, so the distinct record count is unknown.", e.RowsReturned)
		}
	}
	if a := f.Advisory; a != nil {
		switch {
		case a.Several:
			add(a.EvidenceID, "More than one curated provider advisory for this integration overlaps the window.")
		case a.Applies:
			add(a.EvidenceID, "A curated provider advisory for this integration overlaps the window.")
		default:
			add(a.EvidenceID, "No curated provider advisory for this integration overlaps the window.")
		}
	}
	if i := f.Identity; i != nil {
		status := "unknown"
		if plainText(i.Status) {
			status = i.Status
		}
		add(i.EvidenceID, "The credential is %d days old, its status is %s, and its scopes changed %d times in the grant window.",
			i.AgeDays, status, i.ScopeChanges)
	}
	if d := f.Deployment; d != nil {
		add(d.EvidenceID, "%d releases were deployed in the grant window.", d.ReleasesInWindow)
	}
	return out
}

func (b builder) unknowns() []string {
	out := []string{
		"Who sent the requests.",
		"Whether the caller kept the returned data.",
	}
	for _, tool := range b.f.Missing {
		switch tool {
		case ToolMatchJobs:
			text := "match_jobs gave no usable result for the signal window, so attribution to approved jobs is unknown."
			if b.f.JobSourceMissing {
				text = ApprovalUnknown
			}
			out = append(out, text)
		case ToolSummarizeExposure:
			out = append(out, "summarize_exposure gave no usable result for the signal window, so the number of records returned is unknown.")
		case ToolCheckAdvisory:
			out = append(out, "check_advisory gave no usable result for the signal window, so it is unknown whether a provider advisory applies.")
		}
	}
	if j := b.f.Jobs; j != nil && j.Coverage == CoveragePartial {
		out = append(out, "Whether the scheduler will report approved jobs for the rest of the window.")
	}
	if e := b.f.Exposure; e != nil && e.DistinctRecords == nil {
		out = append(out, "How many distinct records the responses returned.")
	}
	return out[:min(len(out), MaxUnknowns)]
}
