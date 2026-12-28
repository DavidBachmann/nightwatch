package report

import (
	"fmt"
	"strings"
)

// DeterministicAccess builds an access report from facts alone, with fixed
// templates. It needs f.Signal; with it, the report passes ValidateAccess.
// It reaches the same assessment and action as any valid report, because
// the facts permit only one of each.
func DeterministicAccess(f AccessFacts) AccessReport {
	assessment, action, _ := accessAssessment(f)
	b := accessBuilder{f: f, integration: defaultIntegration}
	if plainText(f.Signal.IntegrationRef) {
		b.integration = f.Signal.IntegrationRef
	}
	jobs, uploads := f.linkedJobs()
	signalID := f.Signal.EvidenceID
	var linkID string
	if f.Link != nil {
		linkID = f.Link.EvidenceID
	}

	r := AccessReport{
		Assessment:      assessment,
		Observations:    b.observations(),
		MissingEvidence: f.missingEvidence(),
		Link:            f.linkClaim(),
		JobActivity:     f.jobClaims(),
		Focus:           f.Focus(),
		Source:          SourceDeterministic,
	}
	if assessment == AssessmentLinkedAccess {
		r.Summary = fmt.Sprintf("The gateway and the scheduler link the case's request through %s to %s, which %s created. The access is still unexpected, and its cause is unknown.",
			b.integration, refList("job", "jobs", jobs), refList("upload", "uploads", uploads))
		r.Hypotheses = []Hypothesis{
			{
				Text:             "The job reads this data as part of its normal work.",
				Status:           HypothesisOpen,
				Evidence:         cites(linkID),
				WouldDistinguish: "The permissions that the worker needs for its jobs, and whether the job's code reads this data.",
			},
			{
				Text:             "Someone used the job's session for an access outside its work.",
				Status:           HypothesisOpen,
				Evidence:         cites(linkID),
				WouldDistinguish: "The job's other accesses, and the gateway's session records for the job.",
			},
		}
		r.Unknowns = []string{"Why the job made the access.", "Whether the worker needs this access for its work."}
		evidence := cites(linkID)
		for _, j := range r.JobActivity {
			evidence = append(evidence, j.Evidence...)
		}
		r.RecommendedAction = Action{
			Type:      action,
			Rationale: "The access belongs to a job, so the worker's permissions and the job's other accesses show whether the access is needed.",
			Impact:    "A review changes nothing until a person decides to narrow the worker's permissions.",
			Evidence:  evidence[:min(len(evidence), MaxCitations)],
		}
		return r
	}

	switch l := f.Link; {
	case l == nil:
		r.Summary = fmt.Sprintf("The investigator could not link the case's request through %s to a job. The access is unexpected, and its cause is unknown.", b.integration)
	case f.Challenge != "":
		r.Summary = fmt.Sprintf("The link of the case's request through %s to a job changed after link_request, so no verified link remains. The access is unexpected, and its cause is unknown.", b.integration)
	case l.Requests == 0:
		r.Summary = fmt.Sprintf("No response receipt holds the case's request through %s, so it has no link to a job. The access is unexpected, and its cause is unknown.", b.integration)
	default:
		r.Summary = fmt.Sprintf("No verified link ties the case's request through %s to a job. The access is unexpected, and its cause is unknown.", b.integration)
	}
	r.Hypotheses = []Hypothesis{
		{
			Text:             "The credential's owner made the access outside any job.",
			Status:           HypothesisOpen,
			Evidence:         cites(signalID, linkID),
			WouldDistinguish: "A gateway record and a scheduler job record that tie the request to a job.",
		},
		{
			Text:             "Someone else used the credential.",
			Status:           HypothesisOpen,
			Evidence:         cites(signalID),
			WouldDistinguish: "The other uses of the credential, and the regions and times they came from.",
		},
	}
	r.Unknowns = []string{"Who made the access.", "Why the access happened."}
	var activityID string
	if f.Activity != nil {
		activityID = f.Activity.EvidenceID
	}
	r.RecommendedAction = Action{
		Type:      action,
		Rationale: "No verified link ties the access to a job, so the other uses of the credential need a review.",
		Impact:    "An investigation changes nothing until a person decides to restrict or rotate the credential.",
		Evidence:  cites(linkID, f.Challenge, activityID, signalID),
	}
	return r
}

type accessBuilder struct {
	f           AccessFacts
	integration string
}

func (b accessBuilder) observations() []Observation {
	f := b.f
	var out []Observation
	add := func(id, format string, args ...any) {
		if id != "" && len(out) < MaxObservations {
			out = append(out, Observation{Text: fmt.Sprintf(format, args...), Evidence: []string{id}})
		}
	}
	s := f.Signal
	subject := b.integration
	if subject == defaultIntegration {
		subject = "The integration"
	}
	add(s.EvidenceID, "%s made %d requests in the signal window against a baseline of %d.", subject, s.ObservedRequests, s.ExpectedRequests)

	if l := f.Link; l != nil {
		switch {
		case l.Requests == 0:
			add(l.EvidenceID, "No response receipt in the signal window holds the case's request for the credential.")
		case l.Linked == 1:
			jobs, uploads := f.linkedJobs()
			if f.Challenge != "" {
				jobs, uploads = []string{l.Links[0].JobRef}, []string{l.Links[0].UploadRef}
			}
			add(l.EvidenceID, "The gateway and the scheduler linked the case's request to %s, which %s created.",
				refList("job", "jobs", jobs), refList("upload", "uploads", uploads))
		default:
			add(l.EvidenceID, "The case's request has no verified link to a job, because %s.", linkGapReason(l.Links[0].Status))
		}
		add(f.Challenge, "A later check found that the link of the case's request no longer holds.")
		for _, ref := range f.LinkedJobRefs() {
			j, ok := f.Jobs[ref]
			switch {
			case !ok:
			case j.DistinctRecords != nil:
				add(j.EvidenceID, "Job %s made %d requests through %d operations in the grant window and received %d distinct records.",
					ref, j.Requests, j.Operations, *j.DistinctRecords)
			default:
				add(j.EvidenceID, "Job %s made %d requests through %d operations in the grant window. Some responses did not list their records, so the distinct record count is unknown.",
					ref, j.Requests, j.Operations)
			}
		}
	}
	if a := f.Activity; a != nil {
		add(a.EvidenceID, "The evidence service counted %d requests on the credential in the signal window against %d expected, from %d regions against %d expected.",
			a.Observed, a.Expected, a.RegionsObserved, a.RegionsExpected)
	}
	for _, o := range f.focusObservations() {
		if len(out) < MaxObservations {
			out = append(out, o)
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
	return out
}

func linkGapReason(code string) string {
	switch code {
	case LinkMissing:
		return "the gateway or the scheduler has no record for it"
	case LinkConflicting:
		return "the gateway or the scheduler has more than one record for it"
	case LinkOperationMismatch:
		return "the gateway names another operation for it than the case does"
	case LinkTimeMismatch:
		return "the gateway or the scheduler gives a time that does not fit it"
	}
	return "the gateway and the scheduler name different principals"
}

// refList names refs in text, such as "job W1" or "jobs W1 and W2".
func refList(one, many string, refs []string) string {
	switch len(refs) {
	case 0:
		return "no " + one
	case 1:
		return one + " " + refs[0]
	}
	return many + " " + strings.Join(refs[:len(refs)-1], ", ") + " and " + refs[len(refs)-1]
}
