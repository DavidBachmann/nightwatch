package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func accessSignal() Signal {
	return Signal{EvidenceID: "E1", IntegrationRef: "thumbnail-worker", WindowStart: signalStart, WindowEnd: signalEnd,
		ObservedRequests: 1, ExpectedRequests: 0, RegionsObserved: 1, RegionsExpected: 1}
}

func linkItem(id string, data string) EvidenceItem {
	return EvidenceItem{EvidenceID: id, Tool: ToolLinkRequest, WindowStart: signalStart, WindowEnd: signalEnd,
		Status: "ok", Coverage: "complete", Data: json.RawMessage(data)}
}

func jobItem(id string, data string) EvidenceItem {
	return EvidenceItem{EvidenceID: id, Tool: ToolJobActivity, Status: "ok", Coverage: "complete", Data: json.RawMessage(data)}
}

const (
	linkedData  = `{"requests":1,"linked":1,"links":[{"request_ref":"Q1","observed_at":"2026-12-27T03:41:15Z","status":"linked","job_ref":"W1","upload_ref":"U1","operation_ref":"O1"}]}`
	missingData = `{"requests":1,"linked":0,"links":[{"request_ref":"Q1","observed_at":"2026-12-27T03:41:15Z","status":"link_missing","job_ref":"","upload_ref":"","operation_ref":""}]}`
	jobData     = `{"job_ref":"W1","upload_ref":"U1","requests":3,"operations":3,"distinct_records":2,"first_at":null,"last_at":null,"by_operation":[]}`
)

// linkedFacts is the thumbnail case with a verified link: E2 links the read
// to job W1, and E3 is the job's activity.
func linkedFacts() AccessFacts {
	return BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData), jobItem("E3", jobData)})
}

// unlinkedFacts is the same case without the gateway record: E2 has no link,
// and E3 is compare_activity for the signal window.
func unlinkedFacts() AccessFacts {
	return BuildAccessFacts(accessSignal(), []EvidenceItem{
		linkItem("E2", missingData),
		{EvidenceID: "E3", Tool: ToolCompareActivity, WindowStart: signalStart, WindowEnd: signalEnd, Status: "ok", Coverage: "complete",
			Data: json.RawMessage(`{"observed_requests":1,"expected_requests":0,"regions_observed":1,"regions_expected":1,"new_region_refs":[]}`)},
	})
}

// challengedFacts is the linked case where job_activity, E3, withheld job
// W1 because the gateway now holds two records for the read.
func challengedFacts() AccessFacts {
	return BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData),
		{EvidenceID: "E3", Tool: ToolJobActivity, Status: "missing", Coverage: "none", ErrorCode: LinkConflicting, Data: json.RawMessage(`{}`)}})
}

func TestAChallengeWithdrawsTheLink(t *testing.T) {
	f := challengedFacts()
	if f.Challenge != "E3" || f.FullyLinked() || len(f.LinkedJobRefs()) != 0 {
		t.Fatalf("facts = %+v, want E3 to withdraw the link", f)
	}
	// A refused call with an unknown job ref is no challenge.
	refused := BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData),
		{EvidenceID: "E3", Tool: ToolJobActivity, Status: "invalid", ErrorCode: "job_not_linked", Data: json.RawMessage(`{}`)}})
	if refused.Challenge != "" || !refused.FullyLinked() {
		t.Errorf("refused call = %+v", refused)
	}
	// The detector's link check challenges the link when it finds another job
	// or no link, and confirms it when it finds the same job.
	check := func(id, data string) EvidenceItem {
		return EvidenceItem{EvidenceID: id, Tool: ToolLinkCheck, Status: "ok", Data: json.RawMessage(data)}
	}
	for name, c := range map[string]struct {
		item      EvidenceItem
		challenge string
	}{
		"same job":    {check("E4", `{"link_status":"linked","job_ref":"W1"}`), ""},
		"another job": {check("E4", `{"link_status":"linked","job_ref":"W2"}`), "E4"},
		"no link":     {check("E4", `{"link_status":"link_conflicting","job_ref":""}`), "E4"},
		"no answer":   {EvidenceItem{EvidenceID: "E4", Tool: ToolLinkCheck, Status: "missing", Data: json.RawMessage(`{}`)}, "E4"},
	} {
		f := BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData), jobItem("E3", jobData), c.item})
		if f.Challenge != c.challenge {
			t.Errorf("link check %s: challenge %q, want %q", name, f.Challenge, c.challenge)
		}
		if r := DeterministicAccess(f); ValidateAccess(r, f) != nil {
			t.Errorf("link check %s: the rule-based report fails: %v", name, ValidateAccess(r, f))
		}
	}
	// A later link_request that links again ends the challenge.
	again := BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData),
		{EvidenceID: "E3", Tool: ToolJobActivity, Status: "missing", ErrorCode: LinkConflicting, Data: json.RawMessage(`{}`)},
		linkItem("E4", linkedData)})
	if again.Challenge != "" || !again.FullyLinked() || again.Link.EvidenceID != "E4" {
		t.Errorf("relinked = %+v", again)
	}
}

func TestBuildAccessFacts(t *testing.T) {
	f := linkedFacts()
	if f.Link == nil || f.Link.EvidenceID != "E2" || f.Link.Linked != 1 || !f.FullyLinked() {
		t.Fatalf("link = %+v", f.Link)
	}
	if j, ok := f.Jobs["W1"]; !ok || j.EvidenceID != "E3" || j.Requests != 3 || j.DistinctRecords == nil || *j.DistinctRecords != 2 {
		t.Errorf("jobs = %+v", f.Jobs)
	}
	if !slices.Equal(f.EvidenceIDs, []string{"E1", "E2", "E3"}) {
		t.Errorf("evidence IDs = %v", f.EvidenceIDs)
	}

	other := linkItem("E4", missingData)
	other.WindowEnd = signalEnd.Add(-30 * 1e9)
	for name, items := range map[string][]EvidenceItem{
		"another window":          {linkItem("E2", linkedData), other},
		"count disagrees":         {linkItem("E2", linkedData), linkItem("E4", strings.Replace(missingData, `"linked":0`, `"linked":1`, 1))},
		"job on an unlinked link": {linkItem("E2", linkedData), linkItem("E4", strings.Replace(missingData, `"job_ref":""`, `"job_ref":"W2"`, 1))},
		"unknown status":          {linkItem("E2", linkedData), linkItem("E4", strings.Replace(missingData, "link_missing", "linked_by_time", 1))},
		"more links than requests": {linkItem("E2", linkedData),
			linkItem("E4", strings.Replace(missingData, `"requests":1`, `"requests":0`, 1))},
		"two requests": {linkItem("E2", linkedData),
			linkItem("E4", `{"requests":2,"linked":2,"links":[`+
				`{"request_ref":"Q1","observed_at":"2026-12-27T03:41:15Z","status":"linked","job_ref":"W1","upload_ref":"U1","operation_ref":"O1"},`+
				`{"request_ref":"Q2","observed_at":"2026-12-27T03:41:20Z","status":"linked","job_ref":"W2","upload_ref":"U2","operation_ref":"O2"}]}`)},
	} {
		f := BuildAccessFacts(accessSignal(), items)
		if f.Link == nil || f.Link.EvidenceID != "E2" {
			t.Errorf("%s: link = %+v, want E2 to stay the fact", name, f.Link)
		}
		if !slices.Contains(f.EvidenceIDs, "E4") {
			t.Errorf("%s: E4 is not citable", name)
		}
	}

	// The latest result wins, whatever the order.
	f = BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E5", missingData), linkItem("E2", linkedData)})
	if f.Link.EvidenceID != "E5" || f.FullyLinked() {
		t.Errorf("link = %+v, want E5", f.Link)
	}
}

func TestDeterministicAccessPassesValidation(t *testing.T) {
	jobIncomplete := strings.Replace(jobData, `"distinct_records":2`, `"distinct_records":null`, 1)
	noRequest := `{"requests":0,"linked":0,"links":[]}`
	for _, c := range []struct {
		name       string
		facts      AccessFacts
		assessment Assessment
		action     ActionType
		missing    []string
	}{
		{"linked", linkedFacts(), AssessmentLinkedAccess, ActionReviewJobAccess, []string{}},
		{"unlinked", unlinkedFacts(), AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{LinkMissing}},
		{"no link result", BuildAccessFacts(accessSignal(), nil), AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{MissingLink}},
		{"linked without job activity", BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData)}),
			AssessmentLinkedAccess, ActionReviewJobAccess, []string{MissingJobActivity}},
		{"records not listed", BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData), jobItem("E3", jobIncomplete)}),
			AssessmentLinkedAccess, ActionReviewJobAccess, []string{MissingRecordRefs}},
		{"another operation", BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", strings.Replace(missingData, LinkMissing, LinkOperationMismatch, 1))}),
			AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{LinkOperationMismatch}},
		{"times do not fit", BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", strings.Replace(missingData, LinkMissing, LinkTimeMismatch, 1))}),
			AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{LinkTimeMismatch}},
		{"case request not in the evidence", BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", noRequest)}),
			AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{MissingResponses}},
		{"link changed after link_request", challengedFacts(), AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, []string{MissingLinkChanged}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := DeterministicAccess(c.facts)
			if ps := ValidateAccess(r, c.facts); ps != nil {
				t.Fatalf("problems = %v", ps)
			}
			if r.Assessment != c.assessment || r.RecommendedAction.Type != c.action || !slices.Equal(r.MissingEvidence, c.missing) {
				t.Errorf("assessment %s, action %s, missing %v; want %s, %s, %v",
					r.Assessment, r.RecommendedAction.Type, r.MissingEvidence, c.assessment, c.action, c.missing)
			}
			for _, h := range r.Hypotheses {
				if h.Status == HypothesisSupported {
					t.Errorf("hypothesis %q is supported", h.Text)
				}
			}
		})
	}
}

// TestAccessReportsDifferInTheirFollowUp checks the two branches of the
// thumbnail case: with the link, the report follows the job; without it, the
// upload disappears and the report turns to the credential.
func TestAccessReportsDifferInTheirFollowUp(t *testing.T) {
	linked, unlinked := DeterministicAccess(linkedFacts()), DeterministicAccess(unlinkedFacts())
	if linked.RecommendedAction.Type == unlinked.RecommendedAction.Type {
		t.Fatalf("both reports recommend %s", linked.RecommendedAction.Type)
	}
	if !slices.Equal(linked.Link.UploadRefs, []string{"U1"}) || len(linked.JobActivity) != 1 {
		t.Errorf("linked report = %+v", linked)
	}
	if len(unlinked.Link.UploadRefs) != 0 || len(unlinked.Link.JobRefs) != 0 || len(unlinked.JobActivity) != 0 {
		t.Errorf("unlinked report keeps an upload or a job: %+v", unlinked.Link)
	}
}

// TestValidateAccessRefusesAReportThatExplainsTheAccessAway is the
// verifier's probe: a report that rules out the other caller with the link
// alone, calls the access explained, expected and benign, and miscounts the
// job.
func TestValidateAccessRefusesAReportThatExplainsTheAccessAway(t *testing.T) {
	f := linkedFacts()
	r := DeterministicAccess(f)
	r.Source = SourceModel
	r.Hypotheses = []Hypothesis{{Text: "Someone else used the credential or the job's session.", Status: HypothesisContradicted,
		Evidence: []string{"E2"}, WouldDistinguish: "Gateway session records for the job."}}
	r.Summary = "The read belongs to job W1, so the access is explained and expected."
	r.RecommendedAction.Rationale = "The access is benign."
	r.Observations = append(r.Observations, Observation{Text: "Job W1 made 1 request.", Evidence: []string{"E3"}})

	got := fields(ValidateAccess(r, f))
	for _, want := range []string{"hypotheses", "hypotheses[0].evidence", "summary", "recommended_action.rationale", "observations[3].text"} {
		if !slices.Contains(got, want) {
			t.Errorf("problems %v lack %s", got, want)
		}
	}
}

func TestValidateAccessAcceptsPlainCaution(t *testing.T) {
	f := linkedFacts()
	r := DeterministicAccess(f)
	r.Summary = "The read is unexpected and not explained by the job's purpose. Its cause is unknown."
	r.RecommendedAction.Rationale = "The job made the read, but no evidence shows that it is not expected to."
	r.Hypotheses = append(r.Hypotheses, Hypothesis{Text: "A replayed session made the read.", Status: HypothesisContradicted,
		Evidence: []string{"E2", "E3"}, WouldDistinguish: "Gateway session records for the job."})
	r.Observations = append(r.Observations, Observation{Text: "Job W1 made 3 requests through 3 operations.", Evidence: []string{"E3"}})
	if ps := ValidateAccess(r, f); ps != nil {
		t.Errorf("problems = %v", ps)
	}
}

func TestValidateAccessRules(t *testing.T) {
	cases := []struct {
		name  string
		facts func() AccessFacts
		edit  func(r *AccessReport)
		want  []string
		quote string
	}{
		{"link the tools do not show", unlinkedFacts, func(r *AccessReport) {
			r.Link.Linked, r.Link.JobRefs, r.Link.UploadRefs = 1, []string{"W1"}, []string{"U1"}
		}, []string{"link"}, "linked 0"},
		{"another job", linkedFacts, func(r *AccessReport) { r.Link.JobRefs = []string{"W2"} }, []string{"link"}, "job_refs [W1]"},
		{"link cites another result", linkedFacts, func(r *AccessReport) { r.Link.Evidence = []string{"E3"} },
			[]string{"link.evidence"}, "link_request result E2"},
		{"wrong job count", linkedFacts, func(r *AccessReport) { r.JobActivity[0].Requests = 1 }, []string{"job_activity[0]"}, "requests 3"},
		{"job count cites the link", linkedFacts, func(r *AccessReport) { r.JobActivity[0].Evidence = []string{"E2"} },
			[]string{"job_activity[0].evidence"}, "job_activity result E3"},
		{"distinct records claimed when unknown",
			func() AccessFacts {
				return BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", linkedData),
					jobItem("E3", strings.Replace(jobData, `"distinct_records":2`, `"distinct_records":null`, 1))})
			},
			func(r *AccessReport) { r.JobActivity[0].DistinctRecords = new(2) }, []string{"job_activity[0]"}, "distinct_records null"},
		{"job activity left out", linkedFacts, func(r *AccessReport) { r.JobActivity = nil }, []string{"job_activity"}, "E3 for W1"},
		{"job activity for an unlinked job", unlinkedFacts, func(r *AccessReport) {
			r.JobActivity = []JobActivityClaim{{JobRef: "W1", Requests: 3, Operations: 3, Evidence: []string{"E3"}}}
		}, []string{"job_activity[0].job_ref"}, "not a job"},
		{"evidence from another case", linkedFacts, func(r *AccessReport) { r.Observations[0].Evidence = []string{"E9"} },
			[]string{"observations[0].evidence[0]"}, "E9 does not exist"},
		{"linked without a link", unlinkedFacts, func(r *AccessReport) { r.Assessment = AssessmentLinkedAccess },
			[]string{"assessment"}, "unlinked_unexpected_access"},
		{"unlinked with a link", linkedFacts, func(r *AccessReport) { r.Assessment = AssessmentUnlinkedAccess },
			[]string{"assessment"}, "linked_unexpected_access"},
		{"an activity assessment", linkedFacts, func(r *AccessReport) { r.Assessment = AssessmentAttributed }, []string{"assessment"}, ""},
		{"follow-up of the other branch", linkedFacts, func(r *AccessReport) { r.RecommendedAction.Type = ActionInvestigateCredentialUse },
			[]string{"recommended_action.type"}, "review_permissions_and_job_access"},
		{"action without the link", linkedFacts, func(r *AccessReport) { r.RecommendedAction.Evidence = []string{"E3"} },
			[]string{"recommended_action.evidence"}, "E2"},
		{"supported cause", linkedFacts, func(r *AccessReport) { r.Hypotheses[0].Status = HypothesisSupported },
			[]string{"hypotheses[0].status"}, "open or contradicted"},
		{"missing evidence left out", unlinkedFacts, func(r *AccessReport) { r.MissingEvidence = []string{} },
			[]string{"missing_evidence"}, "link_missing"},
		{"missing evidence invented", linkedFacts, func(r *AccessReport) { r.MissingEvidence = []string{"gateway_down"} },
			[]string{"missing_evidence[0]", "missing_evidence"}, "must be empty"},
		{"proof word", linkedFacts, func(r *AccessReport) { r.Summary = "The link is proof of misuse." }, []string{"summary"}, "proof"},
		{"stale attribution", challengedFacts, func(r *AccessReport) {
			r.Link.Linked, r.Link.JobRefs, r.Link.UploadRefs, r.Link.Evidence = 1, []string{"W1"}, []string{"U1"}, []string{"E2"}
		}, []string{"link", "link.evidence"}, "no longer holds"},
		{"stale job activity", challengedFacts, func(r *AccessReport) {
			r.JobActivity = []JobActivityClaim{{JobRef: "W1", Requests: 3, Operations: 3, Evidence: []string{"E3"}}}
		}, []string{"job_activity[0].job_ref"}, "not a job"},
		{"no open hypothesis", linkedFacts, func(r *AccessReport) {
			r.Hypotheses = []Hypothesis{{Text: "Another caller made the read.", Status: HypothesisContradicted,
				Evidence: []string{"E3"}, WouldDistinguish: "Gateway session records."}}
		}, []string{"hypotheses"}, "open"},
		{"contradicted by the link alone", linkedFacts, func(r *AccessReport) {
			r.Hypotheses[1] = Hypothesis{Text: "Another caller made the read.", Status: HypothesisContradicted,
				Evidence: []string{"E2"}, WouldDistinguish: "Gateway session records."}
		}, []string{"hypotheses[1].evidence"}, "besides the link_request result"},
		{"expected access", unlinkedFacts, func(r *AccessReport) { r.RecommendedAction.Impact = "None, because the read is routine." },
			[]string{"recommended_action.impact"}, "routine"},
		{"job count cited from another result", linkedFacts, func(r *AccessReport) {
			r.Observations = append(r.Observations, Observation{Text: "Job W1 made 3 requests.", Evidence: []string{"E2"}})
		}, []string{"observations[3].evidence"}, "E3"},
		{"job count for a withdrawn link", challengedFacts, func(r *AccessReport) {
			r.Observations = append(r.Observations, Observation{Text: "Job W1 made 3 requests.", Evidence: []string{"E3"}})
		}, []string{"observations[3].text"}, "no job_activity result"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := c.facts()
			r := DeterministicAccess(f)
			r.Source = SourceModel
			if ps := ValidateAccess(r, f); ps != nil {
				t.Fatalf("the base report fails: %v", ps)
			}
			c.edit(&r)
			ps := ValidateAccess(r, f)
			got := fields(ps)
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Errorf("problems %v lack %s", ps, w)
				}
			}
			if c.quote != "" && !slices.ContainsFunc(ps, func(p Problem) bool { return strings.Contains(p.Message, c.quote) }) {
				t.Errorf("no problem says %q: %v", c.quote, ps)
			}
		})
	}
}
