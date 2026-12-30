package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// statusUnchecked marks an evidence row whose strict projection disagrees
// with its operator projection. The row stays citable, but it is never a
// fact.
const statusUnchecked = "unchecked"

// The time limits of the evidence service's link rule. Times only refuse a
// link; they never make one.
const (
	linkGatewayTimeGap = 60 * time.Second
	linkJobClockSkew   = 5 * time.Second
)

// The problems of an access check that are not report fields. Each makes the
// result unverified. Only an access check writes them. The case view relies
// on that to find an access answer that the detector stored without a report.
const (
	// problemLinkChanged: the detector's own link check, after the report, no
	// longer finds the job of the cited link.
	problemLinkChanged = "link_changed_after_report"
	// problemLinkUnchecked: the detector's own link check got no answer.
	problemLinkUnchecked = "link_check_unanswered"
	// problemEvidenceUnanswered: the evidence service did not answer, so
	// the detector could not check the answer at all.
	problemEvidenceUnanswered = "evidence_unanswered"
)

// accessCheck is the detector's verdict on the answer to an access.v1 job.
type accessCheck struct {
	// State is always needs_human: neither access assessment explains an
	// access away, so the finding pages whatever the check finds, and also
	// when no link source is connected.
	State        cases.State
	Verification cases.Verification
	// Problems names the fields that failed the check.
	Problems []string
	// Displayed is the report that operators see: the investigator's report
	// when it passed, and the rule-based report otherwise. It is nil when
	// the detector could not check the answer.
	Displayed *report.AccessReport
	// LinkCheck is the evidence ID of the detector's own link check, or "".
	LinkCheck string
}

// checkAccessResult checks an access.v1 answer against evidence that
// the detector fetches itself. sig is the signal that the detector registered, with
// the private request ID and operation of the case's request. The detector
// derives each link and each job count again from the operator projection,
// and accepts a link only for that exact request and operation. A row whose
// strict projection disagrees is never a fact. Then it rechecks the cited
// IDs, the link, a later withdrawal of the link and the counts with
// report.ValidateAccess. Only rows of this case count.
//
// When the evidence links the case's request, the detector then asks the
// evidence service to decide the link again, now, and compares the job it
// finds with the job of the cited link row. A changed link, or a check
// without an answer, makes the result unverified, never verified. After a
// change the rule-based report shows the change and cites the check. An
// error means the check was cut short by shutdown.
func (w *Detector) checkAccessResult(ctx context.Context, caseID string, sig client.Signal, evidenceID string, res investigator.Result) (accessCheck, error) {
	unverified := accessCheck{State: cases.StateNeedsHuman, Verification: cases.Unverified}
	rows, err := w.evidence.Evidence(ctx, caseID)
	if err != nil {
		if ctx.Err() != nil {
			return accessCheck{}, fmt.Errorf("fetch the evidence: %w", err)
		}
		w.log.Warn("evidence service did not answer, so the investigator's access report stays unverified",
			"case_id", caseID, "err", err)
		unverified.Problems = []string{problemEvidenceUnanswered}
		return unverified, nil
	}
	signal := factsSignal(sig, evidenceID)
	items, linkedJobs := accessItems(caseID, sig, rows)
	facts := report.BuildAccessFacts(signal, items)

	if facts.FullyLinked() {
		check, err := w.evidence.CheckLink(ctx, caseID, client.LinkCheck{WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd})
		switch {
		case err != nil && ctx.Err() != nil:
			return accessCheck{}, fmt.Errorf("check the link: %w", err)
		case err != nil || !evidenceIDPattern.MatchString(check.EvidenceID):
			w.log.Warn("link check got no answer, so the access report stays unverified", "case_id", caseID, "err", err)
			unverified.Problems = []string{problemLinkUnchecked}
			return unverified, nil
		}
		cited := linkedJobs[facts.LinkedJobRefs()[0]]
		if check.Status != statusOK || check.Data.LinkStatus != report.LinkLinked || check.Job == "" || check.Job != cited ||
			check.Request != sig.RequestRef || check.Operation != sig.Operation {
			w.log.Warn("the link changed after the report, so the access report stays unverified", "case_id", caseID,
				"link_status", check.Data.LinkStatus, "evidence_id", check.EvidenceID)
			// The check withdraws the link whatever it says, because the detector
			// refused it, and the rule-based report cites it.
			data, _ := json.Marshal(check.Data)
			items = append(items, report.EvidenceItem{EvidenceID: check.EvidenceID, Tool: report.ToolLinkCheck,
				Status: statusUnchecked, ErrorCode: check.ErrorCode, Data: data})
			shown := report.DeterministicAccess(report.BuildAccessFacts(signal, items))
			unverified.Problems, unverified.Displayed, unverified.LinkCheck = []string{problemLinkChanged}, &shown, check.EvidenceID
			return unverified, nil
		}
		unverified.LinkCheck = check.EvidenceID
	}

	shown := report.DeterministicAccess(facts)
	c := accessCheck{State: cases.StateNeedsHuman, Verification: cases.Rejected, Problems: []string{"access_report"},
		Displayed: &shown, LinkCheck: unverified.LinkCheck}
	if res.AccessReport == nil {
		return c, nil
	}
	if res.AccessReport.Source == report.SourceDeterministic {
		// Nobody can sign free text as rule-based: the detector's own report
		// stays.
		c.Verification, c.Problems = cases.Verified, nil
		return c, nil
	}
	if problems := report.ValidateAccess(*res.AccessReport, facts); problems != nil {
		c.Problems = problemFields(problems)
		return c, nil
	}
	shown = *res.AccessReport
	c.Verification, c.Problems = cases.Verified, nil
	return c, nil
}

// checkAccess checks an access.v1 answer and returns the job outcome. The
// case always needs a person, so the outcome pages, and an access report
// never drops a page that waits under the triage hold. An error means the
// check was cut short by shutdown.
func (w *Detector) checkAccess(ctx context.Context, c cases.JobClaim, sig client.Signal, evidenceID string, res investigator.Result) (cases.JobOutcome, error) {
	ac, err := w.checkAccessResult(ctx, c.CaseID(), sig, evidenceID, res)
	if err != nil {
		return cases.JobOutcome{}, err
	}
	o := cases.JobOutcome{
		Status:       res.Status,
		Report:       marshalPresent(res.AccessReport),
		Trace:        marshalPresent(res.Trace),
		Usage:        marshalPresent(res.Usage),
		Verification: ac.Verification,
		Problems:     ac.Problems,
		State:        ac.State,
		Symptom:      accessSymptom(ac),
	}
	// The name came from the provider, through the investigator.
	o.ResponseModel = creditedModel(res.ResponseModel)
	if ac.Displayed != nil {
		o.DisplayedReport = marshalPresent(ac.Displayed)
		o.Assessment = string(ac.Displayed.Assessment)
	}
	return o, nil
}

// maxSymptomCodes bounds the missing evidence codes that a page names, so
// the page text stays short.
const maxSymptomCodes = 3

// accessSymptom is the fixed page text for an access result. It names the
// assessment and the missing evidence codes, which come from the detector's
// facts, never from model text.
func accessSymptom(ac accessCheck) string {
	switch {
	case slices.Contains(ac.Problems, problemLinkChanged):
		return "Investigation finished, but the link of the read to a job changed after the report. Human review needed."
	case ac.Displayed == nil:
		return "Investigation finished, but the detector could not check the report. Human review needed."
	}
	text := "Investigation finished: " + assessmentPhrase(ac.Displayed.Assessment) + "."
	if missing := ac.Displayed.MissingEvidence; len(missing) > 0 {
		text += " Missing evidence: " + strings.Join(missing[:min(len(missing), maxSymptomCodes)], ", ") + "."
	}
	if ac.Verification == cases.Rejected {
		text += " The detector did not accept the investigator's report."
	}
	return text + " Human review needed."
}

// accessItems turns the rows of this case into report items, with their
// error codes. A link_request or job_activity row whose strict projection
// disagrees with its operator projection, or with the detector's signal, keeps
// its evidence ID but loses its status. A job_activity row must name the
// same job as the link_request row that issued its job ref. It also
// returns the job behind each job ref of an agreeing link row.
func accessItems(caseID string, sig client.Signal, rows []client.OperatorEvidence) ([]report.EvidenceItem, map[string]string) {
	own := make([]client.OperatorEvidence, 0, len(rows))
	for _, r := range rows {
		// evidenceItems skips the detector's own check rows, so they leave own
		// too, and items[i] stays the item of own[i].
		if r.CaseID == caseID && !ownCheckRow(r) {
			own = append(own, r)
		}
	}
	items := evidenceItems(own)
	linkedJobs := map[string]string{} // job ref to job, from agreeing link rows
	for i, r := range own {
		items[i].ErrorCode = r.ErrorCode
		if r.Kind != evidenceKindTool || r.Status != "ok" || r.Tool != report.ToolLinkRequest {
			continue
		}
		jobs, agree := linkProjectionsAgree(r.Strict, r.Operator, sig)
		if !agree {
			items[i].Status = statusUnchecked
			continue
		}
		for ref, job := range jobs {
			linkedJobs[ref] = job
		}
	}
	for i, r := range own {
		if r.Kind == evidenceKindTool && r.Status == "ok" && r.Tool == report.ToolJobActivity &&
			!jobProjectionsAgree(r.Strict, r.Operator, sig, linkedJobs) {
			items[i].Status = statusUnchecked
		}
	}
	checkHistoryRows(own, items, sig)
	return items, linkedJobs
}

// linkEntry is one link as both projections of link_request hold it.
type linkEntry struct {
	RequestRef   string    `json:"request_ref"`
	ObservedAt   time.Time `json:"observed_at"`
	Status       string    `json:"status"`
	JobRef       string    `json:"job_ref"`
	UploadRef    string    `json:"upload_ref"`
	OperationRef string    `json:"operation_ref"`
}

// linkProjectionsAgree checks that the link_request row is about the
// request, operation, environment and service that the detector's own signal
// names. Then it derives the status of the link again from the record
// counts, principals, operation and times in the operator projection, with
// the rule of the evidence service, and compares the strict projection with
// the result. It returns the job behind each linked job ref.
func linkProjectionsAgree(strictJSON, operatorJSON json.RawMessage, sig client.Signal) (map[string]string, bool) {
	var strict struct {
		Requests int         `json:"requests"`
		Linked   int         `json:"linked"`
		Links    []linkEntry `json:"links"`
	}
	var operator struct {
		CredentialRef string `json:"credential_ref"`
		Environment   string `json:"environment"`
		Service       string `json:"service"`
		CaseRequest   string `json:"case_request"`
		CaseOperation string `json:"case_operation"`
		Requests      int    `json:"requests"`
		Linked        int    `json:"linked"`
		Links         []struct {
			linkEntry
			Request           string     `json:"request"`
			Operation         string     `json:"operation"`
			GatewayRecords    int        `json:"gateway_records"`
			GatewayCredential string     `json:"gateway_credential"`
			GatewayPrincipal  string     `json:"gateway_principal"`
			Job               string     `json:"job"`
			JobRecords        int        `json:"job_records"`
			JobPrincipal      string     `json:"job_principal"`
			GatewayObservedAt *time.Time `json:"gateway_observed_at"`
			JobCreatedAt      *time.Time `json:"job_created_at"`
		} `json:"links"`
	}
	credentialRef := sig.CredentialRef
	if sig.RequestRef == "" || json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil ||
		operator.CredentialRef != credentialRef || operator.Environment != sig.Environment || operator.Service != sig.Service ||
		operator.CaseRequest != sig.RequestRef || operator.CaseOperation != sig.Operation ||
		strict.Requests != operator.Requests || strict.Linked != operator.Linked ||
		len(strict.Links) != len(operator.Links) || len(operator.Links) != operator.Requests || operator.Requests > 1 {
		return nil, false
	}
	jobs := map[string]string{}
	linked := 0
	for i, o := range operator.Links {
		status := report.LinkLinked
		switch {
		case o.GatewayRecords == 0:
			status = report.LinkMissing
		case o.GatewayRecords > 1:
			status = report.LinkConflicting
		case o.GatewayCredential != credentialRef:
			status = report.LinkPrincipalMismatch
		case o.Operation != sig.Operation:
			status = report.LinkOperationMismatch
		case o.GatewayObservedAt == nil || o.GatewayObservedAt.Sub(o.ObservedAt).Abs() > linkGatewayTimeGap:
			status = report.LinkTimeMismatch
		case o.Job == "" || o.JobRecords == 0:
			status = report.LinkMissing
		case o.JobRecords > 1:
			status = report.LinkConflicting
		case o.JobPrincipal != o.GatewayPrincipal:
			status = report.LinkPrincipalMismatch
		case o.JobCreatedAt == nil || o.JobCreatedAt.After(o.ObservedAt.Add(linkJobClockSkew)):
			status = report.LinkTimeMismatch
		}
		s := strict.Links[i]
		if o.Request != sig.RequestRef || status != o.Status || s.Status != status || !s.ObservedAt.Equal(o.ObservedAt) ||
			s.RequestRef != o.RequestRef || s.JobRef != o.JobRef || s.UploadRef != o.UploadRef || s.OperationRef != o.OperationRef {
			return nil, false
		}
		if status == report.LinkLinked {
			linked++
			jobs[o.JobRef] = o.Job
		}
	}
	return jobs, linked == strict.Linked
}

// jobProjectionsAgree compares the counts of a job_activity row with its
// operator projection. The distinct record count must be absent exactly when
// some request has no response or some response did not list its records.
// The row must name the job that a link_request row issued its job ref for,
// in the environment and service of the detector's signal.
func jobProjectionsAgree(strictJSON, operatorJSON json.RawMessage, sig client.Signal, linkedJobs map[string]string) bool {
	var strict struct {
		JobRef          string `json:"job_ref"`
		Requests        int    `json:"requests"`
		Operations      int    `json:"operations"`
		DistinctRecords *int   `json:"distinct_records"`
	}
	var operator struct {
		JobRef          string `json:"job_ref"`
		Job             string `json:"job"`
		Environment     string `json:"environment"`
		Service         string `json:"service"`
		Requests        int    `json:"requests"`
		OperationsTotal int    `json:"operations_total"`
		DistinctRecords *int   `json:"distinct_records"`
		Unanswered      int    `json:"requests_without_response"`
		Unlisted        int    `json:"responses_without_records"`
		Operations      []struct {
			Requests int `json:"requests"`
		} `json:"operations"`
	}
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil {
		return false
	}
	if job, ok := linkedJobs[operator.JobRef]; !ok || job != operator.Job ||
		operator.Environment != sig.Environment || operator.Service != sig.Service {
		return false
	}
	complete := operator.Unanswered == 0 && operator.Unlisted == 0
	records := strict.DistinctRecords == nil && operator.DistinctRecords == nil && !complete
	if complete && strict.DistinctRecords != nil && operator.DistinctRecords != nil {
		records = *strict.DistinctRecords == *operator.DistinctRecords
	}
	// A request belongs to one operation, unless the gateway gave it two,
	// so the operations never hold fewer requests than the job.
	sum := 0
	for _, op := range operator.Operations {
		sum += op.Requests
	}
	listedAll := len(operator.Operations) == operator.OperationsTotal
	return records && strict.JobRef == operator.JobRef && strict.Requests == operator.Requests &&
		strict.Operations == operator.OperationsTotal && (!listedAll || sum >= operator.Requests)
}
