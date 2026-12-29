package watchman

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// signInDisplay is the sign-in report that operators see: the
// investigator's report when it passed Watchman's check, else the
// rule-based report. Watchman adds the operation behind each ref that the
// report names, from the operator projection, and the session to review
// when it verified the report. The model never sees either.
type signInDisplay struct {
	report.SignInReport
	OperationNames map[string]string `json:"operation_names"`
	Review         *SignInReview     `json:"review"`
}

// SignInReview is the session that a verified sign-in report names for
// review: its account, the operation that was new for the account and
// returned records, and the session_activity result behind it.
type SignInReview struct {
	SessionRef string `json:"session_ref"`
	AccountRef string `json:"account_ref"`
	Operation  string `json:"operation"`
	EvidenceID string `json:"evidence_id"`
}

// checkSignIn checks a sign-in.v1 answer against the case's evidence rows,
// which Watchman fetches itself, with report.BuildFacts and
// report.ValidateSignIn. A session row whose strict projection disagrees
// with its operator projection keeps its evidence ID but is never a fact.
// A report that fails the check stays on record, and operators see the
// rule-based report built from the same facts. The case always needs a
// person: a page went out at detection, and the report tells that person
// what the sessions of the surge did. An error means the check was cut
// short by shutdown.
func (w *Watchman) checkSignIn(ctx context.Context, c cases.JobClaim, sig client.Signal, evidenceID string,
	res investigator.Result) (cases.JobOutcome, error) {
	o := cases.JobOutcome{
		Status: res.Status,
		Report: marshalPresent(res.SignInReport),
		Trace:  marshalPresent(res.Trace),
		Usage:  marshalPresent(res.Usage),
		State:  cases.StateNeedsHuman,
		// The name came from the provider, through the investigator.
		ResponseModel: creditedModel(res.ResponseModel),
	}
	rows, err := w.evidence.Evidence(ctx, c.CaseID())
	if err != nil {
		if ctx.Err() != nil {
			return cases.JobOutcome{}, fmt.Errorf("fetch the evidence: %w", err)
		}
		w.log.Warn("evidence service did not answer, so the investigator's sign-in report stays unverified",
			"case_id", c.CaseID(), "job_id", c.ID, "err", err)
		o.Verification, o.Problems = cases.Unverified, []string{problemEvidenceUnanswered}
		o.Symptom = reportSymptom("", "", o.State, o.Verification)
		return o, nil
	}
	items, names := signInItems(c.CaseID(), rows)
	facts := report.BuildFacts(factsSignal(sig, evidenceID), items)

	shown := report.DeterministicSignIn(facts)
	o.Verification, o.Problems = cases.Rejected, []string{"sign_in_report"}
	if res.SignInReport != nil {
		if problems := report.ValidateSignIn(*res.SignInReport, facts); problems != nil {
			o.Problems = problemFields(problems)
		} else {
			shown, o.Verification, o.Problems = *res.SignInReport, cases.Verified, nil
		}
	}
	d := signInDisplay{SignInReport: shown, OperationNames: map[string]string{}}
	for _, s := range shown.FollowedSessions {
		for _, op := range s.Operations {
			if name, ok := names[op.OperationRef]; ok {
				d.OperationNames[op.OperationRef] = name
			}
		}
	}
	if o.Verification == cases.Verified {
		d.Review = reviewOf(shown, facts, names)
	}
	o.DisplayedReport = marshalPresent(&d)
	o.Assessment = string(shown.Assessment)
	o.Symptom = reportSymptom(shown.Assessment, "", o.State, o.Verification)
	return o, nil
}

// reviewOf is the session that a verified report names for review, or nil
// when it names none.
func reviewOf(r report.SignInReport, f report.Facts, names map[string]string) *SignInReview {
	a, ok := f.SessionActivity[r.ReviewSession]
	if r.ReviewSession == "" || !ok {
		return nil
	}
	op, ok := a.ReviewOperation()
	if !ok {
		return nil
	}
	return &SignInReview{SessionRef: a.SessionRef, AccountRef: a.AccountRef, Operation: names[op.OperationRef], EvidenceID: a.EvidenceID}
}

// signInItems turns the case's rows into report items, with their error
// codes and truncation. A sessions_started or session_activity row whose
// strict projection disagrees with its operator projection loses its
// status. It also returns the operation behind each operation ref of an
// agreeing session_activity row.
func signInItems(caseID string, rows []client.OperatorEvidence) ([]report.EvidenceItem, map[string]string) {
	own := make([]client.OperatorEvidence, 0, len(rows))
	for _, r := range rows {
		if r.CaseID == caseID && !ownCheckRow(r) {
			own = append(own, r)
		}
	}
	items := evidenceItems(own)
	names := map[string]string{}
	for i, r := range own {
		items[i].ErrorCode = r.ErrorCode
		if r.Kind != evidenceKindTool || r.Status != statusOK {
			continue
		}
		switch r.Tool {
		case report.ToolSessionsStarted:
			if !startedProjectionsAgree(r.Strict, r.Operator) {
				items[i].Status = statusUnchecked
			}
		case report.ToolSessionActivity:
			ops, ok := sessionProjectionsAgree(r.Strict, r.Operator)
			if !ok {
				items[i].Status = statusUnchecked
				continue
			}
			for ref, name := range ops {
				names[ref] = name
			}
		}
	}
	return items, names
}

// startedProjectionsAgree compares the counts and the listed sessions of a
// sessions_started row with its operator projection.
func startedProjectionsAgree(strictJSON, operatorJSON json.RawMessage) bool {
	type entry struct {
		SessionRef      string `json:"session_ref"`
		AccountRef      string `json:"account_ref"`
		EarlierSessions int    `json:"earlier_sessions"`
	}
	var strict, operator struct {
		Sessions int     `json:"sessions"`
		Listed   int     `json:"listed"`
		Entries  []entry `json:"entries"`
	}
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil {
		return false
	}
	return strict.Sessions == operator.Sessions && strict.Listed == operator.Listed && slices.Equal(strict.Entries, operator.Entries)
}

// sessionProjectionsAgree compares a session_activity row with its
// operator projection: the session, its account, its requests and each
// listed operation's counts. It returns the operation behind each ref.
func sessionProjectionsAgree(strictJSON, operatorJSON json.RawMessage) (map[string]string, bool) {
	type counts struct {
		OperationRef    string `json:"operation_ref"`
		Requests        int    `json:"requests"`
		Rows            int    `json:"rows"`
		DistinctRecords *int   `json:"distinct_records"`
	}
	var strict struct {
		SessionRef        string   `json:"session_ref"`
		AccountRef        string   `json:"account_ref"`
		Requests          int      `json:"requests"`
		EarlierSessions   int      `json:"earlier_sessions"`
		Operations        []counts `json:"operations"`
		EarlierOperations []struct {
			OperationRef string `json:"operation_ref"`
		} `json:"earlier_operations"`
	}
	var operator struct {
		SessionRef      string `json:"session_ref"`
		AccountRef      string `json:"account_ref"`
		Requests        int    `json:"requests"`
		EarlierSessions int    `json:"earlier_sessions"`
		Operations      []struct {
			counts
			Operation string `json:"operation"`
		} `json:"operations"`
		EarlierOperations []struct {
			OperationRef string `json:"operation_ref"`
			Operation    string `json:"operation"`
		} `json:"earlier_operations"`
	}
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil ||
		strict.SessionRef != operator.SessionRef || strict.AccountRef != operator.AccountRef ||
		strict.Requests != operator.Requests || strict.EarlierSessions != operator.EarlierSessions ||
		len(strict.Operations) > len(operator.Operations) || len(strict.EarlierOperations) > len(operator.EarlierOperations) {
		return nil, false
	}
	names := map[string]string{}
	for i, op := range strict.Operations {
		o := operator.Operations[i]
		if op.OperationRef != o.OperationRef || op.Requests != o.Requests || op.Rows != o.Rows ||
			!sameCount(op.DistinctRecords, o.DistinctRecords) || o.Operation == "" {
			return nil, false
		}
		names[op.OperationRef] = o.Operation
	}
	for i, op := range strict.EarlierOperations {
		o := operator.EarlierOperations[i]
		if op.OperationRef != o.OperationRef || o.Operation == "" {
			return nil, false
		}
		names[op.OperationRef] = o.Operation
	}
	return names, true
}

func sameCount(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// signInReviewTarget returns the session that the case's verified sign-in
// report names for review, with its account ref and the operation that was
// new for its account, or ok false. Only the latest answer of the case
// counts, and only when Watchman verified it.
func signInReviewTarget(rec cases.CaseRecord) (sessionRef, accountRef, operation string, ok bool) {
	if rec.Incident.Fingerprint.Signal != detect.BaselineSignInFailures {
		return "", "", "", false
	}
	var latest *cases.JobResult
	for _, j := range rec.Jobs {
		if j.Result != nil {
			latest = j.Result
		}
	}
	if latest == nil || latest.Verification != cases.Verified {
		return "", "", "", false
	}
	d := decodeSignInDisplay(latest.DisplayedReport)
	if d == nil || d.Review == nil || d.Review.SessionRef != d.ReviewSession {
		return "", "", "", false
	}
	return d.Review.SessionRef, d.Review.AccountRef, d.Review.Operation, true
}

// decodeSignInDisplay decodes the sign-in report that Watchman stored. It
// returns nil for any other report.
func decodeSignInDisplay(raw json.RawMessage) *signInDisplay {
	if raw == nil {
		return nil
	}
	var d signInDisplay
	if json.Unmarshal(raw, &d) != nil || !signInAssessment(d.Assessment) {
		return nil
	}
	return &d
}

func signInAssessment(a report.Assessment) bool {
	switch a {
	case report.AssessmentPossibleTakeover, report.AssessmentNoUnusualSessions, report.AssessmentSessionsUnknown:
		return true
	}
	return false
}
