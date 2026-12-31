package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// problemSessionSource marks a sign-in answer whose evidence holds a
// session row of another session source than the one bound to the case's
// service and environment. The detector rejects such an answer.
const problemSessionSource = "session_source_mismatch"

// The codes of the detector's own unknowns on a sign-in case.
const (
	unknownSessionSource = "session_source_mismatch"
	unknownFewerSessions = "sessions_fewer_than_sign_ins"
	unknownNotCounted    = "sign_ins_not_counted"
	unknownSessionApp    = "session_app_mismatch"
)

// signInDisplay is the sign-in report that operators see: the
// investigator's report when it passed the detector's check, else the
// rule-based report. The detector adds the operation behind each ref that the
// report names, from the operator projection, and the session to review
// when it verified the report. The model never sees either. The detector also
// adds what it found itself: its count of the successful sign-ins, the
// coverage of the session list, and its unknowns.
type signInDisplay struct {
	report.SignInReport
	OperationNames map[string]string `json:"operation_names"`
	Review         *SignInReview     `json:"review"`
	// SuccessfulSignIns is the detector's count of the successful sign-ins in
	// the case window, from the logs, or nil when it could not count them.
	SuccessfulSignIns *int `json:"successful_sign_ins"`
	// SessionCoverage is the coverage of the sessions_started result that
	// the report rests on, or "" without one.
	SessionCoverage string `json:"session_coverage"`
	// DetectorUnknowns are the detector's own findings about the evidence of
	// the case, in fixed words. No model writes them.
	DetectorUnknowns []SignInUnknown `json:"detector_unknowns"`
}

// SignInUnknown is one of the detector's own unknowns on a sign-in case: a
// fixed code and a sentence for a person.
type SignInUnknown struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// SignInReview is the session that a verified sign-in report names for
// review: its account, the operation that was new for the account and
// returned records, the session_activity result behind it, and the session
// source that the operator projection names with the service and the
// environment that the evidence service binds it to.
type SignInReview struct {
	SessionRef  string `json:"session_ref"`
	AccountRef  string `json:"account_ref"`
	Operation   string `json:"operation"`
	EvidenceID  string `json:"evidence_id"`
	Source      string `json:"source"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

// signInBasis is what the detector knows about a sign-in case from its own
// store: the case, and the successful sign-ins of the job's window that it
// counted in the logs, or nil when it could not count them. found is false
// when the store did not answer.
type signInBasis struct {
	incident  cases.Incident
	found     bool
	successes *int
}

// signInBasisOf reads the sign-in case of a job. A read that fails leaves
// the count unknown, which keeps a report from calling the window quiet,
// but does not stop the job.
func (w *Detector) signInBasisOf(ctx context.Context, c cases.JobClaim) signInBasis {
	rec, err := w.store.CaseRecord(ctx, c.IncidentID)
	if err != nil {
		w.log.Warn("could not read the sign-in case, so its successful sign-ins stay uncounted", "case_id", c.CaseID(), "err", err)
		return signInBasis{}
	}
	b := signInBasis{incident: rec.Incident, found: true}
	if n, ok := signInSuccesses(rec.Findings, c.Signal.WindowStart, c.Signal.WindowEnd()); ok {
		b.successes = &n
	}
	return b
}

// checkSignIn checks a sign-in.v1 answer against the case's evidence rows,
// which the detector fetches itself, with CheckSignInAnswer. A report that
// fails the check stays on record, and operators see the rule-based report
// built from the same facts. The case always needs a person: a page went
// out at detection, and the report tells that person what the sessions of
// the surge did. An error means the check was cut short by shutdown.
func (w *Detector) checkSignIn(ctx context.Context, c cases.JobClaim, sig client.Signal, evidenceID string, basis signInBasis,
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
		o.Symptom = reportSymptom("", "", nil, o.State, o.Verification)
		return o, nil
	}
	check := CheckSignInAnswer(c.CaseID(), sig, evidenceID, basis.successes, rows, res.SignInReport)
	o.Verification, o.Problems = check.Verification, check.Problems
	d := signInDisplay{SignInReport: check.Shown, OperationNames: check.OperationNames, Review: check.Review,
		SuccessfulSignIns: basis.successes, SessionCoverage: check.SessionCoverage, DetectorUnknowns: check.Unknowns}
	if u, ok := w.sessionAppUnknown(d.Review, basis); ok {
		d.DetectorUnknowns = append(d.DetectorUnknowns, u)
	}
	o.DisplayedReport = marshalPresent(&d)
	o.Assessment = string(d.Assessment)
	o.Symptom = reportSymptom(d.Assessment, "", nil, o.State, o.Verification)
	return o, nil
}

// SignInAnswerCheck is the outcome of the detector's check of a sign-in answer:
// verified or rejected, the fields of the problems, and the report that
// operators see with what the detector adds to it. Unknowns are the detector's own
// findings about the evidence, and SessionCoverage the coverage of the
// sessions_started result that the facts rest on.
type SignInAnswerCheck struct {
	Verification    cases.Verification
	Problems        []string
	Shown           report.SignInReport
	OperationNames  map[string]string
	Review          *SignInReview
	Unknowns        []SignInUnknown
	SessionCoverage string
}

// CheckSignInAnswer checks a sign-in report against the case's evidence
// rows with report.BuildFacts and report.ValidateSignIn. It is the check of
// checkSignIn without the detector's store, so nightwatch simulate can score an
// investigator that it woke itself. successes is the detector's count of the
// successful sign-ins of the window, or nil when it could not count them;
// the facts carry it. A report that carries the investigator's judgment is
// built again with report.BuildSignIn from the detector's own facts, so every
// count that operators see comes from the detector's fetch; a report without a
// judgment is checked as it came. A session row whose strict projection
// disagrees with its operator projection keeps its evidence ID but is never
// a fact. So is a session row of another session source than the one bound
// to the case's service and environment, and then the check rejects the
// answer. A nil report is rejected.
func CheckSignInAnswer(caseID string, sig client.Signal, evidenceID string, successes *int, rows []client.OperatorEvidence,
	r *report.SignInReport) SignInAnswerCheck {
	scope := sessionScope{service: sig.Service, environment: sig.Environment}
	items, ev := signInItems(caseID, rows, scope)
	signal := factsSignal(sig, evidenceID)
	signal.SuccessfulSignIns = successes
	facts := report.BuildFacts(signal, items)

	out := SignInAnswerCheck{Verification: cases.Rejected, Problems: []string{"sign_in_report"}, Shown: report.DeterministicSignIn(facts),
		OperationNames: map[string]string{}, Unknowns: signInUnknowns(facts, ev, scope)}
	if r != nil {
		built := *r
		switch {
		case r.Source == report.SourceDeterministic:
			// Nobody can sign free text as rule-based: the detector writes
			// that report itself.
			built = out.Shown
		case r.Judgment != nil:
			built = report.BuildSignIn(*r.Judgment, facts, r.Source)
		}
		switch problems := report.ValidateSignIn(built, facts); {
		case problems != nil || len(ev.foreign) > 0:
			out.Problems = problemFields(problems)
		default:
			out.Shown, out.Verification, out.Problems = built, cases.Verified, nil
		}
	}
	if len(ev.foreign) > 0 {
		out.Problems = append([]string{problemSessionSource}, out.Problems...)
	}
	if facts.Sessions != nil {
		out.SessionCoverage = facts.Sessions.Coverage
	}
	for _, s := range out.Shown.FollowedSessions {
		for _, op := range s.Operations {
			if name, ok := ev.names[op.OperationRef]; ok {
				out.OperationNames[op.OperationRef] = name
			}
		}
	}
	if out.Verification == cases.Verified {
		out.Review = reviewOf(out.Shown, facts, ev)
	}
	return out
}

// sessionAppUnknown is the unknown of a verified report whose session to
// review the containment section would offer, while its session source
// does not belong to the application that would invalidate it. The detector
// then offers no invalidation; see sessionSourceFits.
func (w *Detector) sessionAppUnknown(r *SignInReview, basis signInBasis) (SignInUnknown, bool) {
	if r == nil || !basis.found {
		return SignInUnknown{}, false
	}
	app, ok := w.containment.SessionApp(w.feeds, basis.incident.Fingerprint.BaselineFeed, r.SessionRef)
	if !ok || sessionSourceFits(*r, basis.incident, app, w.feeds) {
		return SignInUnknown{}, false
	}
	return SignInUnknown{Code: unknownSessionApp, Text: fmt.Sprintf("Session %s came from the session source %s for %s in %s, "+
		"which is not the application %s that the containment section names for this feed. The detector offers no way to end the session.",
		r.SessionRef, orUnknown(r.Source), orUnknown(r.Service), orUnknown(r.Environment), app.App)}, true
}

// sessionSourceFits reports whether the session that a verified report
// names for review belongs to app: the evidence service bound its session
// source to the case's service and environment, app is that service, and
// app's feed reads that service in that environment.
func sessionSourceFits(r SignInReview, inc cases.Incident, app config.ContainmentApp, feeds []config.Feed) bool {
	key := inc.Fingerprint.Key
	if r.Source == "" || r.Service == "" || r.Environment == "" || r.Service != key.Service || r.Environment != key.Environment ||
		app.App != r.Service {
		return false
	}
	i := slices.IndexFunc(feeds, func(f config.Feed) bool { return f.Name == app.Feed })
	return i >= 0 && feeds[i].FlyApp == r.Service && feeds[i].Environment == r.Environment
}

// signInUnknowns are the detector's own unknowns from the facts of the check:
// session rows of another source, a successful sign-in count that it
// could not take, and fewer sessions than successful sign-ins.
func signInUnknowns(f report.Facts, ev signInEvidence, scope sessionScope) []SignInUnknown {
	out := []SignInUnknown{}
	for _, id := range ev.foreign {
		text := fmt.Sprintf("Evidence %s names no session source, so the detector cannot tell that its sessions belong to %s in %s. "+
			"The detector did not use it.", id, scope.service, scope.environment)
		if src := ev.sources[id]; src.Service != "" {
			text = fmt.Sprintf("Evidence %s holds sessions of the session source %s for %s in %s, not of %s in %s. The detector did not use it.",
				id, orUnknown(src.Name), src.Service, orUnknown(src.Environment), scope.service, scope.environment)
		}
		out = append(out, SignInUnknown{Code: unknownSessionSource, Text: text})
	}
	if f.Signal.SuccessfulSignIns == nil {
		out = append(out, SignInUnknown{Code: unknownNotCounted, Text: "The detector could not count the successful sign-ins of the case window, " +
			"so no count shows that every sign-in has a session record."})
	}
	if text := report.SignInShortfall(f); text != "" {
		out = append(out, SignInUnknown{Code: unknownFewerSessions, Text: text})
	}
	return out
}

// reviewOf is the session that a verified report names for review, or nil
// when it names none.
func reviewOf(r report.SignInReport, f report.Facts, ev signInEvidence) *SignInReview {
	a, ok := f.SessionActivity[r.ReviewSession]
	if r.ReviewSession == "" || !ok {
		return nil
	}
	op, ok := a.ReviewOperation()
	if !ok {
		return nil
	}
	src := ev.sources[a.EvidenceID]
	return &SignInReview{SessionRef: a.SessionRef, AccountRef: a.AccountRef, Operation: ev.names[op.OperationRef], EvidenceID: a.EvidenceID,
		Source: src.Name, Service: src.Service, Environment: src.Environment}
}

// sessionScope is the service and the environment of a sign-in case.
type sessionScope struct {
	service, environment string
}

// sessionSource is the session source that the operator projection of a
// session row names.
type sessionSource struct {
	Name        string `json:"name"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

// signInEvidence is what signInItems learns from the session rows besides
// the items: the operation behind each operation ref of an agreeing
// session_activity row, the session source of each session row by
// evidence ID, and the session rows of another source, in evidence order.
type signInEvidence struct {
	names   map[string]string
	sources map[string]sessionSource
	foreign []string
}

// signInItems turns the case's rows into report items, with their error
// codes and truncation. A sessions_started or session_activity row loses
// its status when its strict projection disagrees with its operator
// projection, or when its operator projection names no session source of
// the case's service and environment.
func signInItems(caseID string, rows []client.OperatorEvidence, scope sessionScope) ([]report.EvidenceItem, signInEvidence) {
	own := make([]client.OperatorEvidence, 0, len(rows))
	for _, r := range rows {
		if r.CaseID == caseID && !ownCheckRow(r) {
			own = append(own, r)
		}
	}
	items := evidenceItems(own)
	ev := signInEvidence{names: map[string]string{}, sources: map[string]sessionSource{}}
	for i, r := range own {
		items[i].ErrorCode = r.ErrorCode
		if r.Kind != evidenceKindTool || r.Status != statusOK || !sessionTool(r.Tool) {
			continue
		}
		var op struct {
			SessionSource sessionSource `json:"session_source"`
		}
		_ = json.Unmarshal(r.Operator, &op)
		src := op.SessionSource
		ev.sources[r.EvidenceID] = src
		if src.Name == "" || src.Service != scope.service || src.Environment != scope.environment {
			items[i].Status = statusUnchecked
			ev.foreign = append(ev.foreign, r.EvidenceID)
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
				ev.names[ref] = name
			}
		}
	}
	return items, ev
}

// startedProjectionsAgree compares the filter, the counts and the listed
// sessions of a sessions_started row with its operator projection.
func startedProjectionsAgree(strictJSON, operatorJSON json.RawMessage) bool {
	type entry struct {
		SessionRef        string `json:"session_ref"`
		AccountRef        string `json:"account_ref"`
		EarlierSessions   int    `json:"earlier_sessions"`
		RequestsSoFar     int    `json:"requests_so_far"`
		NewOperationSoFar string `json:"new_operation_so_far"`
	}
	type list struct {
		Filter                      string  `json:"filter"`
		Sessions                    int     `json:"sessions"`
		NewOperationSessions        int     `json:"new_operation_sessions"`
		NewOperationUnknownSessions int     `json:"new_operation_unknown_sessions"`
		Listed                      int     `json:"listed"`
		Entries                     []entry `json:"entries"`
	}
	var strict, operator list
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil {
		return false
	}
	return strict.Filter == operator.Filter && strict.Sessions == operator.Sessions &&
		strict.NewOperationSessions == operator.NewOperationSessions &&
		strict.NewOperationUnknownSessions == operator.NewOperationUnknownSessions &&
		strict.Listed == operator.Listed && slices.Equal(strict.Entries, operator.Entries)
}

// sessionProjectionsAgree compares a session_activity row with its
// operator projection: the session, its account, its requests and each
// listed operation's counts, new_for_account and earlier_sessions_using.
// It returns the operation behind each ref.
func sessionProjectionsAgree(strictJSON, operatorJSON json.RawMessage) (map[string]string, bool) {
	type counts struct {
		OperationRef         string `json:"operation_ref"`
		Requests             int    `json:"requests"`
		Rows                 int    `json:"rows"`
		DistinctRecords      *int   `json:"distinct_records"`
		NewForAccount        string `json:"new_for_account"`
		EarlierSessionsUsing int    `json:"earlier_sessions_using"`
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
			!sameCount(op.DistinctRecords, o.DistinctRecords) || op.NewForAccount != o.NewForAccount ||
			op.EarlierSessionsUsing != o.EarlierSessionsUsing || o.Operation == "" {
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
// report names for review, with its account, the operation that was new
// for its account and its session source, or ok false. Only the latest
// answer of the case counts, and only when the detector verified it.
func signInReviewTarget(rec cases.CaseRecord) (SignInReview, bool) {
	if rec.Incident.Fingerprint.Signal != detect.BaselineSignInFailures {
		return SignInReview{}, false
	}
	var latest *cases.JobResult
	for _, j := range rec.Jobs {
		if j.Result != nil {
			latest = j.Result
		}
	}
	if latest == nil || latest.Verification != cases.Verified {
		return SignInReview{}, false
	}
	d := decodeSignInDisplay(latest.DisplayedReport)
	if d == nil || d.Review == nil || d.Review.SessionRef != d.ReviewSession {
		return SignInReview{}, false
	}
	return *d.Review, true
}

// decodeSignInDisplay decodes the sign-in report that the detector stored. It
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
