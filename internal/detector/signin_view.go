package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Fixed texts of a sign-in case.
const (
	// signInUnchecked takes the place of answerUnchecked for a sign-in
	// answer, which the detector checks only when it arrives.
	signInUnchecked = "The investigator answered, but the detector could not check its sign-in report: the evidence service did not answer. " +
		"The detector checks a sign-in report only when it arrives, so this case shows no report."
	signInUncheckedStep = "Review the sessions that started during the sign-in surge by hand. The detector does not check this answer again."
)

// SignInView is the structured part of a sign-in report: the sessions that
// started in the case window, the sessions that the investigator followed,
// with the operations that the operator projection names, and the session
// to review. Review is set only for a report that the detector verified. Limit
// is the detector's fixed statement, never model text. So are the unknowns
// and the coverage that the detector found itself when it checked the answer.
type SignInView struct {
	SessionsStarted int `json:"sessions_started"`
	// SessionsEvidence cites the sessions_started result.
	SessionsEvidence []string            `json:"sessions_evidence"`
	Followed         []SignInSessionView `json:"followed_sessions"`
	ReviewSession    string              `json:"review_session"`
	Review           *SignInReview       `json:"review,omitempty"`
	Limit            string              `json:"limit"`
	// SuccessfulSignIns is the detector's count of the successful sign-ins of
	// the case window, or nil when it could not count them.
	SuccessfulSignIns *int `json:"successful_sign_ins"`
	// SessionCoverage is the coverage of the sessions_started result that
	// the report rests on, or "" without one.
	SessionCoverage  string          `json:"session_coverage"`
	DetectorUnknowns []SignInUnknown `json:"detector_unknowns"`
}

// GroupedUnknowns keeps the first of the detector's unknowns of each code, so
// the views stay short. Each session row of another source has its own
// unknown, so the first one counts the others. The JSON keeps every
// unknown.
func (s SignInView) GroupedUnknowns() []SignInUnknown {
	out := []SignInUnknown{}
	more := 0
	for _, u := range s.DetectorUnknowns {
		switch {
		case !slices.ContainsFunc(out, func(o SignInUnknown) bool { return o.Code == u.Code }):
			out = append(out, u)
		case u.Code == unknownSessionSource:
			more++
		}
	}
	if more > 0 {
		i := slices.IndexFunc(out, func(o SignInUnknown) bool { return o.Code == unknownSessionSource })
		out[i].Text += fmt.Sprintf(" For the same reason, the detector did not use %s.", countOf(more, "more evidence row"))
	}
	return out
}

// CoverageText says what a session coverage other than complete means, or
// is "" for complete coverage and for a report without a sessions_started
// result, whose gap already says so.
func (s SignInView) CoverageText() string {
	switch s.SessionCoverage {
	case "", string(report.CoverageComplete):
		return ""
	case string(report.CoveragePartial):
		return "Session coverage is partial: the app has not delivered every session record of the case window, " +
			"so sessions may be missing."
	}
	return "Session coverage is " + s.SessionCoverage + ": no delivery mark of the app shows that it sent the session records " +
		"of the case window."
}

// SignInSessionView is one followed session.
type SignInSessionView struct {
	SessionRef      string                `json:"session_ref"`
	AccountRef      string                `json:"account_ref"`
	EarlierSessions int                   `json:"earlier_sessions"`
	Requests        int                   `json:"requests"`
	Operations      []SignInOperationView `json:"operations"`
	Evidence        []string              `json:"evidence"`
}

// SignInOperationView is one operation of a followed session. Operation is
// empty when the detector knows only the ref.
type SignInOperationView struct {
	OperationRef    string `json:"operation_ref"`
	Operation       string `json:"operation"`
	Requests        int    `json:"requests"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
	NewForAccount   bool   `json:"new_for_account"`
}

// Name names the operation for a person: its method and route when
// the detector knows them, else its ref.
func (o SignInOperationView) Name() string {
	if o.Operation != "" {
		return o.Operation
	}
	return o.OperationRef
}

// Text says what the report found in one paragraph: the session to review
// and the detector's fixed statement.
func (s SignInView) Text() string {
	text := fmt.Sprintf("%s started in the case window, and the investigator followed %s.",
		countOf(s.SessionsStarted, "session"), countOf(len(s.Followed), "session"))
	switch {
	case s.Review != nil:
		text += fmt.Sprintf(" Session to review: %s of account %s, which used %s.", s.Review.SessionRef, orUnknown(s.Review.AccountRef),
			orUnknown(s.Review.Operation))
	case s.ReviewSession != "":
		text += " Session to review: " + s.ReviewSession + "."
	default:
		text += " No session to review."
	}
	return text + " " + s.Limit
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// signInSessions builds the view of a stored sign-in report.
func signInSessions(d signInDisplay) *SignInView {
	v := &SignInView{SessionsStarted: d.SessionsStarted.Sessions, SessionsEvidence: []string{}, Followed: []SignInSessionView{},
		ReviewSession: d.ReviewSession, Review: d.Review, Limit: report.SignInLimit, SuccessfulSignIns: d.SuccessfulSignIns,
		SessionCoverage: d.SessionCoverage, DetectorUnknowns: append([]SignInUnknown{}, d.DetectorUnknowns...)}
	for _, id := range d.SessionsStarted.Evidence {
		if evidenceIDPattern.MatchString(id) {
			v.SessionsEvidence = append(v.SessionsEvidence, id)
		}
	}
	for _, s := range d.FollowedSessions {
		sv := SignInSessionView{SessionRef: s.SessionRef, AccountRef: s.AccountRef, EarlierSessions: s.EarlierSessions,
			Requests: s.Requests, Operations: []SignInOperationView{}, Evidence: s.Evidence}
		for _, op := range s.Operations {
			sv.Operations = append(sv.Operations, SignInOperationView{OperationRef: op.OperationRef, Operation: d.OperationNames[op.OperationRef],
				Requests: op.Requests, Rows: op.Rows, DistinctRecords: op.DistinctRecords, NewForAccount: op.NewForAccount})
		}
		v.Followed = append(v.Followed, sv)
	}
	return v
}

// signInText returns the text of a sign-in report in the shape that every
// view renders. Its observations are fixed text with counts, one for the
// sessions that started and one for each followed session, each citing the
// result it repeats.
func signInText(d signInDisplay, v *SignInView) *report.Report {
	r := &report.Report{Assessment: d.Assessment, Summary: d.Summary, Observations: []report.Observation{},
		Hypotheses: []report.Hypothesis{}, Unknowns: d.Unknowns, RecommendedAction: d.RecommendedAction, Source: d.Source}
	if ev := d.SessionsStarted.Evidence; len(ev) > 0 {
		r.Observations = append(r.Observations, report.Observation{
			Text: countOf(d.SessionsStarted.Sessions, "session") + " started in the case window.", Evidence: ev})
	}
	for _, s := range v.Followed {
		r.Observations = append(r.Observations, report.Observation{Text: followedText(s), Evidence: s.Evidence})
	}
	return r
}

// followedText says what one followed session did.
func followedText(s SignInSessionView) string {
	parts := make([]string, 0, len(s.Operations))
	for _, op := range s.Operations {
		part := op.Name() + " " + countOf(op.Requests, "request")
		if op.NewForAccount {
			part += ", new for the account"
		}
		if op.DistinctRecords != nil {
			part += ", " + countOf(*op.DistinctRecords, "distinct record")
		} else {
			part += ", " + countOf(op.Rows, "row") + " with an unknown distinct count"
		}
		parts = append(parts, part)
	}
	text := fmt.Sprintf("Session %s of account %s, which has %s, made %s", s.SessionRef, orUnknown(s.AccountRef),
		countOf(s.EarlierSessions, "earlier session"), countOf(s.Requests, "request"))
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, "; ")
	}
	return text + "."
}

// signInCaseRecord reports a sign-in failure case.
func signInCaseRecord(rec cases.CaseRecord) bool {
	return rec.Incident.Fingerprint.Signal == detect.BaselineSignInFailures
}

// signInRecord reports a job of a sign-in failure case.
func signInRecord(j cases.JobRecord) bool {
	return j.Signal != nil && j.Signal.Signal == detect.BaselineSignInFailures
}

// sessionTool reports a tool of the sign-in recipe.
func sessionTool(tool string) bool {
	return tool == report.ToolSessionsStarted || tool == report.ToolSessionActivity
}

// sessionFinding words one session row from its strict projection, with
// the operations that its operator projection names. It is fixed text
// with refs and counts, and "" for data that does not parse. An operation
// is new for the account only as report.BuildFacts decides it: the row
// says new_for_account yes.
func sessionFinding(r client.OperatorEvidence) string {
	switch r.Tool {
	case report.ToolSessionsStarted:
		var d struct {
			Sessions int `json:"sessions"`
		}
		if json.Unmarshal(r.Strict, &d) != nil {
			return ""
		}
		return countOf(d.Sessions, "session") + " started in the case window."
	case report.ToolSessionActivity:
		a, names, ok := sessionCall(r)
		if !ok {
			return ""
		}
		used, _ := sessionUse(a, names)
		return fmt.Sprintf("Session %s of %s (%s) %s", a.SessionRef, accountText(a.AccountRef),
			countOf(a.EarlierSessions, "earlier session"), used)
	}
	return ""
}

// recordsWords says what the app returned through one operation.
func recordsWords(op report.SessionOperation) string {
	switch {
	case op.DistinctRecords != nil && *op.DistinctRecords == 0:
		return "no records"
	case op.DistinctRecords != nil:
		return countOf(*op.DistinctRecords, "distinct record")
	case op.Rows > 0:
		return countOf(op.Rows, "row") + ", distinct count unknown"
	}
	return "no rows"
}

// andList joins words as "a", "a and b" or "a, b and c".
func andList(words []string) string {
	if n := len(words); n > 1 {
		return strings.Join(words[:n-1], ", ") + " and " + words[n-1]
	}
	return strings.Join(words, "")
}

func accountRefOrEmpty(ref string) string {
	if report.ValidAccountRef(ref) {
		return ref
	}
	return ""
}

// reviewed returns the session that the report names for review, with its
// first operation that was new for the account and returned records. It
// reports false when the report names no such session.
func (s SignInView) reviewed() (SignInSessionView, SignInOperationView, bool) {
	ref := s.ReviewSession
	if s.Review != nil {
		ref = s.Review.SessionRef
	}
	for _, f := range s.Followed {
		if ref == "" || f.SessionRef != ref {
			continue
		}
		for _, op := range f.Operations {
			if op.NewForAccount && op.returned() {
				return f, op, true
			}
		}
	}
	return SignInSessionView{}, SignInOperationView{}, false
}

// returned reports that the app returned records through the operation,
// as report.SessionOperation.Records decides it.
func (o SignInOperationView) returned() bool {
	if o.DistinctRecords != nil {
		return *o.DistinctRecords > 0
	}
	return o.Rows > 0
}

// returnedText says what the app returned through the operation.
func (o SignInOperationView) returnedText() string {
	switch {
	case o.DistinctRecords != nil && *o.DistinctRecords == 0:
		return "The app returned no records."
	case o.DistinctRecords != nil:
		return "The app returned " + countOf(*o.DistinctRecords, "distinct record") + "."
	case o.Rows > 0:
		return "The app returned " + countOf(o.Rows, "row") + ". The distinct count is unknown."
	}
	return "The app returned no rows."
}

// Finding says what the report found: the session to review and what the
// app returned to it, or that no followed session did that.
func (s SignInView) Finding() string {
	if f, op, ok := s.reviewed(); ok {
		return fmt.Sprintf("Session %s of %s used %s, which no earlier session of its account used. %s", f.SessionRef,
			accountText(f.AccountRef), op.Name(), op.returnedText())
	}
	switch n := len(s.Followed); {
	case len(s.SessionsEvidence) == 0:
		return "The evidence does not show which sessions started in the case window."
	case s.SessionsStarted == 0:
		return "No session started in the case window."
	case n == 0:
		return countOf(s.SessionsStarted, "session") + " started in the case window, and the investigator followed none of them."
	case n == 1:
		return "The followed session used no operation that was new for its account and returned records."
	default:
		return fmt.Sprintf("None of the %d followed sessions used an operation that was new for its account and returned records.", n)
	}
}

// accountText names an account, or says that it is unknown.
func accountText(ref string) string {
	if ref == "" {
		return "an unknown account"
	}
	return "account " + ref
}

// offersReset reports whether the case's card offers the account reset.
// The report's recommendation then names that action instead of ending
// one session, so the text matches the card. The model's choice does not
// change.
func offersReset(c *cases.Containment) bool {
	return c != nil && c.Kind == actionsig.KindResetAccount
}

// The words of a sign-in recommendation when the card offers the reset.
const (
	resetRecommendation = "ending all sessions of the account and requiring a password reset"
	resetActionLabel    = "End all sessions of the account and require a password reset."
)

// recommendationText is the thread's recommendation for a case.
func recommendationText(rec cases.CaseRecord, t report.ActionType) string {
	if t == report.ActionReviewSessionInvalidation && offersReset(rec.Containment) {
		return resetRecommendation
	}
	return recommendations[t]
}

// actionLabelOf is the investigation's action label for a case.
func actionLabelOf(c *cases.Containment, t report.ActionType) (string, bool) {
	if t == report.ActionReviewSessionInvalidation && offersReset(c) {
		return resetActionLabel, true
	}
	label, ok := actionLabels[t]
	return label, ok
}

// signInWaitStep is the next step of a sign-in case while its
// investigation runs.
const signInWaitStep = "Wait for the investigator's report on the sessions that started during the surge. " +
	"Until then, review the sign-ins of the case window by hand."

// signInNextStep is the next step of an open sign-in case: the action on
// the session's account, what is still open after it, or what the case
// waits for. A possible takeover needs the account locked first; telling
// the owner comes after. It is "" when the general next step applies.
func signInNextStep(v CaseView, rec cases.CaseRecord, answered bool) string {
	switch {
	case v.SignIn != nil && v.Report != nil && v.Report.RecommendedAction.Type == report.ActionReviewSessionInvalidation:
		done := rec.Containment != nil && rec.Containment.State == cases.ContainmentDone
		if r := v.SignIn.Review; r != nil && offersReset(rec.Containment) {
			if done {
				account := "The account"
				if r.AccountRef != "" {
					account = "Account " + r.AccountRef
				}
				return fmt.Sprintf("%s can sign in again only after its owner sets a new password. Tell the owner, and review what "+
					"session %s read.", account, r.SessionRef)
			}
			return fmt.Sprintf("End all sessions of %s and require a password reset. Nightwatch cannot tell who started session %s.",
				accountText(r.AccountRef), r.SessionRef)
		}
		if r := v.SignIn.Review; r != nil {
			if done {
				return fmt.Sprintf("Session %s has ended, but the password still works. Reset the password of %s.",
					r.SessionRef, accountText(r.AccountRef))
			}
			return fmt.Sprintf("End session %s, then reset the password of %s. Nightwatch cannot tell who started the session.",
				r.SessionRef, accountText(r.AccountRef))
		}
		if f, _, ok := v.SignIn.reviewed(); ok {
			return fmt.Sprintf("Review session %s by hand. If its owner did not start it, end it and reset the password of %s. "+
				"The detector offers no way to end the session, because it did not verify the investigator's report.",
				f.SessionRef, accountText(f.AccountRef))
		}
	case !answered && slices.ContainsFunc(rec.Jobs, func(j cases.JobRecord) bool { return j.Status == cases.JobPending }):
		return signInWaitStep
	}
	return ""
}
