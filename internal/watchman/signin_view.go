package watchman

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Fixed texts of a sign-in case.
const (
	// signInUnchecked takes the place of answerUnchecked for a sign-in
	// answer, which Watchman checks only when it arrives.
	signInUnchecked = "The investigator answered, but Watchman could not check its sign-in report: the evidence service did not answer. " +
		"Watchman checks a sign-in report only when it arrives, so this case shows no report."
	signInUncheckedStep = "Review the sessions that started during the sign-in surge by hand. Watchman does not check this answer again."
)

// SignInView is the structured part of a sign-in report: the sessions that
// started in the case window, the sessions that the investigator followed,
// with the operations that the operator projection names, and the session
// to review. Review is set only for a report that Watchman verified. Limit
// is Watchman's fixed statement, never model text.
type SignInView struct {
	SessionsStarted int                 `json:"sessions_started"`
	Followed        []SignInSessionView `json:"followed_sessions"`
	ReviewSession   string              `json:"review_session"`
	Review          *SignInReview       `json:"review,omitempty"`
	Limit           string              `json:"limit"`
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
// empty when Watchman knows only the ref.
type SignInOperationView struct {
	OperationRef    string `json:"operation_ref"`
	Operation       string `json:"operation"`
	Requests        int    `json:"requests"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
	NewForAccount   bool   `json:"new_for_account"`
}

// Name names the operation for a person: its method and route when
// Watchman knows them, else its ref.
func (o SignInOperationView) Name() string {
	if o.Operation != "" {
		return o.Operation
	}
	return o.OperationRef
}

// Text says what the report found in one paragraph: the session to review
// and Watchman's fixed statement.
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
	v := &SignInView{SessionsStarted: d.SessionsStarted.Sessions, Followed: []SignInSessionView{}, ReviewSession: d.ReviewSession,
		Review: d.Review, Limit: report.SignInLimit}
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
// with refs and counts, and "" for data that does not parse.
func sessionFinding(tool string, strictJSON, operatorJSON json.RawMessage) string {
	switch tool {
	case report.ToolSessionsStarted:
		var d struct {
			Sessions int `json:"sessions"`
		}
		if json.Unmarshal(strictJSON, &d) != nil {
			return ""
		}
		return countOf(d.Sessions, "session") + " started in the case window."
	case report.ToolSessionActivity:
		names, _ := sessionProjectionsAgree(strictJSON, operatorJSON)
		var d struct {
			SessionRef      string `json:"session_ref"`
			AccountRef      string `json:"account_ref"`
			Requests        int    `json:"requests"`
			EarlierSessions int    `json:"earlier_sessions"`
			Operations      []struct {
				OperationRef string `json:"operation_ref"`
			} `json:"operations"`
		}
		if json.Unmarshal(strictJSON, &d) != nil || !report.ValidSessionRef(d.SessionRef) {
			return ""
		}
		ops := make([]string, 0, len(d.Operations))
		for _, op := range d.Operations {
			ops = append(ops, orUnknown(names[op.OperationRef]))
		}
		text := fmt.Sprintf("Session %s of account %s, which has %s, made %s", d.SessionRef,
			orUnknown(accountRefOrEmpty(d.AccountRef)), countOf(d.EarlierSessions, "earlier session"), countOf(d.Requests, "request"))
		if len(ops) > 0 {
			text += " through " + strings.Join(ops, ", ")
		}
		return text + "."
	}
	return ""
}

func accountRefOrEmpty(ref string) string {
	if report.ValidAccountRef(ref) {
		return ref
	}
	return ""
}
