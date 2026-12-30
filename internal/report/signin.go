package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The session tools, as the evidence service names them. They answer only
// for a case about failed sign-ins.
const (
	ToolSessionsStarted = "sessions_started"
	ToolSessionActivity = "session_activity"
)

// The assessments of a sign-in report.
const (
	// AssessmentPossibleTakeover: a followed session used an operation that
	// no earlier session of its account used, and the app returned records
	// to it through that operation.
	AssessmentPossibleTakeover Assessment = "possible_account_takeover"
	// AssessmentNoUnusualSessions: no followed session did that.
	AssessmentNoUnusualSessions Assessment = "no_unusual_session_activity"
	// AssessmentSessionsUnknown: the evidence cannot tell what the sessions
	// did.
	AssessmentSessionsUnknown Assessment = "session_activity_unknown"
)

// The actions of a sign-in report.
const (
	ActionReviewSessionInvalidation ActionType = "review_session_invalidation"
	ActionReviewSignIns             ActionType = "review_sign_in_activity"
)

// SignInLimit is the detector's fixed statement about every sign-in report. No
// model writes it, and no report text may claim the opposite.
const SignInLimit = "Nightwatch links a session to its requests only through the app's session records. " +
	"It cannot establish that the failed sign-ins and a successful sign-in came from the same actor."

// MaxFollowedSessions is how many sessions one sign-in job may follow with
// session_activity.
const MaxFollowedSessions = 4

// The answers of new_for_account and new_operation_so_far, as the evidence
// service writes them.
const (
	AnswerYes     = "yes"
	AnswerNo      = "no"
	AnswerUnknown = "unknown"
)

// The filters of sessions_started. FilterAll lists every session;
// FilterNewOperation only those whose new_operation_so_far is yes, and
// FilterNewOrUnknown those whose new_operation_so_far is yes or unknown.
const (
	FilterAll          = "all"
	FilterNewOperation = "new_operation"
	FilterNewOrUnknown = "new_or_unknown"
)

// ValidFilter reports a filter that sessions_started takes.
func ValidFilter(filter string) bool {
	return filter == FilterAll || filter == FilterNewOperation || filter == FilterNewOrUnknown
}

func validAnswer(answer string) bool {
	return answer == AnswerYes || answer == AnswerNo || answer == AnswerUnknown
}

// answerOrUnknown reads an answer of the evidence service. A result from
// before the answer existed holds none, and that counts as unknown.
func answerOrUnknown(answer string) string {
	if answer == "" {
		return AnswerUnknown
	}
	return answer
}

// maxListedEntries matches the evidence service's bound on the entries of
// a list in a strict projection.
const maxListedEntries = 20

var (
	sessionRefPattern = regexp.MustCompile(`^sess-[0-9a-f]{16}$`)
	accountRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

// ValidSessionRef reports a session ref of the form that the evidence
// service stores.
func ValidSessionRef(ref string) bool { return sessionRefPattern.MatchString(ref) }

// ValidAccountRef reports an account ref that may reach a model and a
// report. Facts and the investigator's view treat any other ref as empty.
func ValidAccountRef(ref string) bool { return accountRefPattern.MatchString(ref) }

// SignInReport is the investigator's report on a surge of failed sign-ins:
// the sessions that started in the signal window, the sessions it followed
// and what each did, and the session that a person should review.
// BuildSignIn makes it from a judgment and the facts, so every count comes
// from the evidence.
type SignInReport struct {
	Assessment       Assessment        `json:"assessment"`
	Summary          string            `json:"summary"`
	SessionsStarted  SessionsClaim     `json:"sessions_started"`
	FollowedSessions []FollowedSession `json:"followed_sessions"`
	// ReviewSession is the session ref that a person should review, or "".
	ReviewSession     string   `json:"review_session"`
	Unknowns          []string `json:"unknowns"`
	RecommendedAction Action   `json:"recommended_action"`
	Source            Source   `json:"source"`
	// Judgment is what the investigator decided, as it submitted it. A
	// report from before judgments existed has none.
	Judgment *SignInJudgment `json:"judgment,omitempty"`
}

// SessionsClaim repeats the sessions_started result: how many sessions
// started in the signal window.
type SessionsClaim struct {
	Sessions int      `json:"sessions"`
	Evidence []string `json:"evidence"`
}

// FollowedSession repeats the session_activity result of one session.
type FollowedSession struct {
	SessionRef      string           `json:"session_ref"`
	AccountRef      string           `json:"account_ref"`
	EarlierSessions int              `json:"earlier_sessions"`
	Requests        int              `json:"requests"`
	Operations      []OperationClaim `json:"operations"`
	Evidence        []string         `json:"evidence"`
}

// OperationClaim repeats one operation of a session_activity result.
// NewForAccount says that the result's new_for_account is yes: no earlier
// session of the account used it.
type OperationClaim struct {
	OperationRef    string `json:"operation_ref"`
	Requests        int    `json:"requests"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
	NewForAccount   bool   `json:"new_for_account"`
}

// SessionsStarted is a sessions_started result. Sessions counts every
// session that started in the signal window, NewOperationSessions those
// whose new_operation_so_far is yes, and NewOperationUnknownSessions those
// whose new_operation_so_far is unknown. Entries lists the first of the
// sessions that Filter keeps. Coverage is complete only when the session
// source had delivered every record of the window.
type SessionsStarted struct {
	EvidenceID                  string
	Filter                      string
	Sessions                    int
	NewOperationSessions        int
	NewOperationUnknownSessions int
	Entries                     []StartedSession
	Coverage                    string
}

// StartedSession is one listed session of sessions_started. RequestsSoFar
// and NewOperationSoFar describe the session at the time of the call.
type StartedSession struct {
	SessionRef        string
	AccountRef        string
	StartedAt         time.Time
	EarlierSessions   int
	RequestsSoFar     int
	NewOperationSoFar string
}

// SessionActivity is a session_activity result: what one session that
// started in the signal window did.
type SessionActivity struct {
	EvidenceID      string
	SessionRef      string
	AccountRef      string
	Requests        int
	Operations      []SessionOperation
	EarlierSessions int
	// EarlierOperations lists the operation refs of the account's earlier
	// sessions, with their counts in EarlierCounts.
	EarlierOperations []string
	EarlierCounts     []int
	// Coverage is complete only when the session source had delivered
	// every record of the session up to the time of the call.
	Coverage string
}

// SessionOperation is one operation of a session. NewForAccount is the
// evidence service's answer, which reads the account's whole history, and
// New is set when it is yes. EarlierSessionsUsing counts the account's
// earlier sessions that used the operation.
type SessionOperation struct {
	OperationRef         string
	Requests             int
	Success              int
	Denied               int
	Invalid              int
	Other                int
	Rows                 int
	DistinctRecords      *int
	NewForAccount        string
	EarlierSessionsUsing int
	New                  bool
}

// Records reports that the app returned records through the operation: a
// distinct count above zero, or rows when the distinct count is unknown.
func (o SessionOperation) Records() bool {
	if o.DistinctRecords != nil {
		return *o.DistinctRecords > 0
	}
	return o.Rows > 0
}

// ReviewOperation returns the first operation of the session that was new
// for its account and returned records, and false when none was.
func (a SessionActivity) ReviewOperation() (SessionOperation, bool) {
	for _, op := range a.Operations {
		if op.New && op.Records() {
			return op, true
		}
	}
	return SessionOperation{}, false
}

// parseSessionsStarted reads a sessions_started result. A result from
// before the filter existed lists every session.
func parseSessionsStarted(it EvidenceItem) (*SessionsStarted, bool) {
	var d struct {
		Filter                      string `json:"filter"`
		Sessions                    int    `json:"sessions"`
		NewOperationSessions        int    `json:"new_operation_sessions"`
		NewOperationUnknownSessions int    `json:"new_operation_unknown_sessions"`
		Listed                      int    `json:"listed"`
		Entries                     []struct {
			SessionRef        string    `json:"session_ref"`
			AccountRef        string    `json:"account_ref"`
			StartedAt         time.Time `json:"started_at"`
			EarlierSessions   int       `json:"earlier_sessions"`
			RequestsSoFar     int       `json:"requests_so_far"`
			NewOperationSoFar string    `json:"new_operation_so_far"`
		} `json:"entries"`
	}
	if json.Unmarshal(it.Data, &d) != nil || d.Listed != len(d.Entries) || d.Listed > maxListedEntries || d.Sessions < d.Listed ||
		d.NewOperationSessions < 0 || d.NewOperationUnknownSessions < 0 || d.NewOperationSessions+d.NewOperationUnknownSessions > d.Sessions {
		return nil, false
	}
	if d.Filter == "" {
		d.Filter = FilterAll
	}
	if !ValidFilter(d.Filter) {
		return nil, false
	}
	s := &SessionsStarted{EvidenceID: it.EvidenceID, Filter: d.Filter, Sessions: d.Sessions, NewOperationSessions: d.NewOperationSessions,
		NewOperationUnknownSessions: d.NewOperationUnknownSessions, Entries: make([]StartedSession, 0, len(d.Entries)), Coverage: it.Coverage}
	yes := 0
	for _, e := range d.Entries {
		answer := answerOrUnknown(e.NewOperationSoFar)
		switch {
		case !ValidSessionRef(e.SessionRef) || e.EarlierSessions < 0 || e.RequestsSoFar < 0 || !validAnswer(answer):
			return nil, false
		case d.Filter == FilterNewOperation && answer != AnswerYes, d.Filter == FilterNewOrUnknown && answer == AnswerNo:
			return nil, false
		case answer == AnswerYes:
			yes++
		}
		s.Entries = append(s.Entries, StartedSession{SessionRef: e.SessionRef, AccountRef: accountRefOrEmpty(e.AccountRef),
			StartedAt: e.StartedAt, EarlierSessions: e.EarlierSessions, RequestsSoFar: e.RequestsSoFar, NewOperationSoFar: answer})
	}
	if yes > d.NewOperationSessions {
		return nil, false
	}
	return s, true
}

// parseSessionActivity reads a session_activity result. new_for_account
// comes from the result, never from the earlier operations that it lists:
// the evidence service reads the account's whole history, and the list
// stops at 20.
func parseSessionActivity(it EvidenceItem) (SessionActivity, bool) {
	var d struct {
		SessionRef string `json:"session_ref"`
		AccountRef string `json:"account_ref"`
		Requests   int    `json:"requests"`
		Operations []struct {
			OperationRef         string `json:"operation_ref"`
			Requests             int    `json:"requests"`
			Success              int    `json:"success"`
			Denied               int    `json:"denied"`
			Invalid              int    `json:"invalid"`
			Other                int    `json:"other"`
			Rows                 int    `json:"rows"`
			DistinctRecords      *int   `json:"distinct_records"`
			NewForAccount        string `json:"new_for_account"`
			EarlierSessionsUsing int    `json:"earlier_sessions_using"`
		} `json:"operations"`
		EarlierSessions   int `json:"earlier_sessions"`
		EarlierOperations []struct {
			OperationRef string `json:"operation_ref"`
			Sessions     int    `json:"sessions"`
			Requests     int    `json:"requests"`
		} `json:"earlier_operations"`
	}
	if json.Unmarshal(it.Data, &d) != nil || !ValidSessionRef(d.SessionRef) || d.Requests < 0 || d.EarlierSessions < 0 ||
		len(d.Operations) > maxListedEntries || len(d.EarlierOperations) > maxListedEntries {
		return SessionActivity{}, false
	}
	a := SessionActivity{EvidenceID: it.EvidenceID, SessionRef: d.SessionRef, AccountRef: accountRefOrEmpty(d.AccountRef),
		Requests: d.Requests, EarlierSessions: d.EarlierSessions, Operations: make([]SessionOperation, 0, len(d.Operations)),
		EarlierOperations: []string{}, EarlierCounts: []int{}, Coverage: it.Coverage}
	for _, e := range d.EarlierOperations {
		if !operationRefPattern.MatchString(e.OperationRef) || slices.Contains(a.EarlierOperations, e.OperationRef) ||
			e.Sessions < 0 || e.Requests < 0 {
			return SessionActivity{}, false
		}
		a.EarlierOperations = append(a.EarlierOperations, e.OperationRef)
		a.EarlierCounts = append(a.EarlierCounts, e.Sessions, e.Requests)
	}
	listed := 0
	seen := map[string]bool{}
	for _, o := range d.Operations {
		answer := answerOrUnknown(o.NewForAccount)
		switch {
		case !operationRefPattern.MatchString(o.OperationRef) || seen[o.OperationRef]:
			return SessionActivity{}, false
		case o.Requests < 0 || o.Success < 0 || o.Denied < 0 || o.Invalid < 0 || o.Other < 0 || o.Rows < 0:
			return SessionActivity{}, false
		case o.Success+o.Denied+o.Invalid+o.Other != o.Requests:
			return SessionActivity{}, false
		case o.DistinctRecords != nil && (*o.DistinctRecords < 0 || *o.DistinctRecords > o.Rows):
			return SessionActivity{}, false
		// The answer is no exactly when an earlier session used the
		// operation, and an operation that the earlier list names is not
		// new.
		case !validAnswer(answer) || o.EarlierSessionsUsing < 0 || o.EarlierSessionsUsing > d.EarlierSessions,
			(answer == AnswerNo) != (o.EarlierSessionsUsing > 0),
			answer == AnswerYes && slices.Contains(a.EarlierOperations, o.OperationRef):
			return SessionActivity{}, false
		}
		seen[o.OperationRef] = true
		listed += o.Requests
		a.Operations = append(a.Operations, SessionOperation{OperationRef: o.OperationRef, Requests: o.Requests,
			Success: o.Success, Denied: o.Denied, Invalid: o.Invalid, Other: o.Other, Rows: o.Rows,
			DistinctRecords: o.DistinctRecords, NewForAccount: answer, EarlierSessionsUsing: o.EarlierSessionsUsing,
			New: answer == AnswerYes})
	}
	// A result that lists fewer operations than the bound lists all of the
	// session's requests.
	if listed > d.Requests || (len(d.Operations) < maxListedEntries && listed != d.Requests) {
		return SessionActivity{}, false
	}
	return a, true
}

func accountRefOrEmpty(ref string) string {
	if ValidAccountRef(ref) {
		return ref
	}
	return ""
}

// signInNumbers lists every number that the session facts state.
func (f Facts) signInNumbers() []int {
	var out []int
	if n := f.Signal.SuccessfulSignIns; n != nil {
		out = append(out, *n)
	}
	lists := slices.Clone(f.SessionLists)
	if f.Sessions != nil {
		lists = append(lists, *f.Sessions)
	}
	for _, s := range lists {
		out = append(out, s.Sessions, s.NewOperationSessions, s.NewOperationUnknownSessions, len(s.Entries))
		for _, e := range s.Entries {
			out = append(out, e.EarlierSessions, e.RequestsSoFar)
		}
	}
	// The count of followed sessions, also 0, is what "1 of 2 sessions
	// examined" states.
	if f.Sessions != nil || len(f.SessionActivity) > 0 {
		out = append(out, f.examined())
	}
	for _, a := range f.SessionActivity {
		out = append(out, a.Requests, a.EarlierSessions, len(a.Operations))
		out = append(out, a.EarlierCounts...)
		for _, op := range a.Operations {
			out = append(out, op.Requests, op.Success, op.Denied, op.Invalid, op.Other, op.Rows, op.EarlierSessionsUsing)
			if op.DistinctRecords != nil {
				out = append(out, *op.DistinctRecords)
			}
		}
	}
	return out
}

// followed returns the session_activity facts in the order of their
// evidence numbers.
func (f Facts) followed() []SessionActivity {
	out := make([]SessionActivity, 0, len(f.SessionActivity))
	for _, a := range f.SessionActivity {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b SessionActivity) int { return evidenceNumber(a.EvidenceID) - evidenceNumber(b.EvidenceID) })
	return out
}

// reviewSessions returns the followed sessions that used an operation new
// for their account and got records back through it, in evidence order.
func (f Facts) reviewSessions() []SessionActivity {
	var out []SessionActivity
	for _, a := range f.followed() {
		if _, ok := a.ReviewOperation(); ok {
			out = append(out, a)
		}
	}
	return out
}

// sessionsClaim returns the sessions_started claim that a report must
// make.
func (f Facts) sessionsClaim() SessionsClaim {
	if f.Sessions == nil {
		return SessionsClaim{Evidence: []string{}}
	}
	return SessionsClaim{Sessions: f.Sessions.Sessions, Evidence: []string{f.Sessions.EvidenceID}}
}

// followedClaim returns the claim that a report must make for a followed
// session.
func followedClaim(a SessionActivity) FollowedSession {
	c := FollowedSession{SessionRef: a.SessionRef, AccountRef: a.AccountRef, EarlierSessions: a.EarlierSessions,
		Requests: a.Requests, Operations: make([]OperationClaim, 0, len(a.Operations)), Evidence: []string{a.EvidenceID}}
	for _, op := range a.Operations {
		c.Operations = append(c.Operations, OperationClaim{OperationRef: op.OperationRef, Requests: op.Requests, Rows: op.Rows,
			DistinctRecords: op.DistinctRecords, NewForAccount: op.New})
	}
	return c
}

// signInAssessments returns the assessments that the facts permit, the
// action that they call for, and the reason in words. A followed session
// that used a new operation and got records back allows
// possible_account_takeover for that session, whatever the coverage. A
// report without such a finding may say no_unusual_session_activity only
// when quietBlocked finds nothing.
func signInAssessments(f Facts) ([]Assessment, ActionType, string) {
	if len(f.reviewSessions()) > 0 {
		return []Assessment{AssessmentPossibleTakeover}, ActionReviewSessionInvalidation,
			"a followed session used an operation that no earlier session of its account used, and got records back through it"
	}
	if why := f.quietBlocked(); why != "" {
		return []Assessment{AssessmentSessionsUnknown}, ActionReviewSignIns, why
	}
	return []Assessment{AssessmentNoUnusualSessions, AssessmentSessionsUnknown}, ActionReviewSignIns,
		"every session of the window was followed, and none used an operation new for its account and got records back through it"
}

// examined is how many sessions of the window a session_activity result
// followed.
func (f Facts) examined() int { return len(f.SessionActivity) }

// quietBlocked returns why the facts do not show that the sessions of the
// window were quiet, or "" when they do. That needs a sessions_started
// result with complete coverage, at least as many sessions as the detector
// counted successful sign-ins, and a session_activity result with complete
// coverage for every session of the window.
func (f Facts) quietBlocked() string {
	s, succeeded := f.Sessions, f.Signal.SuccessfulSignIns
	switch {
	case s == nil:
		return "no sessions_started result exists"
	case s.Coverage != string(CoverageComplete):
		return fmt.Sprintf("the sessions_started result %s has %s coverage, so session records of the window may be missing",
			s.EvidenceID, coverageWord(s.Coverage))
	case succeeded == nil:
		return "nobody counted the successful sign-ins of the window, so no count shows that every sign-in has a session record"
	case s.Sessions < *succeeded:
		return fmt.Sprintf("%d sign-ins succeeded, but the sessions_started result %s counts %d sessions", *succeeded, s.EvidenceID, s.Sessions)
	case f.examined() != s.Sessions || len(s.Entries) != s.Sessions || slices.ContainsFunc(s.Entries, func(e StartedSession) bool {
		_, ok := f.SessionActivity[e.SessionRef]
		return !ok
	}):
		return fmt.Sprintf("%d of %d sessions were examined, so the sessions that were not followed leave the case open", f.examined(), s.Sessions)
	}
	for _, a := range f.followed() {
		if a.Coverage != string(CoverageComplete) {
			return fmt.Sprintf("the session_activity result %s has %s coverage, so requests of %s may be missing",
				a.EvidenceID, coverageWord(a.Coverage), a.SessionRef)
		}
	}
	return ""
}

// coverageWord names a coverage value for a message.
func coverageWord(c string) string {
	if c == "" {
		return "no"
	}
	return c
}

// examinedPhrase is the start of the words that a report must use when
// some sessions of the window were not followed, such as "1 of 2 session"
// for "1 of 2 sessions examined", or "" when it need not use them.
func (f Facts) examinedPhrase() string {
	if s := f.Sessions; s != nil && f.examined() < s.Sessions {
		return fmt.Sprintf("%d of %d session", f.examined(), s.Sessions)
	}
	return ""
}

// examinedWords says how many of the sessions a report examined, such as
// "1 of 2 sessions examined".
func examinedWords(examined, sessions int) string {
	if sessions == 1 {
		return fmt.Sprintf("%d of 1 session examined", examined)
	}
	return fmt.Sprintf("%d of %d sessions examined", examined, sessions)
}

// signInsSucceeded says how many sign-ins succeeded, such as "3 sign-ins
// succeeded".
func signInsSucceeded(n int) string {
	if n == 1 {
		return "1 sign-in succeeded"
	}
	return fmt.Sprintf("%d sign-ins succeeded", n)
}

// actorWords are the nouns after "same" that would claim who sent the
// failed sign-ins. The detector's fixed statement covers that question, so no
// report text may raise it.
var actorWords = []string{"actor", "actors", "attacker", "attackers", "person", "people", "user", "users", "party", "operator", "client"}

// noSameActor checks that a text does not speak about the same actor.
func (c *checker) noSameActor(field, s string) {
	ws := wordsOf(s)
	for i := 0; i+1 < len(ws); i++ {
		if ws[i].lower == "same" && slices.Contains(actorWords, ws[i+1].lower) {
			c.add(field, "must not say whether the failed sign-ins and a session came from the same %s: the evidence cannot tell, and the detector states that itself", ws[i+1].lower)
			return
		}
	}
}

// ValidateSignIn checks a sign-in report against the facts of its case and
// returns every problem it finds. A valid report returns nil. The report
// is usually the one that BuildSignIn made from a judgment and the same
// facts, so its counts hold by construction, and the problems name the
// judgment's fields.
//
// The report must repeat the sessions_started result and every
// session_activity result exactly, and each claim cites only the result it
// repeats. An operation is new for its account only when the result says
// new_for_account yes. A followed session that used a new operation and got
// records back through it makes the assessment possible_account_takeover,
// and the report must name such a session for review. The judgment must
// name each followed session once, with the evidence ID of its result.
// Every number in the free text must be one that the facts or the signal
// state, and no text may speak about the same actor.
func ValidateSignIn(r SignInReport, f Facts) []Problem {
	c := newChecker(f)
	c.numbers = true

	if r.Judgment != nil {
		c.followedJudgments(r.Judgment.Followed, f)
	}
	c.prose("summary", r.Summary, MaxSummaryChars)
	c.measured("summary", r.Summary)
	c.noSameActor("summary", r.Summary)
	switch n := len(r.Unknowns); {
	case n == 0:
		c.add("unknowns", "must list at least one thing the evidence cannot tell, such as who started a session")
	case n > MaxUnknowns:
		c.add("unknowns", "has %d entries; the limit is %d", n, MaxUnknowns)
	}
	for i, u := range r.Unknowns {
		field := fmt.Sprintf("unknowns[%d]", i)
		c.prose(field, u, MaxTextChars)
		c.measured(field, u)
		c.noSameActor(field, u)
	}
	a := r.RecommendedAction
	for _, t := range []struct{ field, text string }{
		{"recommended_action.rationale", a.Rationale},
		{"recommended_action.impact", a.Impact},
	} {
		c.prose(t.field, t.text, MaxTextChars)
		c.measured(t.field, t.text)
		c.noSameActor(t.field, t.text)
	}
	c.cites("recommended_action.evidence", a.Evidence, 1)
	if r.Source != SourceModel && r.Source != SourceDeterministic {
		c.add("source", "must be model or deterministic")
	}

	c.sessionsClaim(r.SessionsStarted, f)
	c.followedClaims(r.FollowedSessions, f)

	allowed, action, why := signInAssessments(f)
	switch {
	case r.Assessment != AssessmentPossibleTakeover && r.Assessment != AssessmentNoUnusualSessions && r.Assessment != AssessmentSessionsUnknown:
		c.add("assessment", "must be possible_account_takeover, no_unusual_session_activity or session_activity_unknown")
	case !slices.Contains(allowed, r.Assessment):
		c.add("assessment", "must be %s, because %s", orList(allowed), why)
	case a.Type != action:
		c.add("recommended_action.type", "must be %s for %s", action, r.Assessment)
	}
	if phrase := f.examinedPhrase(); phrase != "" && r.Assessment != AssessmentPossibleTakeover &&
		!strings.Contains(strings.ToLower(r.Summary), phrase) {
		c.add("summary", "must say how many sessions the report examined, with the words %q, because the sessions that were not followed leave the case open",
			examinedWords(f.examined(), f.Sessions.Sessions))
	}
	c.reviewSession(r, f)
	return c.problems
}

// followedJudgments checks the judgment's followed sessions: one entry for
// each session_activity fact, with that fact's evidence ID, and a one-line
// observation with only measured numbers.
func (c *checker) followedJudgments(got []FollowedJudgment, f Facts) {
	if len(got) > maxListedEntries {
		c.add("followed", "has %d entries; the limit is %d", len(got), maxListedEntries)
		return
	}
	seen := map[string]bool{}
	for i, fj := range got {
		field := fmt.Sprintf("followed[%d]", i)
		c.prose(field+".observation", fj.Observation, MaxTextChars)
		c.measured(field+".observation", fj.Observation)
		c.noSameActor(field+".observation", fj.Observation)
		name := "this session ref"
		if ValidSessionRef(fj.SessionRef) {
			name = fj.SessionRef
		}
		a, ok := f.SessionActivity[fj.SessionRef]
		switch {
		case seen[fj.SessionRef]:
			c.add(field+".session_ref", "repeats %s", name)
			continue
		case !ok:
			c.add(field+".session_ref", "no session_activity result with status ok exists for %s, so it was not followed", name)
			continue
		}
		seen[fj.SessionRef] = true
		if fj.EvidenceID != a.EvidenceID {
			c.add(field+".evidence_id", "must be %s, the latest session_activity result of %s", a.EvidenceID, a.SessionRef)
		}
	}
	for _, a := range f.followed() {
		if !seen[a.SessionRef] {
			c.add("followed", "must have an entry for %s, with the evidence ID %s", a.SessionRef, a.EvidenceID)
		}
	}
}

func (c *checker) sessionsClaim(got SessionsClaim, f Facts) {
	want := f.sessionsClaim()
	c.cites("sessions_started.evidence", got.Evidence, 0)
	if f.Sessions == nil {
		if got.Sessions != 0 || len(got.Evidence) != 0 {
			c.add("sessions_started", "no sessions_started result exists, so it must be sessions 0 with an empty evidence list")
		}
		return
	}
	if got.Sessions != want.Sessions {
		c.add("sessions_started.sessions", "must repeat the sessions_started result %s: %d", f.Sessions.EvidenceID, want.Sessions)
	}
	if !slices.Equal(got.Evidence, want.Evidence) {
		c.add("sessions_started.evidence", "must cite the sessions_started result %s and nothing else", f.Sessions.EvidenceID)
	}
}

func (c *checker) followedClaims(got []FollowedSession, f Facts) {
	if len(got) > maxListedEntries {
		c.add("followed_sessions", "has %d entries; the limit is %d", len(got), maxListedEntries)
		return
	}
	seen := map[string]bool{}
	for i, fs := range got {
		field := fmt.Sprintf("followed_sessions[%d]", i)
		name := "this session ref"
		if ValidSessionRef(fs.SessionRef) {
			name = fs.SessionRef
		}
		c.cites(field+".evidence", fs.Evidence, 1)
		a, ok := f.SessionActivity[fs.SessionRef]
		switch {
		case seen[fs.SessionRef]:
			c.add(field+".session_ref", "repeats %s", name)
			continue
		case !ok:
			c.add(field+".session_ref", "no session_activity result exists for %s", name)
			continue
		}
		seen[fs.SessionRef] = true
		want := followedClaim(a)
		if fs.AccountRef != want.AccountRef || fs.EarlierSessions != want.EarlierSessions || fs.Requests != want.Requests {
			c.add(field, "must repeat the session_activity result %s: account_ref %q, earlier_sessions %d, requests %d",
				a.EvidenceID, want.AccountRef, want.EarlierSessions, want.Requests)
		}
		if !slices.Equal(fs.Evidence, want.Evidence) {
			c.add(field+".evidence", "must cite the session_activity result %s and nothing else", a.EvidenceID)
		}
		c.operationClaims(field, fs.Operations, a)
	}
	for _, a := range f.followed() {
		if !seen[a.SessionRef] {
			c.add("followed_sessions", "must repeat the session_activity result %s for %s", a.EvidenceID, a.SessionRef)
		}
	}
}

func (c *checker) operationClaims(field string, got []OperationClaim, a SessionActivity) {
	want := map[string]OperationClaim{}
	answers := map[string]string{}
	for _, op := range a.Operations {
		answers[op.OperationRef] = op.NewForAccount
	}
	for _, op := range followedClaim(a).Operations {
		want[op.OperationRef] = op
	}
	seen := map[string]bool{}
	for i, op := range got {
		f := fmt.Sprintf("%s.operations[%d]", field, i)
		w, ok := want[op.OperationRef]
		switch {
		case seen[op.OperationRef]:
			c.add(f+".operation_ref", "repeats an operation")
			continue
		case !ok:
			c.add(f+".operation_ref", "is not an operation of the session_activity result %s", a.EvidenceID)
			continue
		}
		seen[op.OperationRef] = true
		if op.Requests != w.Requests || op.Rows != w.Rows || !sameCount(op.DistinctRecords, w.DistinctRecords) {
			c.add(f, "must repeat %s of the session_activity result %s: requests %d, rows %d, distinct_records %s",
				w.OperationRef, a.EvidenceID, w.Requests, w.Rows, countText(w.DistinctRecords))
		}
		if op.NewForAccount != w.NewForAccount {
			c.add(f+".new_for_account", "must be %t for %s, because the session_activity result %s says new_for_account %s",
				w.NewForAccount, w.OperationRef, a.EvidenceID, answers[w.OperationRef])
		}
	}
	for _, op := range followedClaim(a).Operations {
		if !seen[op.OperationRef] {
			c.add(field+".operations", "must list %s of the session_activity result %s", op.OperationRef, a.EvidenceID)
		}
	}
}

func (c *checker) reviewSession(r SignInReport, f Facts) {
	candidates := f.reviewSessions()
	if r.ReviewSession == "" {
		if len(candidates) > 0 {
			c.add("review_session", "must name %s for review", refList("session", "one of the sessions", sessionRefs(candidates)))
		}
		return
	}
	if !ValidSessionRef(r.ReviewSession) {
		c.add("review_session", "must be a session ref such as sess-0123456789abcdef, or empty")
		return
	}
	i := slices.IndexFunc(candidates, func(a SessionActivity) bool { return a.SessionRef == r.ReviewSession })
	if i < 0 {
		c.add("review_session", "must be empty or a followed session that used an operation new for its account and got records back through it")
		return
	}
	if id := candidates[i].EvidenceID; !slices.Contains(r.RecommendedAction.Evidence, id) {
		c.add("recommended_action.evidence", "must cite the session_activity result %s of the session to review", id)
	}
}

func sessionRefs(as []SessionActivity) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.SessionRef
	}
	return out
}

// unknownSummary says why the evidence does not show what the sessions of
// the window did, and how many of them a session_activity result followed.
func (f Facts) unknownSummary() string {
	s, succeeded := f.Sessions, f.Signal.SuccessfulSignIns
	if s == nil {
		if succeeded != nil && *succeeded > 0 {
			return signInsSucceeded(*succeeded) + ", but Nightwatch has no usable session records for the window. " + cannotDetermine(*succeeded)
		}
		return "No usable sessions_started result exists, so the evidence does not show which sessions started during the sign-in surge."
	}
	var reason string
	switch {
	case succeeded != nil && s.Sessions < *succeeded && s.Sessions == 0:
		reason = signInsSucceeded(*succeeded) + ", but no corresponding session records arrived."
	case succeeded != nil && s.Sessions < *succeeded:
		reason = fmt.Sprintf("%s, but only %s arrived.", signInsSucceeded(*succeeded), countWords(s.Sessions, "session record"))
	case s.Coverage != string(CoverageComplete):
		reason = "The session records of the signal window are incomplete."
	case succeeded == nil:
		reason = "Nobody counted the successful sign-ins of the window."
	case slices.ContainsFunc(f.followed(), func(a SessionActivity) bool { return a.Coverage != string(CoverageComplete) }):
		reason = "The records of an examined session are incomplete."
	case f.examined() >= s.Sessions:
		reason = "A followed session is not one that the session list counts, so the list was incomplete when Nightwatch asked."
	}
	switch {
	case s.Sessions == 0:
		return reason
	case f.examined() < s.Sessions:
		return strings.TrimSpace(reason + " " + examinedWords(f.examined(), s.Sessions) +
			", and no examined session used an operation new for its account with records returned.")
	}
	return reason + " No examined session used an operation new for its account with records returned."
}

// SignInShortfall says that fewer session records arrived than sign-ins
// succeeded, such as "3 sign-ins succeeded, but no corresponding session
// records arrived. Nightwatch cannot determine what those users
// accessed.", or "" when the facts show no shortfall.
func SignInShortfall(f Facts) string {
	s, succeeded := f.Sessions, f.Signal.SuccessfulSignIns
	switch {
	case succeeded == nil || *succeeded == 0:
		return ""
	case s == nil:
		return signInsSucceeded(*succeeded) + ", but Nightwatch has no usable session records for the window. " + cannotDetermine(*succeeded)
	case s.Sessions == 0:
		return signInsSucceeded(*succeeded) + ", but no corresponding session records arrived. " + cannotDetermine(*succeeded)
	case s.Sessions < *succeeded:
		return fmt.Sprintf("%s, but only %s arrived. Nightwatch cannot determine what the users without a session record accessed.",
			signInsSucceeded(*succeeded), countWords(s.Sessions, "session record"))
	}
	return ""
}

// signInUnknowns are the unknowns of the rule-based report. When fewer
// sessions arrived than sign-ins succeeded, the first one says so.
func (f Facts) signInUnknowns() []string {
	var out []string
	s := f.Sessions
	if text := SignInShortfall(f); text != "" {
		out = append(out, text)
	}
	out = append(out, "Who started each session, and from where.")
	if s != nil && f.examined() < s.Sessions {
		out = append(out, "What the sessions that were not followed did.")
	}
	if s != nil && s.Coverage != string(CoverageComplete) {
		out = append(out, "Which session records the app had not delivered when Nightwatch asked.")
	}
	return out
}

// cannotDetermine says that Nightwatch cannot tell what the users of n
// successful sign-ins accessed.
func cannotDetermine(n int) string {
	if n == 1 {
		return "Nightwatch cannot determine what that user accessed."
	}
	return "Nightwatch cannot determine what those users accessed."
}

// countWords writes a count and its noun, such as "1 session record" or "2
// session records".
func countWords(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// recordsSentence says what the app returned to the session through its
// operation for review.
func recordsSentence(a SessionActivity) string {
	op, _ := a.ReviewOperation()
	if op.DistinctRecords != nil {
		return fmt.Sprintf("The app returned %d distinct records to it through %s.", *op.DistinctRecords, op.OperationRef)
	}
	return fmt.Sprintf("The app returned %d rows to it through %s; the distinct count is unknown.", op.Rows, op.OperationRef)
}

// observationOf says in one line what a followed session did: the
// operation that was new for its account and what the app returned
// through it, or that it used none.
func observationOf(a SessionActivity) string {
	if op, ok := a.ReviewOperation(); ok {
		if op.DistinctRecords != nil {
			return fmt.Sprintf("Used %s, which no earlier session of its account used, and got %s back through it.",
				op.OperationRef, countWords(*op.DistinctRecords, "distinct record"))
		}
		return fmt.Sprintf("Used %s, which no earlier session of its account used, and got %s back through it; the distinct count is unknown.",
			op.OperationRef, countWords(op.Rows, "row"))
	}
	if i := slices.IndexFunc(a.Operations, func(op SessionOperation) bool { return op.New }); i >= 0 {
		return fmt.Sprintf("Used %s, which no earlier session of its account used, but got no records back through it.", a.Operations[i].OperationRef)
	}
	if i := slices.IndexFunc(a.Operations, func(op SessionOperation) bool { return op.NewForAccount == AnswerUnknown }); i >= 0 {
		return fmt.Sprintf("Made %s; whether %s is new for its account is unknown.", countWords(a.Requests, "request"), a.Operations[i].OperationRef)
	}
	if a.Requests == 0 {
		return "Made no request."
	}
	return fmt.Sprintf("Made %s, only through operations that earlier sessions of its account used.", countWords(a.Requests, "request"))
}
