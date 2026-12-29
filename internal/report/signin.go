package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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

// SignInLimit is Watchman's fixed statement about every sign-in report. No
// model writes it, and no report text may claim the opposite.
const SignInLimit = "Nightwatch links a session to its requests only through the app's session records. " +
	"It cannot establish that the failed sign-ins and a successful sign-in came from the same actor."

// MaxFollowedSessions is how many sessions one sign-in job may follow with
// session_activity.
const MaxFollowedSessions = 4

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
// NewForAccount says that no earlier session of the account used it.
type OperationClaim struct {
	OperationRef    string `json:"operation_ref"`
	Requests        int    `json:"requests"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
	NewForAccount   bool   `json:"new_for_account"`
}

// SessionsStarted is a sessions_started result. Sessions counts every
// session that started in the signal window, and Entries lists the first
// of them.
type SessionsStarted struct {
	EvidenceID string
	Sessions   int
	Entries    []StartedSession
}

// StartedSession is one listed session of sessions_started.
type StartedSession struct {
	SessionRef      string
	AccountRef      string
	StartedAt       time.Time
	EarlierSessions int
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
	// EarlierComplete reports that the result lists every operation of the
	// earlier sessions, so an operation outside the list is new.
	EarlierComplete bool
}

// SessionOperation is one operation of a session. New is set only when the
// result shows that no earlier session of the account used it.
type SessionOperation struct {
	OperationRef    string
	Requests        int
	Success         int
	Denied          int
	Invalid         int
	Other           int
	Rows            int
	DistinctRecords *int
	New             bool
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

func parseSessionsStarted(it EvidenceItem) (*SessionsStarted, bool) {
	var d struct {
		Sessions int `json:"sessions"`
		Listed   int `json:"listed"`
		Entries  []struct {
			SessionRef      string    `json:"session_ref"`
			AccountRef      string    `json:"account_ref"`
			StartedAt       time.Time `json:"started_at"`
			EarlierSessions int       `json:"earlier_sessions"`
		} `json:"entries"`
	}
	if json.Unmarshal(it.Data, &d) != nil || d.Listed != len(d.Entries) || d.Listed > maxListedEntries || d.Sessions < d.Listed {
		return nil, false
	}
	s := &SessionsStarted{EvidenceID: it.EvidenceID, Sessions: d.Sessions, Entries: make([]StartedSession, 0, len(d.Entries))}
	for _, e := range d.Entries {
		if !ValidSessionRef(e.SessionRef) || e.EarlierSessions < 0 {
			return nil, false
		}
		s.Entries = append(s.Entries, StartedSession{SessionRef: e.SessionRef, AccountRef: accountRefOrEmpty(e.AccountRef),
			StartedAt: e.StartedAt, EarlierSessions: e.EarlierSessions})
	}
	return s, true
}

func parseSessionActivity(it EvidenceItem) (SessionActivity, bool) {
	var d struct {
		SessionRef string `json:"session_ref"`
		AccountRef string `json:"account_ref"`
		Requests   int    `json:"requests"`
		Operations []struct {
			OperationRef    string `json:"operation_ref"`
			Requests        int    `json:"requests"`
			Success         int    `json:"success"`
			Denied          int    `json:"denied"`
			Invalid         int    `json:"invalid"`
			Other           int    `json:"other"`
			Rows            int    `json:"rows"`
			DistinctRecords *int   `json:"distinct_records"`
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
		EarlierOperations: []string{}, EarlierCounts: []int{},
		EarlierComplete: !it.Truncated || len(d.EarlierOperations) < maxListedEntries}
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
		switch {
		case !operationRefPattern.MatchString(o.OperationRef) || seen[o.OperationRef]:
			return SessionActivity{}, false
		case o.Requests < 0 || o.Success < 0 || o.Denied < 0 || o.Invalid < 0 || o.Other < 0 || o.Rows < 0:
			return SessionActivity{}, false
		case o.Success+o.Denied+o.Invalid+o.Other != o.Requests:
			return SessionActivity{}, false
		case o.DistinctRecords != nil && (*o.DistinctRecords < 0 || *o.DistinctRecords > o.Rows):
			return SessionActivity{}, false
		}
		seen[o.OperationRef] = true
		listed += o.Requests
		a.Operations = append(a.Operations, SessionOperation{OperationRef: o.OperationRef, Requests: o.Requests,
			Success: o.Success, Denied: o.Denied, Invalid: o.Invalid, Other: o.Other, Rows: o.Rows,
			DistinctRecords: o.DistinctRecords,
			New:             a.EarlierComplete && !slices.Contains(a.EarlierOperations, o.OperationRef)})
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
	if s := f.Sessions; s != nil {
		out = append(out, s.Sessions, len(s.Entries))
		for _, e := range s.Entries {
			out = append(out, e.EarlierSessions)
		}
	}
	if len(f.SessionActivity) > 0 {
		out = append(out, len(f.SessionActivity))
	}
	for _, a := range f.SessionActivity {
		out = append(out, a.Requests, a.EarlierSessions, len(a.Operations))
		out = append(out, a.EarlierCounts...)
		for _, op := range a.Operations {
			out = append(out, op.Requests, op.Success, op.Denied, op.Invalid, op.Other, op.Rows)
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
// action that they call for, and the reason in words.
func signInAssessments(f Facts) ([]Assessment, ActionType, string) {
	switch {
	case len(f.reviewSessions()) > 0:
		return []Assessment{AssessmentPossibleTakeover}, ActionReviewSessionInvalidation,
			"a followed session used an operation that no earlier session of its account used, and got records back through it"
	case f.Sessions == nil:
		return []Assessment{AssessmentSessionsUnknown}, ActionReviewSignIns, "no sessions_started result exists"
	case f.Sessions.Sessions > 0 && len(f.SessionActivity) == 0:
		return []Assessment{AssessmentSessionsUnknown}, ActionReviewSignIns, "sessions started, but no session_activity result exists"
	}
	return []Assessment{AssessmentNoUnusualSessions, AssessmentSessionsUnknown}, ActionReviewSignIns,
		"no followed session used an operation new for its account and got records back through it"
}

// actorWords are the nouns after "same" that would claim who sent the
// failed sign-ins. Watchman's fixed statement covers that question, so no
// report text may raise it.
var actorWords = []string{"actor", "actors", "attacker", "attackers", "person", "people", "user", "users", "party", "operator", "client"}

// noSameActor checks that a text does not speak about the same actor.
func (c *checker) noSameActor(field, s string) {
	ws := wordsOf(s)
	for i := 0; i+1 < len(ws); i++ {
		if ws[i].lower == "same" && slices.Contains(actorWords, ws[i+1].lower) {
			c.add(field, "must not say whether the failed sign-ins and a session came from the same %s: the evidence cannot tell, and Watchman states that itself", ws[i+1].lower)
			return
		}
	}
}

// ValidateSignIn checks a sign-in report against the facts of its case and
// returns every problem it finds. A valid report returns nil.
//
// The report must repeat the sessions_started result and every
// session_activity result exactly, and each claim cites only the result it
// repeats. An operation is new for its account only when the result lists
// every operation of the account's earlier sessions and none of them is
// that operation. A followed session that used a new operation and got
// records back through it makes the assessment possible_account_takeover,
// and the report must name such a session for review. Every number in the
// free text must be one that the facts or the signal state, and no text may
// speak about the same actor.
func ValidateSignIn(r SignInReport, f Facts) []Problem {
	c := newChecker(f)
	c.numbers = true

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
	c.reviewSession(r, f)
	return c.problems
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
			reason := "no earlier session of the account used it"
			switch {
			case !w.NewForAccount && !a.EarlierComplete:
				reason = "the result does not list every operation of the earlier sessions, so no operation is known to be new"
			case !w.NewForAccount:
				reason = "an earlier session of the account used it"
			}
			c.add(f+".new_for_account", "must be %t for %s, because %s", w.NewForAccount, w.OperationRef, reason)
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

// DeterministicSignIn builds a sign-in report from the facts alone, with
// fixed templates. With f.Signal, it passes ValidateSignIn. It names the
// first session in evidence order that the rules call for review.
func DeterministicSignIn(f Facts) SignInReport {
	allowed, action, _ := signInAssessments(f)
	r := SignInReport{
		Assessment:       allowed[0],
		SessionsStarted:  f.sessionsClaim(),
		FollowedSessions: []FollowedSession{},
		Unknowns: []string{
			"Who started each session, and from where.",
			"What the sessions that were not followed did.",
		},
		Source: SourceDeterministic,
	}
	for _, a := range f.followed() {
		r.FollowedSessions = append(r.FollowedSessions, followedClaim(a))
	}
	evidence := cites(f.Signal.EvidenceID)
	if f.Sessions != nil {
		evidence = append(evidence, f.Sessions.EvidenceID)
	}
	switch r.Assessment {
	case AssessmentPossibleTakeover:
		a := f.reviewSessions()[0]
		r.ReviewSession = a.SessionRef
		r.Summary = fmt.Sprintf("Session %s started during the sign-in surge and used an operation that no earlier session of its account used. %s",
			a.SessionRef, recordsSentence(a))
		r.RecommendedAction = Action{
			Type:      action,
			Rationale: "The session used an operation new for its account, and the app returned records to it.",
			Impact:    "Invalidating the session signs its holder out. The account owner must sign in again.",
			Evidence:  []string{a.EvidenceID},
		}
		return r
	case AssessmentNoUnusualSessions:
		r.Summary = "No followed session used an operation that no earlier session of its account used and got records back through it."
		if f.Sessions.Sessions == 0 {
			r.Summary = "No session started in the signal window."
		}
	default:
		r.Summary = "The evidence does not show what the sessions that started during the sign-in surge did."
	}
	for _, a := range f.followed() {
		evidence = append(evidence, a.EvidenceID)
	}
	rationale := "The failed sign-ins surged, and no followed session shows an operation new for its account with records."
	if r.Assessment == AssessmentSessionsUnknown {
		rationale = "The failed sign-ins surged, and the evidence does not show what the sessions did."
	}
	r.RecommendedAction = Action{
		Type:      action,
		Rationale: rationale,
		Impact:    "A review changes nothing in the app until a person acts.",
		Evidence:  evidence[:min(len(evidence), MaxCitations)],
	}
	return r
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
