package report

import (
	"fmt"
	"slices"
)

// SignInJudgment is what an investigator decides about a sign-in case: the
// assessment, the session to review, one line for each followed session,
// the summary and the unknowns. A model submits it, or the rule-based
// investigator writes it. It holds no count: BuildSignIn takes every count
// from the evidence.
type SignInJudgment struct {
	Assessment Assessment `json:"assessment"`
	// ReviewSession is the session ref that a person should review, or "".
	ReviewSession string `json:"review_session"`
	// Followed has one entry for each session that a session_activity
	// result followed.
	Followed []FollowedJudgment `json:"followed"`
	Summary  string             `json:"summary"`
	Unknowns []string           `json:"unknowns"`
}

// FollowedJudgment is one followed session: its ref, the evidence ID of its
// session_activity result, and one line on what it did.
type FollowedJudgment struct {
	SessionRef  string `json:"session_ref"`
	EvidenceID  string `json:"evidence_id"`
	Observation string `json:"observation"`
}

// BuildSignIn builds the sign-in report from a judgment and the facts of
// its case. The judgment gives the assessment, the session to review, the
// summary and the unknowns. The facts give every count: the sessions that
// started, and each followed session, in evidence order, with its account,
// earlier sessions, requests and operations, and new_for_account from the
// evidence. The action follows from the assessment, and its rationale,
// impact and evidence are fixed. The report keeps a copy of the judgment.
// The investigator and the detector both call it, each with the facts of its
// own evidence, and ValidateSignIn then checks the report against them.
func BuildSignIn(j SignInJudgment, f Facts, source Source) SignInReport {
	j.Followed = slices.Clone(nonNilList(j.Followed))
	j.Unknowns = slices.Clone(nonNilList(j.Unknowns))
	r := SignInReport{
		Assessment:        j.Assessment,
		Summary:           j.Summary,
		SessionsStarted:   f.sessionsClaim(),
		FollowedSessions:  []FollowedSession{},
		ReviewSession:     j.ReviewSession,
		Unknowns:          slices.Clone(j.Unknowns),
		RecommendedAction: signInAction(j, f),
		Source:            source,
		Judgment:          &j,
	}
	for _, a := range f.followed() {
		r.FollowedSessions = append(r.FollowedSessions, followedClaim(a))
	}
	return r
}

// signInAction is the action that the assessment calls for. A review of a
// session cites the session_activity result of that session; any other
// action cites the signal, the session list and every followed session.
func signInAction(j SignInJudgment, f Facts) Action {
	evidence := cites(f.Signal.EvidenceID)
	if f.Sessions != nil {
		evidence = append(evidence, f.Sessions.EvidenceID)
	}
	for _, a := range f.followed() {
		evidence = append(evidence, a.EvidenceID)
	}
	evidence = evidence[:min(len(evidence), MaxCitations)]
	switch j.Assessment {
	case AssessmentPossibleTakeover:
		if a, ok := f.SessionActivity[j.ReviewSession]; ok {
			evidence = []string{a.EvidenceID}
		}
		return Action{
			Type:      ActionReviewSessionInvalidation,
			Rationale: "The session used an operation new for its account, and the app returned records to it.",
			Impact:    "Ending the session signs its holder out. Without a password reset, the holder can sign in again with the same password.",
			Evidence:  evidence,
		}
	case AssessmentNoUnusualSessions:
		return Action{
			Type:      ActionReviewSignIns,
			Rationale: "The failed sign-ins surged, and no followed session shows an operation new for its account with records.",
			Impact:    "A review changes nothing in the app until a person acts.",
			Evidence:  evidence,
		}
	}
	return Action{
		Type:      ActionReviewSignIns,
		Rationale: "The failed sign-ins surged, and the evidence does not show what the sessions did.",
		Impact:    "A review changes nothing in the app until a person acts.",
		Evidence:  evidence,
	}
}

// RuleSignInJudgment is the judgment of the rule-based investigator, in
// fixed templates: the first assessment that the facts permit, the first
// session in evidence order that the rules call for review, and a fixed
// line for each followed session. With f.Signal, BuildSignIn of it passes
// ValidateSignIn.
func RuleSignInJudgment(f Facts) SignInJudgment {
	allowed, _, _ := signInAssessments(f)
	j := SignInJudgment{Assessment: allowed[0], Followed: []FollowedJudgment{}, Unknowns: f.signInUnknowns()}
	for _, a := range f.followed() {
		j.Followed = append(j.Followed, FollowedJudgment{SessionRef: a.SessionRef, EvidenceID: a.EvidenceID, Observation: observationOf(a)})
	}
	switch j.Assessment {
	case AssessmentPossibleTakeover:
		a := f.reviewSessions()[0]
		j.ReviewSession = a.SessionRef
		j.Summary = fmt.Sprintf("Session %s started during the sign-in surge and used an operation that no earlier session of its account used. %s",
			a.SessionRef, recordsSentence(a))
	case AssessmentNoUnusualSessions:
		j.Summary = "Every session that started in the signal window was followed, and none used an operation that no earlier session " +
			"of its account used and got records back through it."
		if f.Sessions.Sessions == 0 {
			j.Summary = "No session started in the signal window."
		}
	default:
		j.Summary = f.unknownSummary()
	}
	return j
}

// DeterministicSignIn builds the rule-based sign-in report: BuildSignIn of
// RuleSignInJudgment, with the source deterministic.
func DeterministicSignIn(f Facts) SignInReport {
	return BuildSignIn(RuleSignInJudgment(f), f, SourceDeterministic)
}

func nonNilList[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
