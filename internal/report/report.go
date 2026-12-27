package report

// Assessment is the overall finding of a report.
type Assessment string

// The assessments. None of them claims confirmed theft.
const (
	AssessmentSuspectedMisuse      Assessment = "suspected_misuse"
	AssessmentAttributed           Assessment = "attributed_to_approved_job"
	AssessmentInsufficientEvidence Assessment = "insufficient_evidence"
	AssessmentNoIssueObserved      Assessment = "no_issue_observed"
)

// HypothesisStatus says how the evidence bears on a hypothesis.
type HypothesisStatus string

// The hypothesis statuses.
const (
	HypothesisSupported    HypothesisStatus = "supported"
	HypothesisContradicted HypothesisStatus = "contradicted"
	HypothesisOpen         HypothesisStatus = "open"
)

// ActionType is the action a report recommends to a human.
type ActionType string

// The recommended actions. Each one is a review by a person; the
// investigator never acts.
const (
	ActionReviewSuspension       ActionType = "review_suspension_and_rotation"
	ActionReviewProviderGuidance ActionType = "review_provider_guidance"
	ActionPreserveAndEscalate    ActionType = "preserve_evidence_and_escalate"
	ActionObserve                ActionType = "observe"
)

// Coverage is how much of a window the scheduler has reported approved jobs
// for.
type Coverage string

// The coverage values of match_jobs.
const (
	CoverageComplete Coverage = "complete"
	CoveragePartial  Coverage = "partial"
	CoverageNone     Coverage = "none"
)

// Source says who wrote a report.
type Source string

// The report sources.
const (
	SourceModel         Source = "model"
	SourceDeterministic Source = "deterministic"
)

// Report is the investigator's report on one case.
type Report struct {
	Assessment        Assessment    `json:"assessment"`
	Summary           string        `json:"summary"`
	Observations      []Observation `json:"observations"`
	Hypotheses        []Hypothesis  `json:"hypotheses"`
	Unknowns          []string      `json:"unknowns"`
	RecommendedAction Action        `json:"recommended_action"`
	Attribution       Attribution   `json:"attribution"`
	Source            Source        `json:"source"`
}

// Observation is one statement of fact with the evidence behind it.
type Observation struct {
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

// Hypothesis is one explanation and what would tell it apart from the
// others.
type Hypothesis struct {
	Text             string           `json:"text"`
	Status           HypothesisStatus `json:"status"`
	Evidence         []string         `json:"evidence"`
	WouldDistinguish string           `json:"would_distinguish"`
}

// Action is the recommendation for a human.
type Action struct {
	Type      ActionType `json:"type"`
	Rationale string     `json:"rationale"`
	Impact    string     `json:"impact"`
	Evidence  []string   `json:"evidence"`
}

// Attribution repeats the match_jobs numbers that the assessment rests on.
type Attribution struct {
	MatchedRequests   int      `json:"matched_requests"`
	UnmatchedRequests int      `json:"unmatched_requests"`
	Coverage          Coverage `json:"coverage"`
}

// Decision is the Guard's triage outcome.
type Decision string

// The triage decisions.
const (
	DecisionObserve              Decision = "observe"
	DecisionEscalate             Decision = "escalate"
	DecisionInsufficientEvidence Decision = "insufficient_evidence"
)

// Triage is the Guard's answer for a moderate signal.
type Triage struct {
	Decision   Decision `json:"decision"`
	Hypothesis string   `json:"hypothesis"`
	Missing    []string `json:"missing"`
	Evidence   []string `json:"evidence"`
}
