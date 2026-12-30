package replay

import "time"

// The JSON names of the public types are the names that the detector's views
// use, so the page scripts can read a public frame as they read a view.
// Where a script reads a field that a public type leaves out, the site's
// copy of the frame holds a fixed empty value or a link built from the
// case ID. See site_frames.go.

// Live is one public frame of the live view, GET /live.json.
type Live struct {
	Configured  bool      `json:"configured"`
	Setup       string    `json:"setup,omitempty"`
	Name        string    `json:"name"`
	Operation   string    `json:"operation"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedText string    `json:"updated_text"`
	FeedState   *Feed     `json:"feed_state"`
	Window      *Window   `json:"window"`
	Closed      *Window   `json:"closed"`
	Case        *LiveCase `json:"case"`
	Refused     *Refused  `json:"refused"`
}

// Feed is the state of the paired feed.
type Feed struct {
	State      string `json:"state"`
	StateLabel string `json:"state_label"`
	Verified   bool   `json:"verified"`
	Gap        *Gap   `json:"gap"`
	Text       string `json:"text"`
}

// Gap is a period in which the feed may have lost lines. End is nil while
// the gap is open, and Lost is nil when the count is unknown.
type Gap struct {
	Start time.Time  `json:"start"`
	End   *time.Time `json:"end"`
	Lost  *int64     `json:"lost"`
}

// Window is one baseline window with the same window of each earlier
// period.
type Window struct {
	State         string     `json:"state"`
	Start         time.Time  `json:"start"`
	End           time.Time  `json:"end"`
	Requests      int64      `json:"requests"`
	Successful    int64      `json:"successful"`
	SignIn        bool       `json:"sign_in,omitempty"`
	Failed        int64      `json:"failed,omitempty"`
	EvaluatesAt   *time.Time `json:"evaluates_at,omitempty"`
	Bars          []Bar      `json:"bars"`
	Baseline      *Baseline  `json:"baseline"`
	Label         string     `json:"label"`
	SuccessText   string     `json:"success_text"`
	EvaluatesText string     `json:"evaluates_text,omitempty"`
}

// Bar is one window of a Window. PeriodsBack is 0 for the window itself.
type Bar struct {
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	PeriodsBack int       `json:"periods_back"`
	Observed    bool      `json:"observed"`
	Partial     bool      `json:"partly_observed"`
	Ordinary    bool      `json:"ordinary"`
	Requests    int64     `json:"requests"`
	Successful  int64     `json:"successful"`
	Failed      int64     `json:"failed,omitempty"`
	Label       string    `json:"label"`
}

// Baseline is the surge baseline of one window. Usual is nil while it
// learns. Impaired is a fixed sentence when the last evaluated window was
// impaired, and else empty.
type Baseline struct {
	State     string `json:"state"`
	Ordinary  int64  `json:"ordinary_priors"`
	Needed    int    `json:"needed_priors"`
	Priors    int    `json:"prior_windows"`
	Usual     *int64 `json:"usual"`
	Threshold int64  `json:"surge_threshold"`
	Impaired  string `json:"impaired,omitempty"`
	Text      string `json:"text"`
	UsualText string `json:"usual_text"`
}

// Refused counts the requests of one window that got no 2xx answer.
type Refused struct {
	Window   string    `json:"window"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Requests int64     `json:"requests"`
	Statuses []Status  `json:"statuses"`
	Text     string    `json:"text"`
}

// Status counts the requests that got one HTTP status.
type Status struct {
	Status   int   `json:"status"`
	Requests int64 `json:"requests"`
}

// LiveCase is the case of the live view. Name and Operation head the view
// while it shows a case of failed sign-ins. It holds no link: the site
// builds the link of the case from its ID.
type LiveCase struct {
	CaseID        string           `json:"case_id"`
	Title         string           `json:"title"`
	State         string           `json:"state"`
	StatusLabel   string           `json:"status_label"`
	OpenedAt      time.Time        `json:"opened_at"`
	Observed      int              `json:"observed"`
	Usual         *int             `json:"usual"`
	CountText     string           `json:"count_text"`
	Window        *Window          `json:"window"`
	Page          LivePage         `json:"page"`
	Investigator  LiveInvestigator `json:"investigator"`
	Check         *LiveCheck       `json:"check"`
	Unexplained   *int             `json:"unexplained"`
	Steps         []Step           `json:"steps"`
	Investigation *Investigation   `json:"investigation"`
	Containment   *Containment     `json:"containment"`
	Name          string           `json:"name,omitempty"`
	Operation     string           `json:"operation,omitempty"`
}

// LivePage is the first page of the case.
type LivePage struct {
	State    string     `json:"state"`
	Deadline *time.Time `json:"deadline,omitempty"`
	Text     string     `json:"text"`
}

// LiveInvestigator is the job of the case and its evidence calls.
type LiveInvestigator struct {
	State         string     `json:"state"`
	Since         *time.Time `json:"since,omitempty"`
	Verification  string     `json:"verification,omitempty"`
	Text          string     `json:"text"`
	Queries       []Query    `json:"queries"`
	QueriesFrom   string     `json:"queries_from,omitempty"`
	EvidenceAt    *time.Time `json:"evidence_at,omitempty"`
	EvidenceError string     `json:"evidence_error,omitempty"`
}

// Query is one evidence call, without its arguments or data.
type Query struct {
	At         time.Time `json:"at"`
	Tool       string    `json:"tool"`
	Label      string    `json:"label"`
	Status     string    `json:"status"`
	EvidenceID string    `json:"evidence_id"`
}

// LiveCheck is the detector's own scheduler check of the case.
type LiveCheck struct {
	Stage        string    `json:"stage"`
	CheckedAt    time.Time `json:"checked_at"`
	Answered     bool      `json:"answered"`
	EvidenceID   string    `json:"evidence_id,omitempty"`
	Coverage     string    `json:"coverage,omitempty"`
	Requests     int       `json:"requests"`
	Matched      int       `json:"matched"`
	Unexplained  int       `json:"unexplained"`
	Unchecked    int       `json:"unchecked"`
	Text         string    `json:"text"`
	NotConnected bool      `json:"not_connected,omitempty"`
}

// Step is one step of a case on the live view, from detection to
// resolution.
type Step struct {
	Name  string     `json:"name"`
	State string     `json:"state"`
	Tone  string     `json:"tone"`
	Label string     `json:"label"`
	At    *time.Time `json:"at,omitempty"`
	Until *time.Time `json:"until,omitempty"`
	Text  string     `json:"text"`
	Short string     `json:"short"`
}

// Investigation is the investigator's work on one case: its states, its
// evidence calls by turn, the detector's checked counts, and the structured
// choices of a shown report. It holds no text of the investigator.
type Investigation struct {
	State       string             `json:"state"`
	StatusLabel string             `json:"status_label"`
	StatusTone  string             `json:"status_tone"`
	Question    string             `json:"question"`
	Detector    string             `json:"detector"`
	Head        Head               `json:"head"`
	Hold        Hold               `json:"hold"`
	Rule        *Rule              `json:"rule"`
	Runner      string             `json:"runner"`
	RunnerText  string             `json:"runner_text"`
	Source      string             `json:"source,omitempty"`
	SourceText  string             `json:"source_text,omitempty"`
	Batches     []Batch            `json:"batches"`
	Calls       int                `json:"calls"`
	Chosen      int                `json:"chosen"`
	Pending     string             `json:"pending,omitempty"`
	PendingIcon string             `json:"pending_icon,omitempty"`
	Awaiting    string             `json:"awaiting,omitempty"`
	Topics      []Topic            `json:"topics"`
	Findings    bool               `json:"findings"`
	Pattern     *Pattern           `json:"pattern,omitempty"`
	Sessions    *Sessions          `json:"sessions,omitempty"`
	Tree        *Tree              `json:"tree,omitempty"`
	Notes       []Note             `json:"notes"`
	Page        *InvestigationPage `json:"page"`
	Handoff     *Handoff           `json:"handoff"`
}

// Head is the count that opened the case, and its usual count.
type Head struct {
	Observed  int    `json:"observed"`
	Text      string `json:"text"`
	Usual     *int   `json:"usual"`
	UsualText string `json:"usual_text"`
}

// Hold is the triage hold of the case's first page.
type Hold struct {
	State string     `json:"state"`
	Label string     `json:"label"`
	Until *time.Time `json:"until,omitempty"`
	At    *time.Time `json:"at,omitempty"`
	Text  string     `json:"text"`
}

// Rule is what the detector's fixed rule does with the held page.
type Rule struct {
	State string     `json:"state"`
	Text  string     `json:"text"`
	Until *time.Time `json:"until,omitempty"`
}

// Batch is the evidence calls of one model turn, of the fixed rule, or of
// calls without a checked origin that arrived together. Earlier marks a
// batch of an earlier attempt.
type Batch struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Turn    int       `json:"turn,omitempty"`
	Heading string    `json:"heading"`
	Earlier bool      `json:"earlier,omitempty"`
	Calls   []Call    `json:"calls"`
}

// Call is one finished evidence call: its tool, its fixed question, its
// result and its origin.
type Call struct {
	Tool       string    `json:"tool"`
	Label      string    `json:"label"`
	Question   string    `json:"question"`
	Result     string    `json:"result"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	At         time.Time `json:"at"`
	Origin     string    `json:"origin"`
	Turn       int       `json:"turn"`
	Need       string    `json:"need"`
	Initiator  string    `json:"initiator"`
}

// Topic is one finding by topic.
type Topic struct {
	ID      string `json:"id"`
	Topic   string `json:"topic"`
	Verdict string `json:"verdict"`
	Tone    string `json:"tone"`
}

// Note is one limit of the evidence.
type Note struct {
	Tone string `json:"tone"`
	Text string `json:"text"`
}

// Pattern is the checked response pattern of a case: offsets in seconds
// and counts. Credential is the vendor's display name.
type Pattern struct {
	EvidenceID      string        `json:"evidence_id"`
	IntervalSeconds int           `json:"interval_seconds"`
	BucketSeconds   int           `json:"bucket_seconds"`
	RegularRows     *int          `json:"regular_rows"`
	NewRows         *int          `json:"new_rows"`
	EarlierRegular  []int         `json:"earlier_regular"`
	CurrentRegular  []int         `json:"current_regular"`
	NewPerSecond    [][2]int      `json:"new_per_second"`
	Counts          PatternCounts `json:"counts"`
	Text            string        `json:"text"`
	Partial         bool          `json:"partial"`
	Verified        bool          `json:"verified"`
	PartialText     string        `json:"partial_text,omitempty"`
	WindowStart     time.Time     `json:"window_start"`
	Credential      string        `json:"credential,omitempty"`
}

// PatternCounts are the checked counts of a pattern.
type PatternCounts struct {
	Responses               int   `json:"responses"`
	EarlierResponses        int   `json:"earlier_responses"`
	RegularEarlier          int   `json:"regular_earlier"`
	RegularCurrent          int   `json:"regular_current"`
	NewResponses            int   `json:"new_responses"`
	NewFirstOffset          *int  `json:"new_first_offset"`
	NewLastOffset           *int  `json:"new_last_offset"`
	NewSpanSeconds          int   `json:"new_span_seconds"`
	RegularInNewSpan        *int  `json:"regular_in_new_span"`
	RegularInNewSpanOffsets []int `json:"regular_in_new_span_offsets"`
}

// InvestigationPage is the case's first page as the investigation shows
// it.
type InvestigationPage struct {
	State string     `json:"state"`
	Text  string     `json:"text"`
	Tone  string     `json:"tone"`
	At    *time.Time `json:"at,omitempty"`
}

// Handoff is the outcome of a shown report: the checked assessment and
// recommended action, and the detector's own counts. Hypotheses hold only
// their statuses and evidence IDs, never their text.
type Handoff struct {
	State           string       `json:"state"`
	Title           string       `json:"title"`
	Assessment      string       `json:"assessment"`
	AssessmentLabel string       `json:"assessment_label"`
	Tone            string       `json:"tone"`
	Counts          []Count      `json:"counts"`
	Sentence        string       `json:"sentence,omitempty"`
	Limit           string       `json:"limit,omitempty"`
	Action          string       `json:"action,omitempty"`
	ActionLabel     string       `json:"action_label,omitempty"`
	Checked         string       `json:"checked"`
	CheckedTone     string       `json:"checked_tone"`
	Hypotheses      []Hypothesis `json:"hypotheses"`
	Differs         string       `json:"differs,omitempty"`
}

// Count is one count of a handoff.
type Count struct {
	ID    string `json:"id"`
	Value int    `json:"value"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
}

// Hypothesis is the status of one explanation of a shown report and the
// evidence IDs that it cites. It holds no text: the explanation is the
// investigator's words.
type Hypothesis struct {
	Status      string   `json:"status"`
	StatusLabel string   `json:"status_label"`
	Tone        string   `json:"tone"`
	Evidence    []string `json:"evidence"`
}

// Sessions is the choice of a sign-in investigation: every session that
// started in the case window, in start order, and the follow-up calls by
// model turn. Its texts come from the templates, with the counts.
type Sessions struct {
	EvidenceID   string     `json:"evidence_id"`
	At           time.Time  `json:"at"`
	Started      int        `json:"started"`
	StartedText  string     `json:"started_text"`
	LimitText    string     `json:"limit_text"`
	Marks        []Mark     `json:"marks"`
	Steps        []FollowUp `json:"steps"`
	WhenListed   string     `json:"when_listed,omitempty"`
	Unlisted     int        `json:"unlisted"`
	UnlistedText string     `json:"unlisted_text,omitempty"`
	Chosen       string     `json:"chosen,omitempty"`
	By           string     `json:"by,omitempty"`
	Via          string     `json:"via,omitempty"`
}

// Mark is one session that started in the case window. SessionRef and
// AccountRef are replay-local names, such as "Session 3" and "Account 1".
// Requests and Flagged are the session's requests when the investigator
// listed it and the list's answer then, yes, no or unknown, to whether it
// had used an operation new for its account. Both may be empty.
type Mark struct {
	Position   int    `json:"position"`
	SessionRef string `json:"session_ref"`
	AccountRef string `json:"account_ref"`
	Earlier    int    `json:"earlier_sessions"`
	Requests   *int   `json:"requests,omitempty"`
	Flagged    string `json:"flagged,omitempty"`
	Followed   bool   `json:"followed"`
	New        bool   `json:"new"`
	Label      string `json:"label"`
}

// FollowUp is the follow-up calls of one model turn.
type FollowUp struct {
	Turn     int       `json:"turn,omitempty"`
	At       time.Time `json:"at"`
	Heading  string    `json:"heading"`
	Branches []Branch  `json:"branches"`
}

// Branch is one follow-up call: the session that it followed and what the
// session did. Text names only allowlisted operations.
type Branch struct {
	Position   int    `json:"position"`
	SessionRef string `json:"session_ref"`
	Account    string `json:"account"`
	Earlier    string `json:"earlier"`
	Text       string `json:"text"`
	New        bool   `json:"new"`
	Chosen     bool   `json:"chosen"`
	Result     string `json:"result"`
	EvidenceID string `json:"evidence_id,omitempty"`
}

// Tree is what a shown sign-in report found: the followed sessions, with
// the session to review first.
type Tree struct {
	Title    string       `json:"title"`
	Branches []TreeBranch `json:"branches"`
}

// TreeBranch is one followed session. Did lists the operations that were
// not new for its account, and New those that were.
type TreeBranch struct {
	SessionRef string         `json:"session_ref"`
	Account    string         `json:"account"`
	Earlier    string         `json:"earlier"`
	Position   int            `json:"position,omitempty"`
	Review     bool           `json:"review"`
	Did        []string       `json:"did"`
	New        []NewOperation `json:"new"`
	Evidence   []string       `json:"evidence"`
}

// NewOperation is an operation that was new for an account, with its
// beats: first observed, what the app returned and the detector's check.
type NewOperation struct {
	Operation string `json:"operation"`
	Beats     []Beat `json:"beats"`
}

// Beat is one beat of a new operation.
type Beat struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Containment is the containment card of a case. The replay is read-only,
// so CanApprove and CanCancel are always false. SessionRef and AccountRef
// are replay-local names, and Operation is allowlisted. Reversal is the
// fixed text of the action's kind.
type Containment struct {
	State        string            `json:"state"`
	Action       string            `json:"action"`
	ActionText   string            `json:"action_text"`
	Title        string            `json:"title"`
	SessionRef   string            `json:"session_ref,omitempty"`
	AccountRef   string            `json:"account_ref,omitempty"`
	Operation    string            `json:"operation,omitempty"`
	Application  string            `json:"application"`
	Affects      string            `json:"affects"`
	OthersLabel  string            `json:"others_label"`
	OtherKeys    string            `json:"other_keys"`
	Reversal     string            `json:"reversal"`
	ApproveText  string            `json:"approve_text"`
	Note         string            `json:"note"`
	ProposedBy   string            `json:"proposed_by"`
	ProposedText string            `json:"proposed_text"`
	ApprovedAt   *time.Time        `json:"approved_at"`
	ExpiresAt    *time.Time        `json:"expires_at"`
	ExecutedAt   *time.Time        `json:"executed_at"`
	AppStatus    *int              `json:"app_status"`
	Result       string            `json:"result"`
	StatusText   string            `json:"status_text"`
	CanApprove   bool              `json:"can_approve"`
	CanCancel    bool              `json:"can_cancel"`
	Effect       ContainmentEffect `json:"effect"`
	Steps        []ContainmentStep `json:"steps"`
}

// ContainmentEffect is the detector's own count of the feed after an action.
type ContainmentEffect struct {
	State          string     `json:"state"`
	Refused        int64      `json:"refused"`
	SucceededAfter int64      `json:"succeeded_after"`
	OthersOK       int64      `json:"others_ok"`
	Since          *time.Time `json:"since"`
	Text           string     `json:"text"`
	At             *time.Time `json:"at,omitempty"`
	// SignInsRefused and SignInsSucceeded are the sign-ins of a reset
	// account, within Refused and SucceededAfter. Every other action has
	// none.
	SignInsRefused   int64 `json:"sign_ins_refused,omitempty"`
	SignInsSucceeded int64 `json:"sign_ins_succeeded,omitempty"`
}

// ContainmentStep is one step of an approved action.
type ContainmentStep struct {
	Name  string     `json:"name"`
	State string     `json:"state"`
	Icon  string     `json:"icon"`
	Label string     `json:"label"`
	Text  string     `json:"text"`
	At    *time.Time `json:"at,omitempty"`
}

// CaseLive is one public frame of a case page, GET /cases/{id}/live.json.
// It holds none of the detector's words about the case: no note on the
// counts, no next step, no rationale, no impact, no gaps, no unknowns and
// no timeline.
type CaseLive struct {
	CaseID          string         `json:"case_id"`
	State           string         `json:"state"`
	StateLabel      string         `json:"state_label"`
	StateTone       string         `json:"state_tone"`
	StateIcon       string         `json:"state_icon"`
	Acknowledged    *OperatorStep  `json:"acknowledged"`
	Resolved        *OperatorStep  `json:"resolved"`
	Counts          []LeadCount    `json:"counts"`
	CountSource     string         `json:"count_source"`
	CountEvidenceID string         `json:"count_evidence_id"`
	Page            CasePageState  `json:"page"`
	Check           CaseCheck      `json:"check"`
	HasReport       bool           `json:"has_report"`
	EvidenceError   string         `json:"evidence_error"`
	Evidence        []EvidenceRow  `json:"evidence"`
	UpdatedAt       time.Time      `json:"updated_at"`
	Investigation   *Investigation `json:"investigation"`
	Containment     *Containment   `json:"containment"`
}

// OperatorStep is an acknowledgement or a resolution. By and Reason are
// fixed words: the operator's name and reason stay private.
type OperatorStep struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
}

// LeadCount is one large number at the top of a case page.
type LeadCount struct {
	ID    string `json:"id"`
	Value string `json:"value"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
}

// CasePageState is the state of the case's first page.
type CasePageState struct {
	State string `json:"state"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
	Hold  string `json:"hold"`
}

// CaseCheck is the detector's check of a case as the case page shows it.
type CaseCheck struct {
	Verification string      `json:"verification"`
	Rules        []string    `json:"rules"`
	RuleNote     string      `json:"rule_note"`
	Notes        []CheckNote `json:"notes"`
}

// CheckNote is one warning under the check.
type CheckNote struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}

// EvidenceRow is one evidence row of a case page, without its error code
// and its projections, which hold the evidence data.
type EvidenceRow struct {
	EvidenceID string `json:"evidence_id"`
	Label      string `json:"label"`
	Tool       string `json:"tool"`
	Collected  string `json:"collected"`
	Status     string `json:"status"`
	Coverage   string `json:"coverage"`
	Truncated  bool   `json:"truncated"`
}

// Case is the public case view, from GET /v1/incidents/{id}: what a public
// case page shows that its frames do not.
type Case struct {
	CaseID           string          `json:"case_id"`
	Title            string          `json:"title"`
	Kind             string          `json:"kind"`
	State            string          `json:"state"`
	StatusLabel      string          `json:"status_label"`
	Severity         string          `json:"severity"`
	Signal           string          `json:"signal"`
	Operation        string          `json:"operation,omitempty"`
	Credential       string          `json:"credential"`
	Application      string          `json:"application"`
	FirstSeen        time.Time       `json:"first_seen"`
	LastSeen         time.Time       `json:"last_seen"`
	OpenedAt         time.Time       `json:"opened_at"`
	Assessment       string          `json:"assessment"`
	Confidence       string          `json:"confidence"`
	Techniques       []Technique     `json:"techniques"`
	Verification     string          `json:"verification"`
	Acknowledged     *OperatorStep   `json:"acknowledged"`
	Resolved         *OperatorStep   `json:"resolved"`
	Report           *Report         `json:"report"`
	JobSourceMissing bool            `json:"job_source_missing,omitempty"`
	Triage           *Triage         `json:"triage"`
	Evidence         []Evidence      `json:"evidence"`
	EvidenceError    string          `json:"evidence_error"`
	PageHold         *PageHold       `json:"page_hold"`
	RuleComparison   *RuleComparison `json:"rule_comparison"`
	Baseline         *CaseBaseline   `json:"baseline"`
	Containment      *Containment    `json:"containment"`
	Deliveries       []Delivery      `json:"deliveries"`
	SignIn           *SignIn         `json:"sign_in,omitempty"`
}

// SignIn is the structured part of a sign-in report: the session list that
// the investigator chose from, the sessions that it followed with what
// each did, and the session to review. Sessions and accounts show by their
// replay-local names, and an operation only when the route list holds it.
// The JSON names are those of the detector's view, and List has the names of
// the list's strict projection, so the renderer can read a public case
// back into the detector's view and convert it again.
type SignIn struct {
	SessionsStarted  int               `json:"sessions_started"`
	SessionsEvidence []string          `json:"sessions_evidence"`
	List             *SessionList      `json:"session_list,omitempty"`
	Followed         []FollowedSession `json:"followed_sessions"`
	ReviewSession    string            `json:"review_session"`
	Limit            string            `json:"limit"`
}

// SessionList is the sessions_started result that a sign-in report cites.
// Sessions counts the sessions of the case window, NewOperationSessions
// those that had used an operation new for their account, and
// NewOperationUnknownSessions those for which the list could not tell.
// Entries are the listed sessions in start order. Their requests and
// answers are from the time of the call.
type SessionList struct {
	Filter                      string          `json:"filter"`
	Sessions                    int             `json:"sessions"`
	NewOperationSessions        int             `json:"new_operation_sessions"`
	NewOperationUnknownSessions int             `json:"new_operation_unknown_sessions"`
	Listed                      int             `json:"listed"`
	Entries                     []ListedSession `json:"entries"`
}

// ListedSession is one session of a session list. StartedAt is cut to the
// second. NewOperationSoFar is yes, no, unknown, or empty in a list from
// before the answer existed.
type ListedSession struct {
	SessionRef        string    `json:"session_ref"`
	AccountRef        string    `json:"account_ref"`
	StartedAt         time.Time `json:"started_at"`
	EarlierSessions   int       `json:"earlier_sessions"`
	RequestsSoFar     *int      `json:"requests_so_far,omitempty"`
	NewOperationSoFar string    `json:"new_operation_so_far"`
}

// FollowedSession is one session that the investigator followed, as its
// session_activity result shows it.
type FollowedSession struct {
	SessionRef      string              `json:"session_ref"`
	AccountRef      string              `json:"account_ref"`
	EarlierSessions int                 `json:"earlier_sessions"`
	Requests        int                 `json:"requests"`
	Operations      []FollowedOperation `json:"operations"`
	Evidence        []string            `json:"evidence"`
}

// FollowedOperation is one operation of a followed session. DistinctRecords
// is nil when a request did not list its records.
type FollowedOperation struct {
	Operation       string `json:"operation"`
	Requests        int    `json:"requests"`
	Rows            int    `json:"rows"`
	DistinctRecords *int   `json:"distinct_records"`
	NewForAccount   bool   `json:"new_for_account"`
}

// Delivery is one email of the case: a page or the case file. Kind,
// Status and Holds are the detector's values. At is the time when the email
// provider answered, or nil while no answer came. Label, Recipient and
// StatusText are fixed words. No address, provider or message text shows.
type Delivery struct {
	Kind       string     `json:"kind"`
	UpdateNo   int        `json:"update_no"`
	Status     string     `json:"status"`
	Holds      []string   `json:"holds"`
	At         *time.Time `json:"at,omitempty"`
	Label      string     `json:"label"`
	Recipient  string     `json:"recipient"`
	StatusText string     `json:"status_text"`
}

// Technique is a MITRE ATT&CK technique that the rule which opened the
// case watches for. It comes from the detector's table for the case's signal,
// never from a view.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Report is the structured part of the report that the case shows: the
// checked enums, the counts and the evidence IDs. Its text stays private.
type Report struct {
	Assessment        string       `json:"assessment"`
	RecommendedAction string       `json:"recommended_action"`
	ActionLabel       string       `json:"action_label"`
	Hypotheses        []Hypothesis `json:"hypotheses"`
	Attribution       *Attribution `json:"attribution"`
	Source            string       `json:"source"`
	WrittenBy         string       `json:"written_by"`
}

// Attribution is the report's count of matched and unmatched requests.
type Attribution struct {
	MatchedRequests   int    `json:"matched_requests"`
	UnmatchedRequests int    `json:"unmatched_requests"`
	Coverage          string `json:"coverage"`
}

// Triage is the decision of a triage answer and the evidence it cites.
type Triage struct {
	Decision string   `json:"decision"`
	Evidence []string `json:"evidence"`
}

// Evidence is one evidence row of the case view, without its projections.
type Evidence struct {
	EvidenceID  string    `json:"evidence_id"`
	Kind        string    `json:"kind"`
	Tool        string    `json:"tool"`
	Label       string    `json:"label"`
	Status      string    `json:"status"`
	Coverage    string    `json:"coverage"`
	Truncated   bool      `json:"truncated"`
	CollectedAt time.Time `json:"collected_at"`
}

// PageHold is the triage hold of the case's first page and the detector's
// decision about it.
type PageHold struct {
	UpdateNo  int        `json:"update_no"`
	State     string     `json:"state"`
	Outcome   string     `json:"outcome"`
	Deadline  time.Time  `json:"deadline"`
	Text      string     `json:"text"`
	DecidedAt *time.Time `json:"decided_at"`
	Evidence  []string   `json:"evidence"`
}

// RuleComparison is what a fixed rule would have done with the detector's own
// scheduler check, at detection and at the decision.
type RuleComparison struct {
	AtDetection *RuleCheck `json:"at_detection"`
	AtDecision  *RuleCheck `json:"at_decision"`
}

// RuleCheck is one scheduler check of the fixed rule.
type RuleCheck struct {
	Outcome     string    `json:"outcome"`
	Text        string    `json:"text"`
	EvidenceID  string    `json:"evidence_id"`
	Status      string    `json:"status"`
	Coverage    string    `json:"coverage"`
	Requests    int       `json:"requests"`
	WithReceipt int       `json:"with_receipt"`
	Signed      int       `json:"signed"`
	CheckedAt   time.Time `json:"checked_at"`
}

// CaseBaseline is the break of a baseline case.
type CaseBaseline struct {
	Kind         string           `json:"kind"`
	NoCredential bool             `json:"no_credential,omitempty"`
	SignIn       bool             `json:"sign_in,omitempty"`
	Period       string           `json:"period"`
	Members      int              `json:"members"`
	Windows      []BaselineWindow `json:"windows"`
	Text         string           `json:"text"`
	Counted      bool             `json:"counted,omitempty"`
}

// BaselineWindow is one window of a baseline case.
type BaselineWindow struct {
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Kind       string    `json:"kind"`
	Partial    bool      `json:"partly_observed"`
	Counted    bool      `json:"counted,omitempty"`
	Members    int       `json:"members"`
	RecordedAt time.Time `json:"recorded_at"`
}
