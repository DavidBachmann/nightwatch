package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Fixed notes for the views.
const (
	evidenceUnavailable = "The evidence service did not answer, so this view holds no evidence. Everything else is current."
	// evidenceMissingFromFile takes the place of evidenceUnavailable in a
	// case file, which is a copy and not a live view.
	evidenceMissingFromFile = "The evidence service did not answer when the detector wrote this file. " +
		"The evidence is missing from this file."
	answerUnchecked = "The investigator answered, but the detector could not check the answer: the evidence service did not respond. " +
		"The case page shows the checked report once the evidence service is back."
	// accessUnchecked takes the place of answerUnchecked for an access
	// answer, which the detector checks only when it arrives.
	accessUnchecked = "The investigator answered, but the detector could not check its access report. " +
		"The evidence service or the detector's link check did not answer. " +
		"The detector checks an access report only when it arrives, so this case shows no report. " +
		"The pages of this case use only the detector's own text."
	accessUncheckedStep = "Check by hand whether the gateway and scheduler records link the read to a job. " +
		"The detector does not check this answer again."
	// signalRegistered is the timeline's text for a signal whose counts the
	// facts do not have.
	signalRegistered = "The detector registered the signal."
	// uncheckedStep is the next step while no fresh evidence can check the
	// answer.
	uncheckedStep     = "Reload this page once the evidence service responds. Until then, review the evidence by hand."
	linkChangedNotice = "The detector checked the link of the read again after the report, and the gateway and scheduler records no longer agree with it. " +
		"The rule-based report below shows the change."
	// linkCheckLabel labels the evidence row of the detector's own link check.
	linkCheckLabel = "The detector's link check"
)

// Patterns for the trace entries the investigator sends. Entries that do
// not match are left out, because the investigator is less trusted than
// the detector.
var (
	traceStatusPattern = regexp.MustCompile(`^[a-z_]{1,32}$`)
	// modelIDPattern matches an OpenRouter ID such as
	// anthropic/claude-opus-5.5 and an Anthropic ID such as claude-opus-5-5.
	// A ':' before the first '/' fails, so a URL never matches.
	modelIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9._:-]+)?$`)
	evidenceIDPattern = regexp.MustCompile(`^E[1-9][0-9]{0,8}$`)
)

// traceKinds are the trace entry kinds the investigator writes.
var traceKinds = map[string]bool{
	investigator.TraceRecipe: true, investigator.TraceModel: true, investigator.TraceTool: true,
	investigator.TraceValidation: true, investigator.TraceFallback: true,
}

// traceNames are the fixed names the investigator gives entries other than
// model calls: the evidence tools, its recipes, its terminal tools and its
// fallbacks.
var traceNames = map[string]bool{
	report.ToolIdentityHistory: true, report.ToolCompareActivity: true, report.ToolGetDeployment: true,
	report.ToolMatchJobs: true, report.ToolSummarizeExposure: true, report.ToolCheckAdvisory: true,
	report.ToolLinkRequest: true, report.ToolJobActivity: true, report.ToolOwnershipHistory: true, report.ToolCompareResponseShape: true,
	report.ToolSessionsStarted: true, report.ToolSessionActivity: true,
	report.ToolSummarizeRequests: true, report.ToolComparePeriods: true,
	investigator.RecipeActivity: true, investigator.RecipeTriage: true, investigator.RecipeAccess: true, investigator.RecipeSignIn: true,
	investigator.RecipeWatch: true, "submit_watch_report": true,
	"submit_report": true, "submit_triage": true, "submit_access_report": true, "submit_sign_in_report": true, "rejected_calls": true,
	"deterministic": true, "insufficient_evidence": true,
}

// modelID reports a model ID that a view may show.
func modelID(id string) bool { return modelIDPattern.MatchString(id) && !strings.Contains(id, "www.") }

// toolLabels name each evidence tool by the source it reads.
var toolLabels = map[string]string{
	report.ToolIdentityHistory:   "Identity audit",
	report.ToolCompareActivity:   "Activity",
	report.ToolGetDeployment:     "Deployment history",
	report.ToolMatchJobs:         "Scheduler",
	report.ToolSummarizeExposure: "Access ledger",
	report.ToolCheckAdvisory:     "Provider notice",
	report.ToolLinkRequest:       "Gateway and scheduler",
	report.ToolJobActivity:       "Job activity",
	report.ToolOwnershipHistory:  "Change source",

	report.ToolCompareResponseShape: "Response pattern",
	report.ToolSessionsStarted:      "Session records",
	report.ToolSessionActivity:      "Session records",
	report.ToolSummarizeRequests:    "Request logs",
	report.ToolComparePeriods:       "Request logs",
}

// CaseView is one incident as operators see it. GET /v1/incidents/{id}
// returns it as JSON, and the case page, the case file and the CLI render
// it. Every text in it is fixed text, operator input, evidence data or a
// report that passed the detector's check. Text that the detector could not check
// never appears.
type CaseView struct {
	CaseID         string    `json:"case_id"`
	Title          string    `json:"title"`
	State          string    `json:"state"`
	StatusLabel    string    `json:"status_label"`
	Severity       string    `json:"severity"`
	Signal         string    `json:"signal"`
	Service        string    `json:"service"`
	Environment    string    `json:"environment"`
	IntegrationRef string    `json:"integration_ref"`
	CredentialRef  string    `json:"credential_ref"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	OpenedAt       time.Time `json:"opened_at"`
	Assessment     string    `json:"assessment"`
	// Confidence is the level that the detector computed for Report from the
	// evidence, with fixed reasons. It is empty without a checked report.
	Confidence        string   `json:"confidence"`
	ConfidenceReasons []string `json:"confidence_reasons"`
	// Techniques are the MITRE ATT&CK techniques that the rule which opened
	// the case watches for. They describe the rule, not a finding.
	Techniques []detect.Technique `json:"techniques"`
	// Impact, NextStep and Rationale lead the case page.
	Impact    string `json:"impact"`
	NextStep  string `json:"next_step"`
	Rationale string `json:"rationale"`
	// Verification is the detector's check of the latest answer: verified,
	// rejected or unverified. It is empty before any answer. Notice
	// explains an unverified answer.
	Verification string          `json:"verification"`
	Notice       string          `json:"notice"`
	Problems     []string        `json:"problems"`
	Acknowledged *OperatorAction `json:"acknowledged"`
	Resolved     *OperatorAction `json:"resolved"`
	// Report is the report operators see: the investigator's when it
	// passes the check, else the deterministic one. It is nil while no
	// checked report exists.
	Report *report.Report `json:"report"`
	// JobSourceMissing marks a case without job history: the evidence or
	// the detector's own scheduler check says that no job source is
	// connected. The views then word the report's attribution as approval
	// unknown, because its zero counts would read as a scheduler's.
	JobSourceMissing bool `json:"job_source_missing,omitempty"`
	// SignIn holds the sessions of a sign-in report. Report then holds the
	// report's text, and its attribution stays empty.
	SignIn *SignInView `json:"sign_in,omitempty"`
	// WatchReport holds what a watch report has beside its text. Report
	// then holds the text, and its attribution stays empty.
	WatchReport *WatchReportView `json:"watch_report,omitempty"`
	// Access holds the link of an access report. Report then holds the
	// report's text, and its attribution stays empty.
	Access        *AccessView     `json:"access,omitempty"`
	Triage        *report.Triage  `json:"triage"`
	Timeline      []TimelineEntry `json:"timeline"`
	Evidence      []EvidenceView  `json:"evidence"`
	EvidenceError string          `json:"evidence_error"`
	Gaps          []string        `json:"gaps"`
	Unknowns      []string        `json:"unknowns"`
	Deliveries    []DeliveryView  `json:"deliveries"`
	Jobs          []JobView       `json:"jobs"`
	// Watch is set for a case that a watch opened. It is null for any
	// other case.
	Watch *WatchCaseView `json:"watch"`
	// DeliveryWarning says why the outbox holds a page of this case, and
	// the next step. It is null while no page of the case waits for a new
	// approval.
	DeliveryWarning *DeliveryWarning `json:"delivery_warning"`
	// PageHold is the triage hold of the case's first page and the detector's
	// decision about it. It is null for a case whose page never entered
	// the hold.
	PageHold *PageHoldView `json:"page_hold"`
	// RuleComparison is what a fixed rule would have done with the detector's
	// own scheduler check. It is null before the check ran.
	RuleComparison *RuleComparison `json:"rule_comparison"`
	// Baseline is set for a case that a feed's baseline opened. It is null
	// for any other case.
	Baseline *BaselineCaseView `json:"baseline"`
	// Containment is the case's containment card, or null when the case
	// offers no action.
	Containment *ContainmentView `json:"containment"`
	// Archive is the state of the case's PDF in the archive. It is missing
	// while archiving is off.
	Archive *ArchiveView `json:"archive,omitempty"`
	// Questions are what people asked about the case in its chat thread,
	// with the replies. It is missing when nobody asked.
	Questions []QuestionView `json:"questions,omitempty"`
}

// AccessView is the link part of an access report: the opaque refs that
// the evidence service minted, the job counts and the codes of the missing
// evidence.
type AccessView struct {
	Requests        int                       `json:"requests"`
	Linked          int                       `json:"linked"`
	JobRefs         []string                  `json:"job_refs"`
	UploadRefs      []string                  `json:"upload_refs"`
	MissingEvidence []string                  `json:"missing_evidence"`
	JobActivity     []report.JobActivityClaim `json:"job_activity"`
	// Focus is what the person on call reviews, and from when. Settled
	// lists the manual checks that the checked report settles. Both are
	// empty for a report from before the focus existed.
	Focus   report.FocusClaim `json:"focus"`
	Settled []string          `json:"settled"`
	// RefNames says what each kind of opaque ref names.
	RefNames string `json:"ref_names"`
}

// accessRefNames names the opaque refs of the link tools.
const accessRefNames = "Q names a request, W a job, U an upload, O an operation, H a handover and P an owner. Only the evidence service holds the real values."

// LinkText describes the link in one line.
func (a AccessView) LinkText() string {
	text := "the case's request has no verified link to a job"
	if a.Linked > 0 {
		text = fmt.Sprintf("the case's request is linked to job %s, which upload %s created",
			strings.Join(a.JobRefs, ", "), strings.Join(a.UploadRefs, ", "))
	}
	missing := "none"
	if len(a.MissingEvidence) > 0 {
		missing = strings.Join(a.MissingEvidence, ", ")
	}
	line := "Link: " + text + ". Missing evidence: " + missing + "."
	if focus := a.Focus.Text(); focus != "" {
		settled := "none"
		if len(a.Settled) > 0 {
			settled = strings.Join(a.Settled, ", ")
		}
		line += " " + focus + " Settled checks: " + settled + "."
	}
	return line + " " + a.RefNames
}

// PageHoldView is the triage hold of a first page. State is held, released
// or dropped. Outcome is page once the page may go out, no_page after a
// drop, and empty while the page waits. Text says why for a person, and
// Evidence lists the evidence IDs behind a drop.
type PageHoldView struct {
	UpdateNo  int        `json:"update_no"`
	State     string     `json:"state"`
	Outcome   string     `json:"outcome"`
	Deadline  time.Time  `json:"deadline"`
	Reason    string     `json:"reason"`
	Text      string     `json:"text"`
	DecidedAt *time.Time `json:"decided_at"`
	Evidence  []string   `json:"evidence"`
}

// RuleComparison is what the detector's fixed rule found: page unless every
// request of the case has a response receipt and a signed job receipt,
// with complete scheduler coverage. The rule checks at detection, as a rule
// that never waits, and at the decision, its last check under the triage
// hold. The rule decides the held page; the comparison with detection shows
// what the wait for a late receipt changed. Each check is nil before it
// ran.
type RuleComparison struct {
	AtDetection *RuleCheck `json:"at_detection"`
	AtDecision  *RuleCheck `json:"at_decision"`
}

// RuleCheck is one of the detector's own scheduler checks and what the fixed
// rule does with it. Outcome is page or no_page.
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

// The outcomes of a page decision and of the fixed rule.
const (
	OutcomePage   = "page"
	OutcomeNoPage = "no_page"
)

// Fixed notes about the rule comparison and the detector's own check.
const (
	ruleNote = "The fixed rule is the detector's rule, and it decides the held page. The investigator's report never decides it. " +
		"The check at the decision is the rule's last check before the page went out or was dropped."
	ownCheckLabel = "The detector's scheduler check"
)

// BaselineCaseView is the break of a baseline case: the feed, the break, the
// windows that the case holds and the checked case of the latest window.
type BaselineCaseView struct {
	Feed string `json:"feed"`
	// Kind is the headline kind of the latest window, such as
	// volume_surge.
	Kind          string `json:"kind"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	// NoCredential marks a break of the operation's completions that name
	// no credential. SignIn marks a break of failed sign-ins, which never
	// name one.
	NoCredential bool   `json:"no_credential,omitempty"`
	SignIn       bool   `json:"sign_in,omitempty"`
	Period       string `json:"period"`
	// Members counts the case's observations over all its windows.
	Members int                  `json:"members"`
	Windows []BaselineWindowView `json:"windows"`
	// Case is the checked case of the latest window as JSON, with every
	// fact, and Text is the same case in words. With Counted, the detector
	// counted the window in SQL because it held too many rows, so both hold
	// counts and no checked case stands behind them.
	Case    json.RawMessage `json:"case"`
	Text    string          `json:"text"`
	Counted bool            `json:"counted,omitempty"`
}

// BaselineWindowView is one window that a baseline case holds.
type BaselineWindowView struct {
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Kind       string    `json:"kind"`
	Partial    bool      `json:"partly_observed"`
	Counted    bool      `json:"counted,omitempty"`
	Members    int       `json:"members"`
	RecordedAt time.Time `json:"recorded_at"`
}

// baselineNextStep is the next step of an open baseline case that has no
// investigator answer yet.
const baselineNextStep = "Check the facts of the break against what the app and its callers should do. " +
	"Resolve the case when you know."

// WatchCaseView is the watch of a watch case and the matches that the
// store counted. FirstMatchAt and LastMatchAt are completion times from
// the app, not case times, and they include matches that later conflicted.
type WatchCaseView struct {
	WatchID string `json:"watch_id"`
	// Name is the operator's name for the watch, or "". Question is what
	// the operator asked when the case opened, or "" for a case without an
	// investigation. NoInvestigation says why a watch with a question
	// started none, or is "".
	Name            string `json:"name,omitempty"`
	Question        string `json:"question,omitempty"`
	NoInvestigation string `json:"no_investigation,omitempty"`
	// Status is the watch's status now: observe_only, enabled, paused or
	// disconnected.
	Status        string `json:"status"`
	Source        string `json:"source"`
	Service       string `json:"service"`
	Environment   string `json:"environment"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	// RouteOnly means the watch matches any caller.
	RouteOnly bool `json:"route_only"`
	// Outcome, Count and Within are what opened the case. All three are
	// missing for a watch on one successful request.
	Outcome string             `json:"outcome,omitempty"`
	Count   *int               `json:"count,omitempty"`
	Within  requestset.Minutes `json:"within,omitzero"`
	// Matches leaves out the matches whose observation later turned out to
	// conflict, which LaterConflicted counts.
	Matches         int       `json:"matches"`
	LaterConflicted int       `json:"later_conflicted"`
	FirstMatchAt    time.Time `json:"first_match_at"`
	LastMatchAt     time.Time `json:"last_match_at"`
}

// Label names the watch: its ID, and its name when it has one.
func (v WatchCaseView) Label() string {
	if v.Name == "" {
		return v.WatchID
	}
	return v.WatchID + " (" + v.Name + ")"
}

// watchCheck starts the next step of an open watch case without a report.
const watchCheck = "Check who made the matching requests and whether they were expected. "

// OperatorAction is an acknowledgement or a resolution.
type OperatorAction struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
}

// TimelineEntry is one step of the case.
type TimelineEntry struct {
	At         time.Time `json:"at"`
	Source     string    `json:"source"`
	Text       string    `json:"text"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	Status     string    `json:"status,omitempty"`
}

// EvidenceView is one evidence row. Strict is what the model saw; Operator
// is private and never reaches a model.
type EvidenceView struct {
	EvidenceID  string          `json:"evidence_id"`
	Kind        string          `json:"kind"`
	Tool        string          `json:"tool"`
	Label       string          `json:"label"`
	Status      string          `json:"status"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	ErrorCode   string          `json:"error_code"`
	Gaps        []client.Gap    `json:"gaps"`
	CollectedAt time.Time       `json:"collected_at"`
	Strict      json.RawMessage `json:"strict"`
	Operator    json.RawMessage `json:"operator"`
}

// DeliveryView is one page or export of the case. Status is pending,
// accepted, failed, or dropped for a page that the triage hold ended
// without a send. Holds names what keeps a pending delivery in the outbox.
type DeliveryView struct {
	UpdateNo    int      `json:"update_no"`
	Kind        string   `json:"kind"`
	Destination string   `json:"destination"`
	Status      string   `json:"status"`
	Symptom     string   `json:"symptom"`
	Attempts    int      `json:"attempts"`
	Provider    string   `json:"provider"`
	ProviderRef string   `json:"provider_ref"`
	LastError   string   `json:"last_error"`
	Holds       []string `json:"holds"`
	// route is the notifier route of the receipt.
	route string
}

// Service names who took the delivery: the provider, or the route of a
// channel, whose provider is only http.
func (d DeliveryView) Service() string {
	if d.route != "" && d.route != d.Provider {
		return d.route
	}
	return d.Provider
}

// The holds in DeliveryView.Holds: the triage hold of a rule case's first
// page, and the approval hold of a watch's page or case file. A delivery
// never waits for both, because a watch case never enters the triage hold.
const (
	HoldTriage   = "triage"
	HoldApproval = "approval"
)

// JobView is one job of the case with the result the detector accepted.
type JobView struct {
	Step      string         `json:"step"`
	Status    string         `json:"status"`
	Attempts  int            `json:"attempts"`
	LastError string         `json:"last_error"`
	Result    *JobResultView `json:"result"`
}

// JobResultView describes the investigator's answer: the detector's check when
// the answer arrived, the trace without its details, and the usage. The
// answer's text stays in the database for audit and never reaches a view.
type JobResultView struct {
	Attempt      int                 `json:"attempt"`
	Status       string              `json:"status"`
	Verification string              `json:"verification"`
	Problems     []string            `json:"problems"`
	ReceivedAt   time.Time           `json:"received_at"`
	Trace        []TraceView         `json:"trace"`
	Usage        *investigator.Usage `json:"usage"`
}

// TraceView is one trace entry without its detail. Fields that do not match
// a fixed pattern are left empty.
type TraceView struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	EvidenceID string    `json:"evidence_id"`
}

// IncidentSummary is one row of GET /v1/incidents.
type IncidentSummary struct {
	CaseID         string     `json:"case_id"`
	Title          string     `json:"title"`
	State          string     `json:"state"`
	StatusLabel    string     `json:"status_label"`
	Severity       string     `json:"severity"`
	Signal         string     `json:"signal"`
	IntegrationRef string     `json:"integration_ref"`
	CredentialRef  string     `json:"credential_ref"`
	Assessment     string     `json:"assessment"`
	FirstSeen      time.Time  `json:"first_seen"`
	OpenedAt       time.Time  `json:"opened_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	// WatchID and WatchMatches are set for a watch case only.
	WatchID      string `json:"watch_id,omitempty"`
	WatchMatches int    `json:"watch_matches,omitempty"`
	// Baseline is set for a baseline case only.
	Baseline *BaselineSummary `json:"baseline,omitempty"`
}

// BaselineSummary is one baseline case in the list: its break, its latest
// window and how many windows and members it holds.
type BaselineSummary struct {
	Feed          string    `json:"feed"`
	Kind          string    `json:"kind"`
	Operation     string    `json:"operation"`
	CredentialRef string    `json:"credential_ref"`
	NoCredential  bool      `json:"no_credential,omitempty"`
	SignIn        bool      `json:"sign_in,omitempty"`
	WindowStart   time.Time `json:"window_start"`
	WindowEnd     time.Time `json:"window_end"`
	Period        string    `json:"period"`
	Windows       int       `json:"windows"`
	Members       int       `json:"members"`
}

func summarize(inc cases.Incident) IncidentSummary {
	s := IncidentSummary{
		CaseID:         inc.CaseID(),
		Title:          title(inc.Assessment, inc.Fingerprint.Signal),
		State:          string(inc.State),
		StatusLabel:    statusLabel(inc.State),
		Severity:       string(inc.Severity),
		Signal:         string(inc.Fingerprint.Signal),
		IntegrationRef: inc.Fingerprint.Key.IntegrationRef,
		CredentialRef:  inc.Fingerprint.Key.CredentialRef,
		Assessment:     inc.Assessment,
		FirstSeen:      inc.FirstSeen,
		OpenedAt:       inc.OpenedAt,
	}
	if !inc.AcknowledgedAt.IsZero() {
		s.AcknowledgedAt = &inc.AcknowledgedAt
	}
	if !inc.ResolvedAt.IsZero() {
		s.ResolvedAt = &inc.ResolvedAt
	}
	if id := inc.Fingerprint.WatchID; id != 0 {
		s.WatchID, s.WatchMatches = cases.WatchID(id), inc.WatchMatches
	}
	return s
}

// summarizeBaseline adds the break and the latest window of a baseline
// case to its list row.
func summarizeBaseline(s *IncidentSummary, inc cases.Incident, sum cases.BaselineSummary) {
	f := sum.Latest
	s.Baseline = &BaselineSummary{Feed: inc.Fingerprint.BaselineFeed, Kind: f.Kind, Operation: inc.Fingerprint.Operation,
		CredentialRef: inc.Fingerprint.Key.CredentialRef, NoCredential: inc.Fingerprint.NoCredential,
		SignIn: inc.Fingerprint.Signal == detect.BaselineSignInFailures, WindowStart: f.WindowStart,
		WindowEnd: f.WindowEnd, Period: f.Period.String(), Windows: sum.Windows, Members: inc.BaselineMembers}
}

// caseView reads the case and fetches its evidence live. When the evidence
// service does not answer, the view says so and holds everything else. A
// watch case or a baseline case without a job has no evidence in the
// evidence service: its facts are in the store.
func (w *Detector) caseView(ctx context.Context, id int64) (CaseView, error) {
	rec, err := w.store.CaseRecord(ctx, id)
	if err != nil {
		return CaseView{}, err
	}
	if !readsEvidence(rec) {
		return w.withContainment(ctx, rec, buildCaseView(rec, nil, false)), nil
	}
	rows, err := w.evidence.Evidence(ctx, rec.Incident.CaseID())
	if err != nil {
		w.log.Warn("evidence service did not answer for the case view", "case_id", rec.Incident.CaseID(), "err", err)
	}
	return w.withContainment(ctx, rec, buildCaseView(rec, rows, err != nil)), nil
}

// withContainment adds the case's containment card, its effect and the
// effect's timeline entry to a view, and the state of its archive copy.
func (w *Detector) withContainment(ctx context.Context, rec cases.CaseRecord, v CaseView) CaseView {
	v.Archive = w.archiveView(rec.Archive)
	v.Questions = questionViews(rec.Questions)
	v.Containment = containmentCard(rec, w.containment)
	if err := w.containmentEffect(ctx, rec, v.Containment, w.clock.Now()); err != nil {
		w.log.Warn("count the effect of a revoke", "case_id", v.CaseID, "err", err)
	}
	if c := v.Containment; c != nil && rec.Containment != nil {
		c.Steps = containmentSteps(*rec.Containment, c)
	}
	if extra := containmentTimeline(v.Containment); len(extra) > 0 {
		v.Timeline = append(v.Timeline, extra...)
		slices.SortStableFunc(v.Timeline, func(a, b TimelineEntry) int { return a.At.Compare(b.At) })
	}
	return v
}

// caseFile renders the Markdown case file of an incident. evidenceDown
// reports that the evidence service did not answer, so the file holds no
// evidence and says so.
func (w *Detector) caseFile(ctx context.Context, id int64) (file []byte, evidenceDown bool, err error) {
	v, err := w.caseView(ctx, id)
	if err != nil {
		return nil, false, err
	}
	evidenceDown = v.EvidenceError != ""
	if evidenceDown {
		v.EvidenceError = evidenceMissingFromFile
	}
	var b strings.Builder
	RenderMarkdown(&b, v)
	return []byte(b.String()), evidenceDown, nil
}

func buildCaseView(rec cases.CaseRecord, rows []client.OperatorEvidence, evidenceDown bool) CaseView {
	rows = ownAnswers(rec, rows)
	inc := rec.Incident
	v := CaseView{
		CaseID:         inc.CaseID(),
		State:          string(inc.State),
		StatusLabel:    statusLabel(inc.State),
		Severity:       string(inc.Severity),
		Signal:         string(inc.Fingerprint.Signal),
		Service:        inc.Fingerprint.Key.Service,
		Environment:    inc.Fingerprint.Key.Environment,
		IntegrationRef: inc.Fingerprint.Key.IntegrationRef,
		CredentialRef:  inc.Fingerprint.Key.CredentialRef,
		FirstSeen:      inc.FirstSeen,
		LastSeen:       inc.LastSeen,
		OpenedAt:       inc.OpenedAt,
		Assessment:     inc.Assessment,
		Techniques:     inc.Fingerprint.Signal.Techniques(),
		Problems:       []string{},
		Timeline:       []TimelineEntry{},
		Evidence:       []EvidenceView{},
		Gaps:           []string{},
		Unknowns:       []string{},
		Deliveries:     []DeliveryView{},
		Jobs:           []JobView{},
	}
	if v.Techniques == nil {
		v.Techniques = []detect.Technique{}
	}
	if !inc.AcknowledgedAt.IsZero() {
		v.Acknowledged = &OperatorAction{By: inc.AcknowledgedBy, At: inc.AcknowledgedAt}
	}
	if !inc.ResolvedAt.IsZero() {
		v.Resolved = &OperatorAction{By: inc.ResolvedBy, At: inc.ResolvedAt, Reason: inc.Resolution}
	}

	var (
		answered *cases.JobRecord
		signal   *cases.JobSignal
	)
	for i, j := range rec.Jobs {
		v.Jobs = append(v.Jobs, jobView(j))
		if signal == nil {
			signal = j.Signal
		}
		if j.Result != nil {
			answered = &rec.Jobs[i]
		}
	}
	for _, d := range rec.Deliveries {
		v.Deliveries = append(v.Deliveries, deliveryView(d, rec.Watch))
	}
	v.PageHold = pageHoldView(rec)
	v.RuleComparison = ruleComparison(rec)

	var facts *report.Facts
	if evidenceDown {
		v.EvidenceError = evidenceUnavailable
	} else {
		for _, r := range rows {
			v.Evidence = append(v.Evidence, evidenceView(r))
		}
		facts = viewFacts(inc.CaseID(), rows, signal)
	}
	v.JobSourceMissing = facts != nil && facts.JobSourceMissing || noJobSource(rec)

	var shown shownAnswer
	if answered != nil {
		shown = answerToShow(*answered, facts)
		v.Verification = string(shown.verification)
		v.Problems = append(v.Problems, shown.problems...)
		v.Report, v.Triage, v.Access, v.SignIn = shown.report, shown.triage, shown.access, shown.signIn
		if v.WatchReport = shown.watch; v.WatchReport != nil {
			v.WatchReport.addQueries(watchQueries(rows, watchTrigger(rec)))
		}
		switch {
		case slices.Contains(shown.problems, problemLinkChanged):
			v.Notice = linkChangedNotice
		case shown.uncheckedSignIn:
			v.Notice = signInUnchecked
		case shown.uncheckedWatch:
			v.Notice = watchUnchecked
		case shown.uncheckedAccess:
			v.Notice = accessUnchecked
		case shown.verification == cases.Unverified:
			v.Notice = answerUnchecked
		}
	}
	v.ConfidenceReasons = []string{}
	if v.Report != nil {
		v.Assessment = string(v.Report.Assessment)
		v.Confidence = string(shown.confidence)
		v.ConfidenceReasons = append(v.ConfidenceReasons, shown.reasons...)
	}
	v.Title = title(v.Assessment, inc.Fingerprint.Signal)

	v.Impact, v.NextStep, v.Rationale = leadText(inc.State, shown, answered != nil)
	var trace json.RawMessage
	if answered != nil {
		trace = answered.Result.Trace
	}
	v.Timeline = timeline(rec, v.Evidence, facts, trace, evidenceDown)
	v.Gaps = gaps(v.Evidence, facts)
	if v.Report != nil {
		v.Unknowns = append(v.Unknowns, v.Report.Unknowns...)
	} else if v.Triage != nil {
		v.Unknowns = append(v.Unknowns, v.Triage.Missing...)
	}
	if wa := rec.Watch; wa != nil {
		v.Watch = &WatchCaseView{
			WatchID: wa.WatchID(), Status: watchStatus(*wa), Source: wa.Rule.Source, Service: wa.Rule.Service,
			Environment: wa.Rule.Environment, Operation: wa.Rule.Operation, CredentialRef: wa.Rule.CredentialRef,
			RouteOnly: wa.Rule.RouteOnly(), Matches: inc.WatchMatches, LaterConflicted: inc.WatchConflicted,
			FirstMatchAt: inc.FirstSeen, LastMatchAt: inc.LastSeen, Name: wa.Words.Name, Question: askedQuestion(rec),
			NoInvestigation: noInvestigationNote(rec),
		}
		if wa.Rule.Trigger != (requestset.Trigger{}) {
			v.Watch.Outcome, v.Watch.Count, v.Watch.Within = wa.Rule.Fields()
		}
		switch {
		case inc.State == cases.StateResolved || shown.uncheckedWatch:
		case v.WatchReport != nil:
			v.NextStep = v.WatchReport.NextStep + " " + resolveStep(wa.Rule.Trigger)
		default:
			v.NextStep = watchCheck + resolveStep(wa.Rule.Trigger)
		}
		held := *wa
		held.HeldPages, held.HeldCaseFiles, held.HeldNotices = 0, 0, 0
		for _, d := range rec.Deliveries {
			switch {
			case !wa.Holds(d):
			case d.Kind == cases.KindPage:
				held.HeldPages++
			case d.Kind == cases.KindExport:
				held.HeldCaseFiles++
			}
		}
		if held.HeldPages+held.HeldCaseFiles > 0 {
			v.DeliveryWarning = deliveryWarning(held, held.DeliveryWarning(), heldCounts{pages: held.HeldPages, caseFiles: held.HeldCaseFiles})
		}
	}
	if inc.Baseline() {
		v.Baseline = baselineCaseView(inc, rec.Findings)
		if inc.State != cases.StateResolved && answered == nil {
			v.NextStep = baselineNextStep
		}
	}
	if signInCaseRecord(rec) && inc.State != cases.StateResolved {
		if step := signInNextStep(v, rec, answered != nil); step != "" {
			v.NextStep = step
		}
	}
	return v
}

// baselineCaseView shows the windows of a baseline case and the checked
// case of the latest one.
func baselineCaseView(inc cases.Incident, findings []cases.BaselineFinding) *BaselineCaseView {
	b := &BaselineCaseView{Feed: inc.Fingerprint.BaselineFeed, Operation: inc.Fingerprint.Operation,
		CredentialRef: inc.Fingerprint.Key.CredentialRef, NoCredential: inc.Fingerprint.NoCredential, Members: inc.BaselineMembers,
		SignIn: inc.Fingerprint.Signal == detect.BaselineSignInFailures, Windows: []BaselineWindowView{}}
	for _, f := range findings {
		b.Windows = append(b.Windows, BaselineWindowView{Start: f.WindowStart, End: f.WindowEnd, Kind: f.Kind,
			Partial: f.Partial, Counted: f.Counted, Members: f.Members, RecordedAt: f.RecordedAt})
	}
	if n := len(findings); n > 0 {
		last := findings[n-1]
		b.Kind, b.Period, b.Case, b.Text, b.Counted = last.Kind, last.Period.String(), last.CaseJSON, last.CaseText, last.Counted
	}
	return b
}

// shownAnswer is the part of the investigator's answer that a view may show.
// confidence and reasons belong to report. uncheckedAccess, uncheckedSignIn
// and uncheckedWatch mark an access, sign-in or watch answer that the
// detector could not check.
type shownAnswer struct {
	report          *report.Report
	triage          *report.Triage
	access          *AccessView
	signIn          *SignInView
	watch           *WatchReportView
	verification    cases.Verification
	problems        []string
	confidence      report.Level
	reasons         []string
	uncheckedAccess bool
	uncheckedSignIn bool
	uncheckedWatch  bool
}

// answerToShow returns what a view may show of the stored answer. An answer
// that the detector checked when it arrived keeps that outcome and its
// confidence, so the page, the case list, the second page and the timeline
// agree. An answer that arrived unchecked is checked now against fresh
// facts: a report that fails gives way to the deterministic report, and a
// triage that fails shows nothing. Without fresh facts it shows nothing. A
// Guard job never shows a report, and an Expert job never shows a triage.
// An access answer shows the report that the detector stored when it checked
// the answer, and nothing when it stored none: the detector never checks an
// access answer again. Neither does it check a sign-in or a watch answer
// again.
func answerToShow(j cases.JobRecord, facts *report.Facts) shownAnswer {
	r := j.Result
	if signInRecord(j) {
		d := decodeSignInDisplay(r.DisplayedReport)
		if d == nil {
			return shownAnswer{verification: r.Verification, problems: r.Problems, uncheckedSignIn: true}
		}
		v := signInSessions(*d)
		return shownAnswer{report: signInText(*d, v), signIn: v, verification: r.Verification, problems: r.Problems}
	}
	if watchRecord(j) {
		d := decodeWatchDisplay(r.DisplayedReport)
		if d == nil {
			return shownAnswer{verification: r.Verification, problems: r.Problems, uncheckedWatch: true}
		}
		return shownAnswer{report: watchReportText(*d), watch: watchReportView(*d), verification: r.Verification, problems: r.Problems}
	}
	// Only the detector's own output tells an access answer apart. The
	// investigator can give any report an access assessment. The activity
	// check refuses that assessment, so only an access check displays it.
	if ar := decodeAccessReport(r.DisplayedReport); ar != nil {
		return shownAnswer{report: accessText(*ar), access: accessView(*ar), verification: r.Verification, problems: r.Problems}
	}
	if slices.Contains(r.Problems, problemLinkUnchecked) || slices.Contains(r.Problems, problemEvidenceUnanswered) {
		return shownAnswer{verification: r.Verification, problems: r.Problems, uncheckedAccess: true}
	}
	switch {
	case r.Verification != cases.Unverified:
		a := shownAnswer{verification: r.Verification, problems: r.Problems}
		switch {
		case j.Step != cases.StepTriage:
			if a.report = decodeReport(r.DisplayedReport); a.report != nil {
				a.confidence, a.reasons = report.Level(r.Confidence), r.ConfidenceReasons
			}
		case r.Verification == cases.Verified:
			a.triage = decodeTriage(r.Triage)
		}
		return a
	case facts == nil:
		return shownAnswer{verification: cases.Unverified}
	}

	if j.Step == cases.StepTriage {
		t := decodeTriage(r.Triage)
		if t == nil {
			return shownAnswer{verification: cases.Rejected, problems: []string{"triage"}}
		}
		if problems := report.ValidateTriage(*t, *facts); problems != nil {
			return shownAnswer{verification: cases.Rejected, problems: problemFields(problems)}
		}
		return shownAnswer{triage: t, verification: cases.Verified}
	}
	a := shownAnswer{verification: cases.Rejected, problems: []string{"report"}}
	if rep := decodeReport(r.Report); rep != nil {
		*rep = ownRuleReport(*rep, *facts)
		problems := report.Validate(*rep, *facts)
		if problems == nil {
			a.report, a.verification, a.problems = rep, cases.Verified, nil
		} else {
			a.problems = problemFields(problems)
		}
	}
	if a.report == nil {
		d := report.Deterministic(*facts)
		a.report = &d
	}
	a.confidence, a.reasons = report.Confidence(*facts, a.report.Assessment)
	return a
}

// deliveryView shows one delivery. wa is the watch of a watch case, or nil.
func deliveryView(d cases.Delivery, wa *cases.Watch) DeliveryView {
	dv := DeliveryView{
		UpdateNo: d.UpdateNo, Kind: string(d.Kind), Destination: d.Destination, Status: string(d.Status),
		Symptom: d.Symptom, Attempts: d.Attempts, Provider: d.Provider, ProviderRef: d.ProviderRef, LastError: d.LastError,
		Holds: []string{}, route: d.Route,
	}
	if d.TriageHold == cases.TriageDropped {
		dv.Status = string(cases.TriageDropped)
	}
	if d.Status != cases.DeliveryPending {
		return dv
	}
	if d.TriageHold == cases.TriageHeld {
		dv.Holds = append(dv.Holds, HoldTriage)
	}
	if wa != nil && wa.Holds(d) {
		dv.Holds = append(dv.Holds, HoldApproval)
	}
	return dv
}

// pageHoldView shows the triage hold of the first page that entered it.
func pageHoldView(rec cases.CaseRecord) *PageHoldView {
	for _, d := range rec.Deliveries {
		if d.TriageHold == "" {
			continue
		}
		p := &PageHoldView{UpdateNo: d.UpdateNo, State: string(d.TriageHold), Deadline: d.TriageUntil,
			Reason: d.TriageReason, Text: cases.TriageText(d.TriageReason), Evidence: append([]string{}, d.TriageEvidence...)}
		switch d.TriageHold {
		case cases.TriageHeld:
			p.Text = "The page waits so that a late receipt can still explain the requests, until " + stamp(d.TriageUntil) +
				" at the latest."
			if checkingJobSource(rec, d) {
				p.Text = "The page waits while the detector checks whether job history is connected."
			}
		case cases.TriageReleased:
			p.Outcome = OutcomePage
		case cases.TriageDropped:
			p.Outcome = OutcomeNoPage
		}
		if !d.TriageDecidedAt.IsZero() {
			at := d.TriageDecidedAt
			p.DecidedAt = &at
		}
		return p
	}
	return nil
}

// ruleComparison shows what a fixed rule would have done with the two
// scheduler checks.
func ruleComparison(rec cases.CaseRecord) *RuleComparison {
	if rec.DetectionCheck == nil && rec.DecisionCheck == nil {
		return nil
	}
	return &RuleComparison{AtDetection: ruleCheck(rec.DetectionCheck, "At detection"),
		AtDecision: ruleCheck(rec.DecisionCheck, "At the decision")}
}

func ruleCheck(c *cases.SchedulerCheck, when string) *RuleCheck {
	if c == nil {
		return nil
	}
	r := &RuleCheck{Outcome: OutcomePage, EvidenceID: c.EvidenceID, Status: c.Status, Coverage: c.Coverage,
		Requests: c.Requests, WithReceipt: c.WithReceipt, Signed: c.Signed, CheckedAt: c.CheckedAt}
	page := when + ", a fixed rule would page: "
	switch {
	case c.Accounted():
		r.Outcome = OutcomeNoPage
		r.Text = fmt.Sprintf("%s, a fixed rule would not page: all %s case requests have a response receipt and a signed job receipt, "+
			"with complete scheduler coverage.", when, thousands(c.Requests))
	case c.Status == cases.CheckNotConnected:
		r.Text = page + "no job history is connected, so approval of the case requests is unknown."
	case c.Status != statusOK:
		r.Text = page + "The detector's check got no answer."
	case c.Coverage != string(report.CoverageComplete):
		r.Text = page + fmt.Sprintf("scheduler coverage is %s.", c.Coverage)
	case c.WithReceipt < c.Requests:
		r.Text = page + fmt.Sprintf("%s of %s case requests have no response receipt.", thousands(c.Requests-c.WithReceipt), thousands(c.Requests))
	default:
		r.Text = page + fmt.Sprintf("%s of %s case requests have no signed job receipt.", thousands(c.Requests-c.Signed), thousands(c.Requests))
	}
	return r
}

// Texts returns the texts of the checks that ran.
func (r RuleComparison) Texts() []string {
	var out []string
	for _, c := range []*RuleCheck{r.AtDetection, r.AtDecision} {
		if c != nil {
			out = append(out, c.Text)
		}
	}
	return out
}

func jobView(j cases.JobRecord) JobView {
	jv := JobView{Step: string(j.Step), Status: string(j.Status), Attempts: j.Attempts, LastError: j.LastError}
	if r := j.Result; r != nil {
		jv.Result = &JobResultView{
			Attempt: r.Attempt, Status: r.Status, Verification: string(r.Verification),
			Problems: append([]string{}, r.Problems...), ReceivedAt: r.ReceivedAt,
			Trace: traceViews(r.Trace), Usage: usageView(r.Usage),
		}
	}
	return jv
}

// traceViews returns the trace without details. The investigator is less
// trusted than the detector, so only fields that match a fixed pattern stay.
func traceViews(raw json.RawMessage) []TraceView {
	var trace []investigator.TraceEntry
	out := []TraceView{}
	if json.Unmarshal(raw, &trace) != nil {
		return out
	}
	for _, t := range trace {
		if !traceKinds[t.Kind] {
			continue
		}
		e := TraceView{At: t.At, Kind: t.Kind}
		if (t.Kind == investigator.TraceModel && modelID(t.Name)) || (t.Kind != investigator.TraceModel && traceNames[t.Name]) {
			e.Name = t.Name
		}
		if traceStatusPattern.MatchString(t.Status) {
			e.Status = t.Status
		}
		if evidenceIDPattern.MatchString(t.EvidenceID) {
			e.EvidenceID = t.EvidenceID
		}
		out = append(out, e)
	}
	return out
}

func usageView(raw json.RawMessage) *investigator.Usage {
	var u investigator.Usage
	if json.Unmarshal(raw, &u) != nil {
		return nil
	}
	if !modelID(u.Model) {
		u.Model = ""
	}
	return &u
}

func evidenceView(r client.OperatorEvidence) EvidenceView {
	label := toolLabels[r.Tool]
	switch {
	case ownCheckRow(r) && r.Tool == report.ToolLinkCheck:
		label = linkCheckLabel
	case ownCheckRow(r):
		label = ownCheckLabel
	case r.Kind != evidenceKindTool:
		label = "Signal"
	case label == "":
		label = r.Tool
	}
	strict := r.Strict
	if r.Kind != evidenceKindTool && !ownCheckRow(r) {
		strict = signalSeen(r)
	}
	gaps := r.Gaps
	if gaps == nil {
		gaps = []client.Gap{}
	}
	return EvidenceView{
		EvidenceID: r.EvidenceID, Kind: r.Kind, Tool: r.Tool, Label: label, Status: r.Status, Coverage: r.Coverage,
		Truncated: r.Truncated, ErrorCode: r.ErrorCode, Gaps: gaps, CollectedAt: r.CollectedAt,
		Strict: strict, Operator: r.Operator,
	}
}

// viewFacts builds the facts of the case from the live evidence and the
// job's frozen signal, the same way the dispatcher does. It returns nil
// without a signal row, and for a watch case, whose report has facts of its
// own.
func viewFacts(caseID string, rows []client.OperatorEvidence, signal *cases.JobSignal) *report.Facts {
	s, ok := factsSignalOf(rows, signal)
	if !ok || signal.Signal == detect.WatchMatch {
		return nil
	}
	f := report.BuildFacts(s, caseItems(caseID, rows, signal))
	if signal.Signal == detect.BaselineSignInFailures {
		f.Missing = signInMissing(f)
	}
	return &f
}

// caseItems turns the case's rows into report items as the detector's check of
// the case's answer does. For a sign-in case, that check keeps only the
// session rows of the session source of the case's service and
// environment, so a view never counts the sessions of another
// application either.
func caseItems(caseID string, rows []client.OperatorEvidence, signal *cases.JobSignal) []report.EvidenceItem {
	if signal == nil || signal.Signal != detect.BaselineSignInFailures {
		return evidenceItems(rows)
	}
	items, _ := signInItems(caseID, rows, sessionScope{service: signal.Key.Service, environment: signal.Key.Environment})
	return items
}

// signInMissing names the required tool of a sign-in case that has no
// fact. The tools of an activity case never answer for one.
func signInMissing(f report.Facts) []string {
	if f.Sessions == nil {
		return []string{report.ToolSessionsStarted}
	}
	return nil
}

// factsSignalOf is the signal that facts rest on: the job's frozen signal,
// with the evidence ID of the case's signal row. It reports false without
// either.
func factsSignalOf(rows []client.OperatorEvidence, signal *cases.JobSignal) (report.Signal, bool) {
	if signal == nil {
		return report.Signal{}, false
	}
	i := slices.IndexFunc(rows, func(r client.OperatorEvidence) bool { return r.Kind != evidenceKindTool && !ownCheckRow(r) })
	if i < 0 {
		return report.Signal{}, false
	}
	return report.Signal{
		EvidenceID:       rows[i].EvidenceID,
		IntegrationRef:   signal.Key.IntegrationRef,
		WindowStart:      signal.WindowStart,
		WindowEnd:        signal.WindowEnd(),
		ObservedRequests: signal.Reads,
		ExpectedRequests: signal.ExpectedRequests,
		RegionsObserved:  signal.Regions,
		RegionsExpected:  signal.ExpectedRegions,
	}, true
}

func decodeReport(raw json.RawMessage) *report.Report {
	if raw == nil {
		return nil
	}
	var r report.Report
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	return &r
}

// decodeAccessReport decodes an access report. It returns nil for any other
// report.
func decodeAccessReport(raw json.RawMessage) *report.AccessReport {
	if raw == nil {
		return nil
	}
	var r report.AccessReport
	if json.Unmarshal(raw, &r) != nil || (r.Assessment != report.AssessmentLinkedAccess && r.Assessment != report.AssessmentUnlinkedAccess) {
		return nil
	}
	return &r
}

// accessText returns the text of an access report in the shape that every
// view renders.
func accessText(r report.AccessReport) *report.Report {
	return &report.Report{Assessment: r.Assessment, Summary: r.Summary, Observations: r.Observations, Hypotheses: r.Hypotheses,
		Unknowns: r.Unknowns, RecommendedAction: r.RecommendedAction, Source: r.Source}
}

func accessView(r report.AccessReport) *AccessView {
	return &AccessView{Requests: r.Link.Requests, Linked: r.Link.Linked, JobRefs: r.Link.JobRefs, UploadRefs: r.Link.UploadRefs,
		MissingEvidence: r.MissingEvidence, JobActivity: r.JobActivity, Focus: r.Focus, Settled: r.SettledChecks(),
		RefNames: accessRefNames}
}

func decodeTriage(raw json.RawMessage) *report.Triage {
	if raw == nil {
		return nil
	}
	var t report.Triage
	if json.Unmarshal(raw, &t) != nil {
		return nil
	}
	return &t
}

func title(assessment string, signal detect.Signal) string {
	switch report.Assessment(assessment) {
	case report.AssessmentSuspectedMisuse:
		return "Suspected integration credential misuse"
	case report.AssessmentAttributed:
		return "Activity attributed to an approved job"
	case report.AssessmentInsufficientEvidence:
		return "Unexplained use of a key"
	case report.AssessmentNoIssueObserved:
		return "No issue observed"
	case report.AssessmentLinkedAccess:
		return "Unexpected access linked to a job"
	case report.AssessmentUnlinkedAccess:
		return "Unexpected access without a verified link"
	case report.AssessmentPossibleTakeover:
		return "Possible account takeover after a sign-in surge"
	case report.AssessmentNoUnusualSessions:
		return "No unusual session activity after a sign-in surge"
	case report.AssessmentSessionsUnknown:
		return "Session activity after a sign-in surge unknown"
	case report.AssessmentNeedsAttention:
		return "Watch matched and needs attention"
	case report.AssessmentMatchesHistory:
		return "Watch matched use that fits its history"
	case report.AssessmentCannotTell:
		return "Watch matched, and the logs cannot say why"
	}
	switch signal {
	case detect.ReadSurge:
		return "Integration read surge"
	case detect.WatchMatch:
		return "Watch matched"
	case detect.BaselineNewOperation:
		return "New operation against the baseline"
	case detect.BaselineVolumeSurge:
		return "Volume surge against the baseline"
	case detect.BaselineBreadth:
		return "Breadth change against the baseline"
	case detect.BaselineNewCaller:
		return "New caller against the baseline"
	case detect.BaselineCallerChange:
		return "Caller change against the baseline"
	case detect.BaselineSignInFailures:
		return "Unusual sign-in failures"
	}
	return "Unusual integration activity"
}

func statusLabel(s cases.State) string {
	if s == cases.StateNeedsHuman {
		return "HUMAN REVIEW"
	}
	return strings.ToUpper(string(s))
}

var nextSteps = map[report.ActionType]string{
	report.ActionReviewSuspension:         "Review suspension and rotation with the integration owner.",
	report.ActionReviewProviderGuidance:   "Review the provider guidance for this credential.",
	report.ActionPreserveAndEscalate:      "Preserve the evidence and escalate to the integration owner.",
	report.ActionObserve:                  "Keep observing. Nothing needs to change now.",
	report.ActionReviewJobAccess:          "Review the worker's permissions and the job's other accesses. The cause of the access is unknown.",
	report.ActionInvestigateCredentialUse: "Investigate the other uses of the credential, and get the missing evidence.",
	report.ActionReviewSessionInvalidation: "End the session that the report names, then reset its account's password. " +
		"Nightwatch cannot tell who started the session.",
	report.ActionReviewSignIns: "Review the sign-ins of the case window and the sessions that the investigator did not follow.",
}

var triageSteps = map[report.Decision]string{
	report.DecisionObserve:              "Keep observing. The triage found approved work.",
	report.DecisionEscalate:             "Review the activity. The triage asks for a closer look.",
	report.DecisionInsufficientEvidence: "Review the activity. The triage could not settle the case.",
}

// leadText returns the impact, the next step and its rationale of the
// answer that a view shows. A resolved case has no next step. An unchecked
// answer gives only a fixed next step.
func leadText(state cases.State, a shownAnswer, answered bool) (impact, next, rationale string) {
	r, t := a.report, a.triage
	switch {
	case state == cases.StateResolved:
		if r != nil {
			impact = r.RecommendedAction.Impact
		}
		return impact, "None. The case is resolved.", ""
	case r != nil:
		next = nextSteps[r.RecommendedAction.Type]
		if next == "" {
			next = "Review the case."
		}
		return r.RecommendedAction.Impact, next, r.RecommendedAction.Rationale
	case t != nil:
		next = triageSteps[t.Decision]
		if next == "" {
			next = "Review the case."
		}
		return "", next, t.Hypothesis
	case a.uncheckedAccess:
		return "", accessUncheckedStep, ""
	case a.uncheckedSignIn:
		return "", signInUncheckedStep, ""
	case a.uncheckedWatch:
		return "", watchUncheckedStep, ""
	case a.verification == cases.Unverified:
		return "", uncheckedStep, ""
	case state == cases.StateNeedsHuman && !answered:
		return "", "Review the evidence by hand. The investigation could not finish.", ""
	case state == cases.StateNeedsHuman:
		return "", "Review the case. The detector could not use the investigator's answer.", ""
	}
	return "", "Wait for the investigation. The evidence so far is below.", ""
}

// timeline merges the audit log with the evidence rows. Tool calls come
// from the evidence service, which the detector trusts. Only when it does not
// answer do they come from the investigator's trace.
func timeline(rec cases.CaseRecord, evidence []EvidenceView, facts *report.Facts, trace json.RawMessage, evidenceDown bool) []TimelineEntry {
	kinds := map[string]cases.Delivery{}
	for _, d := range rec.Deliveries {
		kinds[d.Key()] = d
	}
	var (
		out     []TimelineEntry
		recheck []TimelineEntry
	)
	// The fixed rule's rechecks in rules-only mode are compacted: the
	// first, a count, and the last.
	flush := func() {
		switch n := len(recheck); {
		case n > 2:
			out = append(out, recheck[0], TimelineEntry{At: recheck[n-1].At, Source: recheck[0].Source,
				Text: moreRuleChecks(n - 2)}, recheck[n-1])
		default:
			out = append(out, recheck...)
		}
		recheck = recheck[:0]
	}
	for _, a := range rec.Audit {
		e, ok := auditEntry(a, kinds)
		switch {
		case !ok:
		case a.Action == cases.AuditJobClaimed && slices.ContainsFunc(rec.Jobs, matchConflicted):
			// The claim found no match, so it woke no investigator.
		case a.Action == cases.AuditRuleRecheck:
			recheck = append(recheck, e)
		default:
			flush()
			out = append(out, e)
		}
	}
	flush()

	observed := map[string]string{}
	if facts != nil && !signInCaseRecord(rec) {
		for _, o := range report.Deterministic(*facts).Observations {
			if len(o.Evidence) == 1 {
				observed[o.Evidence[0]] = o.Text
			}
		}
	}
	for _, e := range evidence {
		// The audit row of the detector's own scheduler check tells what it
		// found.
		if e.Label == ownCheckLabel {
			continue
		}
		text := observed[e.EvidenceID]
		if text == "" && e.Kind == evidenceKindTool && e.Status == statusOK && sessionTool(e.Tool) {
			text = sessionFinding(client.OperatorEvidence{EvidenceID: e.EvidenceID, Kind: e.Kind, Tool: e.Tool, Status: e.Status,
				Truncated: e.Truncated, Strict: e.Strict, Operator: e.Operator})
		}
		if e.Status == statusDiffers {
			text = answerDiffers
		}
		if e.Kind == evidenceKindTool && e.Status == statusOK && requestTool(e.Tool) {
			text, _ = requestFinding(client.OperatorEvidence{Tool: e.Tool, Coverage: e.Coverage, Strict: e.Strict}, watchTrigger(rec))
		}
		switch {
		case text != "":
		case e.Label == linkCheckLabel:
			text = "The detector linked the case's request again: " + linkCheckStatus(e) + "."
		default:
			text = fmt.Sprintf("%s answered %s", e.Tool, e.Status)
			if e.Kind != evidenceKindTool {
				text = strings.TrimSuffix(signalRegistered, ".")
			}
			if e.ErrorCode != "" {
				text += " (" + e.ErrorCode + ")"
			}
			text += "."
		}
		source := e.Label
		if e.Kind != evidenceKindTool && e.Label != linkCheckLabel && rec.Incident.Fingerprint.Key.IntegrationRef != "" {
			source = rec.Incident.Fingerprint.Key.IntegrationRef
		}
		out = append(out, TimelineEntry{At: e.CollectedAt, Source: source, Text: text, EvidenceID: e.EvidenceID, Status: e.Status})
	}
	if evidenceDown {
		out = append(out, traceEntries(trace)...)
	}
	slices.SortStableFunc(out, func(a, b TimelineEntry) int { return a.At.Compare(b.At) })
	return out
}

// linkCheckStatus returns the link status that the detector's link check
// found, or its error code.
func linkCheckStatus(e EvidenceView) string {
	var d struct {
		LinkStatus string `json:"link_status"`
	}
	switch {
	case e.ErrorCode != "":
		return e.ErrorCode
	case json.Unmarshal(e.Strict, &d) == nil && traceStatusPattern.MatchString(d.LinkStatus):
		return d.LinkStatus
	}
	return "unknown"
}

// auditEntry turns an audit row into a timeline entry. Claims, queued
// deliveries and attempts are left out: the results tell the story.
func auditEntry(a cases.AuditEntry, deliveries map[string]cases.Delivery) (TimelineEntry, bool) {
	e := TimelineEntry{At: a.At, Source: "Detector"}
	switch a.Action {
	case cases.AuditIncidentOpened:
		e.Text = "Opened the case: " + a.Result + "."
	case cases.AuditIncidentUpdated:
		e.Text = "Updated the case: " + a.Result + "."
	case cases.AuditJobQueued:
		e.Text = "Queued the " + a.Result + " job."
	case cases.AuditJobSkipped:
		e.Text = "Started " + a.Result + "."
	case cases.AuditJobClaimed:
		e.Text = "Woke the investigator: " + a.Result + "."
	case cases.AuditJobResult:
		e.Source, e.Text = "Investigator", "Job "+a.Result+"."
	case cases.AuditReportRejected:
		e.Text = "Rejected the investigator's report and showed the deterministic report. Fields that failed: " +
			strings.TrimPrefix(a.Result, "problems: ") + "."
	case cases.AuditIncidentState:
		e.Text = "Case state: " + a.Result + "."
	case cases.AuditJobCancelled:
		e.Text = "Cancelled a job: " + a.Result + "."
	case cases.AuditIncidentAcknowledged:
		e.Source, e.Text = a.Actor, "Acknowledged the case."
	case cases.AuditIncidentResolved:
		e.Source, e.Text = a.Actor, "Resolved the case: "+a.Result
	case cases.AuditDeliveryResult:
		d, ok := deliveries[a.Target]
		if !ok {
			return TimelineEntry{}, false
		}
		e.Source = "Notifier"
		if d.Kind == cases.KindExport {
			e.Text = "Case file export: " + a.Result + "."
		} else {
			e.Text = fmt.Sprintf("Page %d: %s.", d.UpdateNo, a.Result)
		}
	case cases.AuditPageTriage:
		d, ok := deliveries[a.Target]
		if !ok {
			return TimelineEntry{}, false
		}
		e.Text = fmt.Sprintf("Page %d %s", d.UpdateNo, a.Result)
		if !strings.HasSuffix(e.Text, ".") {
			e.Text += "."
		}
	case cases.AuditSchedulerCheck:
		e.Text = "Checked the scheduler itself: " + a.Result + "."
	case cases.AuditRuleRecheck:
		e.Source, e.Text = "Detector rule", "Rule check "+a.Result+"."
	case cases.AuditRuleDecision:
		e.Source, e.Text = "Detector rule", "Decided: "+a.Result+"."
	case cases.AuditContainmentProposed:
		e.Text = "Proposed containment: " + a.Result + "."
	case cases.AuditContainmentApproved:
		e.Source, e.Text = a.Actor, "Approved containment: "+a.Result+"."
	case cases.AuditContainmentCancelled:
		e.Source, e.Text = a.Actor, "Cancelled containment: "+a.Result+"."
	case cases.AuditContainmentExecuted:
		e.Source, e.Text = "Responder", "Containment accepted by the application: "+a.Result+"."
	case cases.AuditContainmentFailed:
		e.Text = "Containment failed: " + a.Result + "."
	default:
		return TimelineEntry{}, false
	}
	return e, true
}

// traceEntries returns the calls of known evidence tools in the
// investigator's trace. Only fields that match fixed patterns are kept.
func traceEntries(raw json.RawMessage) []TimelineEntry {
	var trace []investigator.TraceEntry
	if json.Unmarshal(raw, &trace) != nil {
		return nil
	}
	var out []TimelineEntry
	for _, t := range trace {
		label, known := toolLabels[t.Name]
		if t.Kind != investigator.TraceTool || !known {
			continue
		}
		e := TimelineEntry{At: t.At, Source: label, Text: "Called " + t.Name + ", as the investigator reports it."}
		if evidenceIDPattern.MatchString(t.EvidenceID) {
			e.EvidenceID = t.EvidenceID
		}
		if traceStatusPattern.MatchString(t.Status) {
			e.Status = t.Status
		}
		out = append(out, e)
	}
	return out
}

// gaps lists the gaps the evidence rows report and the required results
// that the case lacks for the signal window.
func gaps(evidence []EvidenceView, facts *report.Facts) []string {
	out := []string{}
	for _, e := range evidence {
		for _, g := range e.Gaps {
			text := fmt.Sprintf("%s %s: %s", e.EvidenceID, e.Tool, g.Code)
			if g.Detail != "" {
				text += ". " + g.Detail
			}
			out = append(out, text)
		}
	}
	if facts != nil {
		for _, tool := range facts.Missing {
			out = append(out, "No usable "+tool+" result for the signal window.")
		}
	}
	return out
}

// moreRuleChecks says how many rule checks the timeline leaves out.
func moreRuleChecks(n int) string {
	if n == 1 {
		return "1 more rule check ran."
	}
	return fmt.Sprintf("%d more rule checks ran.", n)
}
