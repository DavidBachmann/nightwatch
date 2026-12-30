package detector

import (
	_ "embed"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// investigationScript builds the investigation region. The live page and
// the case page each get it in front of their own script, so each page
// still loads one script.
//
//go:embed assets/investigation.js
var investigationScript []byte

// Investigation is the investigator's work on one case, as the live view
// and the case page show it. Every text in it is fixed text, a count, a
// time, an evidence ID or a Sprite name from the config, except the
// hypotheses and the first unknown of a shown report. Those are the
// investigator's words only when the detector's check verified its report.
// The model's other choices show only through fixed labels of the checked
// enums and of the checked origins of its calls.
type Investigation struct {
	// State is none, dispatched, running, waiting, reported, fallback,
	// unchecked or failed. A job runs only after the first evidence call
	// of its current attempt: until then it is dispatched. StatusLabel
	// names the state, and StatusTone gives its tone.
	State       string `json:"state"`
	StatusLabel string `json:"status_label"`
	StatusTone  string `json:"status_tone"`
	// Question is the fixed question of the case, or for a watch case the
	// one that the operator wrote. Detector says what the detector's own
	// counts found.
	Question string `json:"question"`
	Detector string `json:"detector"`
	// Head is the case's count, frozen by its job.
	Head InvestigationHead `json:"head"`
	Hold InvestigationHold `json:"hold"`
	// Rule says what the detector's fixed rule does with the first page under
	// the triage hold, or is nil for a page that never entered the hold.
	Rule *InvestigationRule `json:"rule"`
	// Runner names where the investigator runs, Sprite the investigator
	// Sprite's name from the config, and RunnerText the job's state.
	Runner     string `json:"runner"`
	Sprite     string `json:"sprite,omitempty"`
	RunnerText string `json:"runner_text"`
	// Model is the model that wrote the shown report. It is set only for
	// a report from the model that passed the detector's check. ModelName is
	// its short name when the detector knows one, and else the ID.
	Model     string `json:"model,omitempty"`
	ModelName string `json:"model_name,omitempty"`
	// Source is model or deterministic once a report shows, and
	// SourceText labels a rule-based report.
	Source     string `json:"source,omitempty"`
	SourceText string `json:"source_text,omitempty"`
	// Batches are the finished evidence calls, grouped by attempt and then
	// by the model turn that asked for them, oldest first. Calls counts the
	// calls of the current attempt, and Chosen those of them that the
	// investigator chose itself.
	Batches []InvestigationBatch `json:"batches"`
	Calls   int                  `json:"calls"`
	Chosen  int                  `json:"chosen"`
	// Pending says what the job waits for while it runs, or is empty.
	// PendingIcon is its symbol: working while the investigator works,
	// circle while the job waits in the queue, and clock while the next
	// attempt waits for its time. While the job runs, Awaiting is next
	// until every required check has answered for the signal window, and
	// assessment after that.
	Pending     string `json:"pending,omitempty"`
	PendingIcon string `json:"pending_icon,omitempty"`
	Awaiting    string `json:"awaiting,omitempty"`
	// Topics are the findings of the current attempt by topic. Findings is
	// true for a case whose calls make findings by topic: an activity case
	// with a known signal.
	Topics   []InvestigationTopic `json:"topics"`
	Findings bool                 `json:"findings"`
	// Pattern is the checked response pattern of the case, or nil without
	// a compare_response_shape fact for the signal window.
	Pattern *InvestigationPattern `json:"pattern,omitempty"`
	// Sessions is the choice of a sign-in investigation, once
	// sessions_started answered. Tree is what its shown report found.
	// Both are nil for any other case.
	Sessions *InvestigationSessions `json:"sessions,omitempty"`
	Tree     *SignInTree            `json:"tree,omitempty"`
	// Notes say what the evidence cannot see.
	Notes []InvestigationNote `json:"notes"`
	// Page is the case's first page.
	Page    *InvestigationPage    `json:"page"`
	Handoff *InvestigationHandoff `json:"handoff"`
}

// InvestigationPage is the case's first page. State is held, sending,
// accepted, failed, not_sent or none. Sprite is the notifier Sprite's name
// while the page goes out, and At the time the provider accepted it.
type InvestigationPage struct {
	State  string     `json:"state"`
	Text   string     `json:"text"`
	Tone   string     `json:"tone"`
	Sprite string     `json:"sprite,omitempty"`
	At     *time.Time `json:"at,omitempty"`
}

// spriteNames are the Sprite names from the config, or empty.
type spriteNames struct {
	investigator, notifier string
}

// The states of an Investigation.
const (
	InvestigationNone       = "none"
	InvestigationDispatched = "dispatched"
	InvestigationRunning    = "running"
	InvestigationWaiting    = "waiting"
	InvestigationReported   = "reported"
	InvestigationFallback   = "fallback"
	InvestigationUnchecked  = "unchecked"
	InvestigationFailed     = "failed"
)

// InvestigationHead is the count that opened the case: the successful
// requests in its window, or the failed sign-ins of a sign-in failure
// case, and the usual count, or nil while the baseline did not know it.
type InvestigationHead struct {
	Observed  int    `json:"observed"`
	Text      string `json:"text"`
	Usual     *int   `json:"usual"`
	UsualText string `json:"usual_text"`
	window    time.Duration
}

// InvestigationHold is the triage hold of the case's first page. State is
// none, checking, held, released, dropped or not_held. Checking is a held
// page before the detector's first scheduler check of the case: it has no
// Until, because without a job source the page goes out at once. Until is
// the deadline while the page is held, and At the time the hold ended.
// Text is the value beside the label; while the page is held, the page's
// script replaces it with the time left.
type InvestigationHold struct {
	State string     `json:"state"`
	Label string     `json:"label"`
	Until *time.Time `json:"until,omitempty"`
	At    *time.Time `json:"at,omitempty"`
	Text  string     `json:"text"`
}

// Icon names the symbol of the hold's state: the turning ring while
// the detector checks, and the clock while the page waits for its deadline.
// investigation.js picks the same symbols.
func (h InvestigationHold) Icon() string {
	switch h.State {
	case "checking":
		return "working"
	case "held":
		return "clock"
	case "released", "not_held":
		return "send"
	case "dropped":
		return "check-circle"
	}
	return "circle"
}

// InvestigationRule is what the detector's fixed rule does with the case's
// first page under the triage hold, in fixed text. The rule alone decides
// the page: the investigator's answer never takes part. State is held while
// the page waits for a late receipt, checking while the page waits for
// the detector's first scheduler check, released once the page goes out,
// dropped when a later check of the rule explained every request,
// detection when the rule dropped the page at detection, so no
// investigation ran, or no_job_source when no job history is connected, so
// the rule paged without a wait. Until is the deadline while the page is
// held. The pages show it as #inv-rule with a data-rule attribute.
type InvestigationRule struct {
	State string     `json:"state"`
	Text  string     `json:"text"`
	Until *time.Time `json:"until,omitempty"`
}

// The states of an InvestigationRule.
const (
	RuleHeld        = "held"
	RuleChecking    = "checking"
	RuleReleased    = "released"
	RuleDropped     = "dropped"
	RuleDetection   = "detection"
	RuleNoJobSource = "no_job_source"
)

// Icon names the symbol of the rule's state. While the detector checks for job
// history, the hold row shows the turning ring, so the rule shows the
// hollow circle of a wait: one working mark per region.
func (r InvestigationRule) Icon() string {
	switch r.State {
	case RuleHeld:
		return "clock"
	case RuleChecking:
		return "circle"
	case RuleReleased, RuleNoJobSource:
		return "send"
	}
	return "check-circle"
}

// InvestigationBatch is the evidence calls of one model turn, the calls
// of the fixed rule, or calls without an origin that reached the evidence
// service together. Kind is turn, fallback or checks. Earlier marks a
// batch of an earlier attempt.
type InvestigationBatch struct {
	At      time.Time           `json:"at"`
	Kind    string              `json:"kind"`
	Turn    int                 `json:"turn,omitempty"`
	Heading string              `json:"heading"`
	Earlier bool                `json:"earlier,omitempty"`
	Calls   []InvestigationCall `json:"calls"`
	prompt  string
}

// InvestigationCall is one finished evidence call, without its arguments
// or data. Question is the fixed question of its tool, and Finding the
// fixed answer that its result gives. Result is ok, partial, missing,
// failed, or other for an answer about another window. Origin is first,
// required, chosen, further, fallback or unknown. Turn, Need and Initiator
// word the call's origin for the record on the case page.
type InvestigationCall struct {
	Tool       string    `json:"tool"`
	Label      string    `json:"label"`
	Question   string    `json:"question"`
	Finding    string    `json:"finding,omitempty"`
	Result     string    `json:"result"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	At         time.Time `json:"at"`
	Origin     string    `json:"origin"`
	Turn       int       `json:"turn"`
	Need       string    `json:"need"`
	Initiator  string    `json:"initiator"`
}

// InvestigationTopic is one finding by topic, such as whether a scheduled
// backfill explains the surge. Tone is plain, explained, unexplained or
// gap.
type InvestigationTopic struct {
	ID      string `json:"id"`
	Topic   string `json:"topic"`
	Verdict string `json:"verdict"`
	Text    string `json:"text"`
	Tone    string `json:"tone"`
}

// InvestigationNote is one limit of the evidence. Tone is gap, or healthy
// for a feed that the detector verified.
type InvestigationNote struct {
	Tone string `json:"tone"`
	Text string `json:"text"`
}

// InvestigationHandoff is the outcome of a shown report. State is waiting
// while the case's first page still waits under the triage hold, ready
// while a person must review the case, paged once the notifier's provider
// accepted its page, and report when no person must act, as after a drop.
// Counts and Sentence are the detector's own, from its scheduler check of this
// case. Hypotheses are the report's first ones, Unknown its first unknown,
// and Words says whose words they are. Summary is the summary of a watch
// report, in the same words. Differs is set when the detector's rule
// dropped the page while the shown report asks for a person: the case
// shows the disagreement, and no page goes out. Pattern is the fixed text
// of the case's response pattern, when the evidence holds one. Limit is
// the detector's fixed statement of a sign-in report, report.SignInLimit.
// Detector, Coverage and DetectorWords are the detector's own unknowns of a
// sign-in case, the session coverage when it is not complete, and whose
// words they are.
type InvestigationHandoff struct {
	State           string                    `json:"state"`
	Title           string                    `json:"title"`
	Assessment      string                    `json:"assessment"`
	AssessmentLabel string                    `json:"assessment_label"`
	Tone            string                    `json:"tone"`
	Counts          []InvestigationCount      `json:"counts"`
	Summary         string                    `json:"summary,omitempty"`
	Sentence        string                    `json:"sentence,omitempty"`
	Limit           string                    `json:"limit,omitempty"`
	Detector        []SignInUnknown           `json:"detector_unknowns,omitempty"`
	Coverage        string                    `json:"coverage,omitempty"`
	DetectorWords   string                    `json:"detector_words,omitempty"`
	Pattern         string                    `json:"pattern,omitempty"`
	Action          string                    `json:"action,omitempty"`
	ActionLabel     string                    `json:"action_label,omitempty"`
	Checked         string                    `json:"checked"`
	CheckedTone     string                    `json:"checked_tone"`
	Hypotheses      []InvestigationHypothesis `json:"hypotheses"`
	Unknown         string                    `json:"unknown,omitempty"`
	Words           string                    `json:"words,omitempty"`
	Differs         string                    `json:"differs,omitempty"`
}

// InvestigationHypothesis is one explanation of a shown report, with its
// status and the evidence IDs that it cites.
type InvestigationHypothesis struct {
	Text        string   `json:"text"`
	Status      string   `json:"status"`
	StatusLabel string   `json:"status_label"`
	Tone        string   `json:"tone"`
	Evidence    []string `json:"evidence"`
}

// InvestigationCount is one count of a handoff.
type InvestigationCount struct {
	ID    string `json:"id"`
	Value int    `json:"value"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
}

// noSourceTitle is the handoff's title on a case without job history. It
// names what the detector saw and claims nothing about approval.
const noSourceTitle = "Unusual use of an integration key"

// The states of an InvestigationHandoff.
const (
	HandoffWaiting = "waiting"
	HandoffReport  = "report"
	HandoffReady   = "ready"
	HandoffPaged   = "paged"
)

const (
	investigatorRunner = "LLM investigator on Fly Sprite"
	// batchSpread is how far apart two calls of one batch can reach the
	// evidence service. The investigator starts the calls of one model
	// turn at once, and a model call lies between two turns.
	batchSpread = time.Second
	// maxModelNameBytes bounds a model name that a view credits.
	maxModelNameBytes = 64
	// maxHypotheses and maxHypothesisRunes keep the competing
	// explanations after the first short enough for the live view. The
	// first one and the first unknown show in full, because the detector's
	// check bounds a verified report's texts by report.MaxTextChars.
	maxHypotheses      = 3
	maxHypothesisRunes = 180
)

// modelNames are the short names of the models that the detector knows.
var modelNames = map[string]string{
	"deepseek/deepseek-v4.1-flash-1214": "DeepSeek V4.1 Flash",
	"anthropic/claude-opus-5.5":         "Claude Opus 5.5",
	"claude-opus-5-5":                   "Claude Opus 5.5",
}

// statusLabels name each state of an investigation at the head of the
// region, with its tone.
var statusLabels = map[string]struct{ label, tone string }{
	InvestigationDispatched: {"Starting", "neutral"},
	InvestigationRunning:    {"Investigating", "neutral"},
	InvestigationWaiting:    {"Next attempt due", toneGap},
	InvestigationReported:   {"Reported", toneHealthy},
	InvestigationFallback:   {"Rule-based", toneGap},
	InvestigationUnchecked:  {"Not checked", toneGap},
	InvestigationFailed:     {"Failed", toneUnexplained},
}

// hypothesisLabels name each hypothesis status, with the tone of its
// meaning for the case.
var hypothesisLabels = map[report.HypothesisStatus]struct{ label, tone string }{
	report.HypothesisSupported:    {"Supported", "plain"},
	report.HypothesisContradicted: {"Contradicted", "plain"},
	report.HypothesisOpen:         {"Open", toneGap},
}

// creditedModel returns name when a view may show it: a short model ID of
// plain characters, and otherwise "". The name comes from a provider's
// response, through the investigator, so the detector trusts neither.
func creditedModel(name string) string {
	if len(name) > maxModelNameBytes || !modelID(name) {
		return ""
	}
	return name
}

// callWords are the plain words for one evidence tool: when it answered,
// and when it answered without the evidence.
type callWords struct{ done, missing string }

// callLabels name each evidence tool. The views show no tool argument and
// no evidence data.
var callLabels = map[string]callWords{
	report.ToolIdentityHistory:   {"Checked credential history", "No credential history available"},
	report.ToolCompareActivity:   {"Compared recent activity", "No earlier activity to compare"},
	report.ToolGetDeployment:     {"Checked deployment history", "No deployment history available"},
	report.ToolMatchJobs:         {"Matched requests to scheduled jobs", "No job history is connected"},
	report.ToolSummarizeExposure: {"Checked what the requests returned", "No access ledger available"},
	report.ToolCheckAdvisory:     {"Checked provider notices", "No provider notice available"},
	report.ToolLinkRequest:       {"Linked the request to a job", "No gateway or scheduler record available"},
	report.ToolJobActivity:       {"Checked the job's activity", "No job activity available"},
	report.ToolOwnershipHistory:  {"Checked who changed the code", "No change history available"},

	report.ToolCompareResponseShape: {"Compared the timing and size of responses", "No responses to compare"},
	report.ToolSessionsStarted:      {"Listed the sessions that started", "No session records available"},
	report.ToolSessionActivity:      {"Followed one session", "No session records available"},
	report.ToolSummarizeRequests:    {"Counted the requests of one period", "No copy of the requests available"},
	report.ToolComparePeriods:       {"Compared the match with earlier periods", "No copy of the requests available"},
}

// callLabel names one finished call by its tool and status. A tool that
// the table does not know gets a general label, so no unknown name shows.
func callLabel(tool, status, coverage string) (label, result string) {
	l, known := callLabels[tool]
	source := toolLabels[tool]
	if !known {
		l, source = callWords{"Ran an evidence query", "An evidence query found no evidence"}, "An evidence query"
	}
	switch status {
	case "ok":
		if tool == report.ToolMatchJobs && coverage != "" && coverage != string(report.CoverageComplete) {
			return l.done, "partial"
		}
		return l.done, "ok"
	case "missing":
		return l.missing, "missing"
	case "denied":
		return source + ": refused", "failed"
	case "timeout":
		return source + ": timed out", "failed"
	}
	return source + ": no usable answer", "failed"
}

// fallbackReasons label why the investigator wrote a rule-based report, by
// the reason that its trace names.
var fallbackReasons = map[string]string{
	"model_not_connected": "no model is connected",
	"model_error":         "the model call failed",
	"model_stopped":       "the model stopped without a report",
	"budget":              "the job reached its cost limit",
	"model_call_limit":    "the model used all its turns",
	"tool_call_limit":     "the model used all its evidence calls",
	"deadline":            "the model did not answer in time",
	"validation_failed":   "the model's report failed the investigator's checks",
}

// assessmentLabels name each checked assessment, with the tone of its
// meaning.
var assessmentLabels = map[report.Assessment]struct{ label, tone string }{
	report.AssessmentSuspectedMisuse:      {"Suspected misuse", toneUnexplained},
	report.AssessmentAttributed:           {"Approved job explains it", toneExplained},
	report.AssessmentInsufficientEvidence: {"Evidence cannot settle it", toneGap},
	report.AssessmentNoIssueObserved:      {"No issue observed", toneExplained},
	report.AssessmentLinkedAccess:         {"Linked to a job, cause unknown", toneGap},
	report.AssessmentUnlinkedAccess:       {"No verified link to a job", toneUnexplained},
	report.AssessmentPossibleTakeover:     {"Possible account takeover", toneUnexplained},
	report.AssessmentNoUnusualSessions:    {"No unusual session activity", toneGap},
	report.AssessmentSessionsUnknown:      {"Session activity unknown", toneGap},
	report.AssessmentNeedsAttention:       {"Needs attention", toneUnexplained},
	report.AssessmentMatchesHistory:       {"Fits the history", toneExplained},
	report.AssessmentCannotTell:           {"Cannot tell", toneGap},
}

// actionLabels name each recommended action.
var actionLabels = map[report.ActionType]string{
	report.ActionReviewSuspension:          "Review suspending and rotating the credential.",
	report.ActionReviewProviderGuidance:    "Review the provider's guidance for the credential.",
	report.ActionPreserveAndEscalate:       "Preserve the evidence and escalate the case.",
	report.ActionObserve:                   "Keep watching the credential. No action is needed now.",
	report.ActionReviewSessionInvalidation: "End the session, then reset the account's password.",
	report.ActionReviewSignIns:             "Review the sign-ins of the case window.",
}

// caseHead is the head of an investigation from the case's job: the
// frozen count of its window, and the usual count when the job froze one.
func caseHead(rec cases.CaseRecord) InvestigationHead {
	if watchInvestigation(rec) {
		return watchHead(rec)
	}
	for _, j := range rec.Jobs {
		if s := j.Signal; s != nil {
			var usual *int
			if s.ExpectedRequests > 0 {
				n := s.ExpectedRequests
				usual = &n
			}
			return countHead(rec, s.Reads, usual, s.Window)
		}
	}
	return investigationHead(rec.Incident.BaselineMembers, nil, 0)
}

// countHead is the head of a case's count: failed sign-ins for a sign-in
// failure case, and successful requests for any other case.
func countHead(rec cases.CaseRecord, observed int, usual *int, window time.Duration) InvestigationHead {
	h := investigationHead(observed, usual, window)
	if rec.Incident.Fingerprint.Signal != detect.BaselineSignInFailures {
		return h
	}
	h.Text = "failed sign-ins"
	if observed == 1 {
		h.Text = "failed sign-in"
	}
	if span := windowWords(window); span != "" {
		h.Text += " in " + span
	}
	return h
}

func investigationHead(observed int, usual *int, window time.Duration) InvestigationHead {
	h := InvestigationHead{Observed: observed, Usual: usual, Text: "successful requests", UsualText: "Usual not known", window: window}
	if observed == 1 {
		h.Text = "successful request"
	}
	if span := windowWords(window); span != "" {
		h.Text += " in " + span
	}
	if usual != nil {
		h.UsualText = "Usual " + thousands(*usual)
	}
	return h
}

// windowWords names a window length, such as "one minute" or "5 minutes".
func windowWords(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d == time.Minute:
		return "one minute"
	case d == time.Hour:
		return "one hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return fmt.Sprintf("%d seconds", d/time.Second)
}

// investigationOf builds the investigation of a case from its record, its
// view and its evidence rows, or returns nil for a case without a job.
func investigationOf(rec cases.CaseRecord, v CaseView, rows []client.OperatorEvidence, head InvestigationHead,
	sprites spriteNames) *Investigation {
	if len(rec.Jobs) == 0 {
		return nil
	}
	rows = ownAnswers(rec, rows)
	access := v.Access != nil || slices.ContainsFunc(rows, func(r client.OperatorEvidence) bool {
		return r.Kind == evidenceKindTool && slices.Contains(accessTools, r.Tool)
	})
	signIn, watch := signInCaseRecord(rec), watchInvestigation(rec)
	check := liveCheck(rec)
	inv := &Investigation{Question: caseQuestion(rec, access), Detector: detectorCount(head, check), Head: head,
		Hold: investigationHold(rec), Rule: investigationRule(rec), Runner: investigatorRunner, Sprite: sprites.investigator, Batches: []InvestigationBatch{},
		Topics: []InvestigationTopic{}, Notes: []InvestigationNote{}, Page: investigationPage(rec, sprites.notifier)}
	j := rec.Jobs[len(rec.Jobs)-1]
	var answered *cases.JobResult
	for _, job := range rec.Jobs {
		if job.Result != nil {
			answered = job.Result
		}
	}
	b := findingBasisOf(rec, rows, head)
	var current []client.OperatorEvidence
	inv.Batches, inv.Chosen, current = investigationCalls(rec, v, rows, answered, b, head.Observed)
	inv.Calls = len(current)
	if v.EvidenceError != "" {
		inv.Calls = 0
		for _, batch := range inv.Batches {
			inv.Calls += len(batch.Calls)
		}
	}
	setInvestigationState(inv, rec, j, v, answered)
	var missing []string
	noSource := check != nil && check.NotConnected
	if watch {
		missing = watchMissing(current)
	} else if b.known {
		f := report.BuildFacts(b.signal, caseItems(rec.Incident.CaseID(), current, caseSignal(rec)))
		missing = f.Missing
		if signIn {
			missing = signInMissing(f)
		}
		noSource = noSource || f.JobSourceMissing
		if inv.Findings = !access && !signIn && v.EvidenceError == ""; inv.Findings {
			calls := make([]InvestigationCall, 0, len(current))
			for _, r := range current {
				calls = append(calls, investigationCall(r, b, head.Observed))
			}
			inv.Topics = investigationTopics(f, calls, b)
			inv.Pattern = investigationPattern(f, current, v)
		}
	}
	if inv.State == InvestigationRunning {
		inv.Awaiting, inv.Pending = awaitingNext, checksCompleted(inv.Calls)+" - Waiting for the investigator's next step"
		inv.PendingIcon = "working"
		if b.known && len(missing) == 0 {
			inv.Awaiting, inv.Pending = awaitingAssessment, checksCompleted(inv.Calls)+" - Awaiting investigator assessment"
		}
	}
	s := statusLabels[inv.State]
	inv.StatusLabel, inv.StatusTone = s.label, s.tone
	inv.Notes = investigationNotes(v, check, head, inv.Batches)
	if signIn && v.EvidenceError == "" {
		inv.Sessions = signInChoice(inv, current)
	}
	if signIn && v.SignIn != nil && v.Report != nil {
		inv.Tree = signInTree(*v.SignIn, v.Verification == string(cases.Verified), rows, inv.Sessions)
	}
	if v.Report != nil && answered != nil {
		inv.Handoff = investigationHandoff(rec, v, check, head, inv.Page, noSource)
		if p := inv.Pattern; p != nil {
			inv.Handoff.Pattern = p.Text
			if p.Verified {
				inv.Handoff.Checked = patternChecked
			}
		}
	}
	// Once a sign-in report shows, its handoff holds the fixed statement.
	if signIn && inv.Handoff == nil {
		inv.Notes = append(inv.Notes, InvestigationNote{Tone: toneGap, Text: report.SignInLimit})
	}
	if r := inv.Rule; r != nil && r.State == RuleReleased && inv.Handoff == nil {
		if d, _ := firstPage(rec.Deliveries); d.TriageReason == cases.TriageDeadline {
			r.Text = "The page went out at the deadline with the detector's counts."
		}
	}
	return inv
}

// The values of Investigation.Awaiting.
const (
	awaitingNext       = "next"
	awaitingAssessment = "assessment"
)

func checksCompleted(n int) string {
	if n == 1 {
		return "1 check completed"
	}
	return fmt.Sprintf("%d checks completed", n)
}

// caseQuestion is the question that the investigation of a case tries to
// answer: the operator's for a watch case, and else a fixed one.
func caseQuestion(rec cases.CaseRecord, access bool) string {
	switch {
	case rec.Watch != nil:
		return askedQuestion(rec)
	case access:
		return "Can a scheduled job account for this request?"
	case rec.Incident.Fingerprint.Signal == detect.BaselineSignInFailures:
		return "What did the successful sign-ins during the surge do next?"
	case rec.Incident.Baseline():
		return "Could a scheduled backfill explain the surge?"
	}
	return "Could approved work explain this activity?"
}

// detectorCount says what the detector's own counts found: the head of the
// case, and its scheduler check once that answered.
func detectorCount(head InvestigationHead, check *LiveCheck) string {
	s := fmt.Sprintf("The detector found %s %s.", thousands(head.Observed), head.Text)
	if check != nil && check.NotConnected {
		return s + " " + report.ApprovalUnknown
	}
	if check == nil || !check.Answered {
		return s
	}
	matched := thousands(check.Matched) + " matched signed receipts."
	if check.Matched == 1 {
		matched = "1 matched a signed receipt."
	}
	remain := thousands(check.Unexplained) + " remain unexplained."
	switch check.Unexplained {
	case 0:
		remain = "None remain unexplained."
	case 1:
		remain = "1 remains unexplained."
	}
	return s + " " + matched + " " + remain
}

// caseSignal is the signal that the case's first job froze, or nil.
func caseSignal(rec cases.CaseRecord) *cases.JobSignal {
	for _, j := range rec.Jobs {
		if j.Signal != nil {
			return j.Signal
		}
	}
	return nil
}

// noJobSource reports whether the detector's latest scheduler check of the
// case, as liveCheck picks it, found no job source connected.
func noJobSource(rec cases.CaseRecord) bool {
	c := rec.DecisionCheck
	if c == nil {
		c = rec.DetectionCheck
	}
	return c != nil && c.Status == cases.CheckNotConnected
}

// findingBasisOf is what the findings of the case rest on. The signal is
// the job's frozen signal, as the check uses it.
func findingBasisOf(rec cases.CaseRecord, rows []client.OperatorEvidence, head InvestigationHead) findingBasis {
	var signal *cases.JobSignal
	for _, j := range rec.Jobs {
		if signal == nil {
			signal = j.Signal
		}
	}
	b := findingBasis{window: head.window, noun: "activity", opened: watchTrigger(rec)}
	if rec.Incident.Baseline() {
		b.noun = "surge"
	}
	b.signal, b.known = factsSignalOf(rows, signal)
	if b.known && b.window == 0 {
		b.window = b.signal.WindowEnd.Sub(b.signal.WindowStart)
	}
	return b
}

// setInvestigationState sets the state of the job j, the runner's text and
// the source of a shown report. A job runs once its current attempt has
// made an evidence call, because only that call shows that the
// investigator works. Until then the investigator is starting, and every
// place that shows the job says so. investigationOf words what a running
// job waits for.
func setInvestigationState(inv *Investigation, rec cases.CaseRecord, j cases.JobRecord, v CaseView, answered *cases.JobResult) {
	switch {
	case j.Status == cases.JobPending && j.Result != nil:
		// The answer is in, and the detector's fixed rule decides the held page.
		setAnsweredState(inv, v, answered)
	case j.Status == cases.JobPending:
		last := lastAttemptAudit(rec, j)
		switch {
		case last == nil:
			inv.State, inv.RunnerText, inv.Pending = InvestigationDispatched, "Queued", queuedText
			inv.PendingIcon = "circle"
			if rec.Watch != nil {
				inv.Pending, inv.PendingIcon = "The investigation starts when "+watchTrigger(rec).FirstMinute()+" is over.", "clock"
			}
		case last.Action == cases.AuditJobResult:
			inv.State, inv.RunnerText = InvestigationWaiting, "Next attempt due"
			inv.Pending, inv.PendingIcon = "No answer yet. The detector runs the next attempt when it is due.", "clock"
		case inv.Calls == 0:
			inv.State, inv.RunnerText = InvestigationDispatched, "Woken at "+clockSecond(last.At)+" UTC"
			inv.Pending, inv.PendingIcon = wokenText, "working"
		default:
			inv.State, inv.RunnerText = InvestigationRunning, "Working since "+clockSecond(last.At)+" UTC"
		}
	case matchConflicted(j):
		inv.State, inv.RunnerText = InvestigationFailed, "Not woken"
		inv.SourceText = capitalized(matchConflictText)
	case j.Status == cases.JobFailed:
		inv.State, inv.RunnerText = InvestigationFailed, "Could not finish"
	case j.Status == cases.JobCancelled:
		inv.State, inv.RunnerText = InvestigationFailed, "Cancelled when the case was resolved"
	default:
		setAnsweredState(inv, v, answered)
	}
}

// setAnsweredState sets the state of a job that ended with an answer, or
// that the detector's fixed rule decided in rules-only mode. A model is
// credited only for a model report that passed the detector's check.
func setAnsweredState(inv *Investigation, v CaseView, answered *cases.JobResult) {
	switch {
	case answered == nil:
		inv.State, inv.RunnerText = InvestigationFallback, "Not woken"
		inv.SourceText = "Rules-only mode: the detector decided by its fixed rule. No model ran."
	case v.Report != nil && v.Report.Source == report.SourceModel && v.Verification == string(cases.Verified):
		inv.State, inv.Source, inv.RunnerText = InvestigationReported, string(report.SourceModel), "Model report"
		inv.Model = creditedModel(answered.ResponseModel)
		inv.ModelName = inv.Model
		if name, ok := modelNames[inv.Model]; ok {
			inv.ModelName = name
		}
	case v.Report != nil:
		inv.State, inv.Source, inv.RunnerText = InvestigationFallback, string(report.SourceDeterministic), "No model report"
		inv.SourceText = "Rule-based report: " + fallbackReason(v, answered) + "."
	case v.Triage != nil && fallbackStatus(answered) == "":
		inv.State, inv.RunnerText = InvestigationReported, "Triage done"
	case v.Triage != nil:
		inv.State, inv.RunnerText = InvestigationFallback, "No model triage"
		inv.SourceText = "Rule-based triage: " + fallbackReason(v, answered) + "."
	default:
		inv.State, inv.RunnerText = InvestigationUnchecked, "Answer not checked"
		inv.SourceText = "The detector could not check the answer, so this view shows no report."
	}
}

// fallbackStatus is the reason that the answer's trace gives for a
// fallback, or "".
func fallbackStatus(r *cases.JobResult) string {
	if r == nil {
		return ""
	}
	for _, t := range traceViews(r.Trace) {
		if t.Kind == investigator.TraceFallback {
			return t.Status
		}
	}
	return ""
}

func fallbackReason(v CaseView, r *cases.JobResult) string {
	if v.Verification == string(cases.Rejected) {
		return "the detector rejected the model's answer"
	}
	if reason, ok := fallbackReasons[fallbackStatus(r)]; ok {
		return reason
	}
	return "the model gave no accepted answer"
}

// investigationCalls groups the investigator's evidence calls by attempt,
// and each attempt by turn. It returns the batches, the choices of the
// current attempt and its calls. The calls come from the evidence
// service's ledger, or from the answer's trace while the service does not
// answer. A trace marks each model turn, so its batches are the turns,
// but a trace carries no origin, so it credits no choice.
func investigationCalls(rec cases.CaseRecord, v CaseView, rows []client.OperatorEvidence, answered *cases.JobResult,
	b findingBasis, observed int) (batches []InvestigationBatch, chosen int, current []client.OperatorEvidence) {
	batches = []InvestigationBatch{}
	if v.EvidenceError == "" {
		attempts := investigatorAttempts(rows)
		if n := len(attempts); n > 0 && !newAttemptStarted(rec, attempts[n-1]) {
			current, attempts = attempts[n-1], attempts[:n-1]
		}
		for _, a := range attempts {
			earlier, _ := attemptBatches(a, b, false, observed)
			batches = append(batches, earlier...)
		}
		latest, chosen := attemptBatches(current, b, true, observed)
		return append(batches, latest...), chosen, current
	}
	if answered == nil {
		return batches, 0, nil
	}
	turn := true
	for _, t := range traceViews(answered.Trace) {
		switch {
		case t.Kind == investigator.TraceModel:
			turn = true
		case t.Kind == investigator.TraceTool && t.Name != "" && t.Name != "rejected_calls":
			if turn || len(batches) == 0 {
				batches = append(batches, InvestigationBatch{At: t.At, Kind: batchChecks, Heading: "Checks"})
			}
			turn = false
			label, result := callLabel(t.Name, t.Status, "")
			finding, failed := statusFinding(t.Name, t.Status)
			if failed != "" {
				result = failed
			}
			k := len(batches) - 1
			batches[k].Calls = append(batches[k].Calls, InvestigationCall{Tool: t.Name, Label: label,
				Question: callQuestion(t.Name, observed), Finding: finding, Result: result, EvidenceID: t.EvidenceID, At: t.At,
				Origin: originUnknown, Need: "not recorded", Initiator: "not recorded"})
		}
	}
	return batches, 0, nil
}

// ruleCheckingText is the rule line while the detector checks for job history.
// The hold row above it names the check, so the line says only what the
// page waits for.
const ruleCheckingText = "The page waits for this check. Without job history, it goes out at once."

// investigationRule says what the detector's fixed rule does with the case's
// first page under the triage hold. investigationOf words a release at the
// deadline without a shown report.
func investigationRule(rec cases.CaseRecord) *InvestigationRule {
	d, ok := firstPage(rec.Deliveries)
	if !ok {
		return nil
	}
	switch d.TriageHold {
	case cases.TriageHeld:
		if checkingJobSource(rec, d) {
			return &InvestigationRule{State: RuleChecking, Text: ruleCheckingText}
		}
		return &InvestigationRule{State: RuleHeld, Until: optionalTime(d.TriageUntil),
			Text: "The detector holds the page until " + clockSecond(d.TriageUntil) +
				" UTC, so a late receipt can still explain the requests."}
	case cases.TriageReleased:
		switch d.TriageReason {
		case cases.TriageDeadline:
			return &InvestigationRule{State: RuleReleased, Text: "The page went out at the deadline with these findings."}
		case cases.TriageNoJobSource:
			text := "No job history is connected. The detector paged without waiting for the deadline."
			if k := rec.DetectionCheck; k != nil && k.Status == cases.CheckNotConnected {
				text = "No job history is connected. The detector paged at detection."
			}
			return &InvestigationRule{State: RuleNoJobSource, Text: text}
		}
		return &InvestigationRule{State: RuleReleased, Text: "The page went out at once. " + cases.TriageText(d.TriageReason)}
	case cases.TriageDropped:
		k := rec.DetectionCheck
		switch {
		case d.TriageReason == cases.TriageRuleExplained && k != nil && k.Accounted():
			return &InvestigationRule{State: RuleDetection,
				Text: "The detector's receipt check explains every request, so no investigation ran."}
		case explainedDrop(d):
			return &InvestigationRule{State: RuleDropped,
				Text: "A signed receipt arrived, and the detector's receipt check explained every request. No page went out."}
		}
		return &InvestigationRule{State: RuleDropped, Text: "No page went out. " + cases.TriageText(d.TriageReason)}
	}
	return nil
}

// investigationHold shows the triage hold of the case's first page.
func investigationHold(rec cases.CaseRecord) InvestigationHold {
	d, ok := firstPage(rec.Deliveries)
	switch {
	case !ok:
		return InvestigationHold{State: "none", Label: "No page is queued"}
	case watchPageHeld(rec):
		return InvestigationHold{State: "not_held", Label: "The page waits for a new approval of its recipients", Text: "held"}
	case checkingJobSource(rec, d):
		return InvestigationHold{State: "checking", Label: "The detector checks for job history", Text: "in progress"}
	case d.TriageHold == cases.TriageHeld:
		return InvestigationHold{State: "held", Label: "The detector holds the page", Until: optionalTime(d.TriageUntil),
			Text: "until " + clockSecond(d.TriageUntil) + " UTC"}
	case d.TriageHold == cases.TriageReleased:
		return InvestigationHold{State: "released", Label: "The detector released the page", At: optionalTime(d.TriageDecidedAt),
			Text: "at " + clockSecond(d.TriageDecidedAt) + " UTC"}
	case d.TriageHold == cases.TriageDropped:
		return InvestigationHold{State: "dropped", Label: "The detector dropped the page", At: optionalTime(d.TriageDecidedAt),
			Text: "at " + clockSecond(d.TriageDecidedAt) + " UTC"}
	}
	return InvestigationHold{State: "not_held", Label: "The page was not held", Text: "sent at once"}
}

// investigationNotes say what the evidence of the case cannot see: an
// evidence service that did not answer, partial scheduler coverage, and
// requests that the detector could not check, apart from those that it checked
// and found without a receipt.
func investigationNotes(v CaseView, check *LiveCheck, head InvestigationHead, batches []InvestigationBatch) []InvestigationNote {
	notes := []InvestigationNote{}
	gap := func(text string) { notes = append(notes, InvestigationNote{Tone: toneGap, Text: text}) }
	if v.EvidenceError != "" {
		gap("The evidence service did not answer, so the evidence calls shown come from the investigator's own record, if any.")
	}
	coverage := ""
	if check != nil && check.Answered {
		coverage = check.Coverage
	} else {
		for _, b := range batches {
			for _, c := range b.Calls {
				if c.Tool == report.ToolMatchJobs && c.Result == "partial" {
					coverage = string(report.CoveragePartial)
				}
			}
		}
	}
	span := "window"
	if head.window == time.Minute {
		span = "minute"
	}
	switch coverage {
	case string(report.CoveragePartial):
		gap("The scheduler has not reported the full " + span + " yet, so some approved jobs may still be missing.")
	case string(report.CoverageNone):
		gap("The scheduler has reported nothing for this " + span + " yet.")
	}
	switch {
	case check == nil:
	case check.NotConnected:
		gap("No job history is connected, so no request can be checked against approved jobs. Approval is unknown.")
	case !check.Answered:
		gap("The detector's scheduler check got no answer, so no request is checked yet.")
	case check.Unchecked > 0:
		gap(fmt.Sprintf("%s checked and matched no signed receipt. %s never checked by request ID.",
			requestCount(check.Unexplained-check.Unchecked, "was", "were"), requestCount(check.Unchecked, "was", "were")))
	}
	return notes
}

func requestCount(n int, one, many string) string {
	if n == 1 {
		return "1 request " + one
	}
	return thousands(n) + " requests " + many
}

// investigationHandoff is the outcome of the shown report, with
// the detector's own counts of the case and its first page. noSource marks a
// case without job history: no receipt can explain a request, so the
// handoff gives the case's count and the usual count, says that approval
// is unknown, and keeps a neutral title.
func investigationHandoff(rec cases.CaseRecord, v CaseView, check *LiveCheck, head InvestigationHead,
	page *InvestigationPage, noSource bool) *InvestigationHandoff {
	r := v.Report
	h := &InvestigationHandoff{State: HandoffReport, Title: "Investigator assessment", Assessment: string(r.Assessment),
		AssessmentLabel: "Needs review", Tone: toneGap, Hypotheses: []InvestigationHypothesis{},
		Words: "The investigator's words, checked by the detector."}
	if r.Source == report.SourceDeterministic {
		h.Title, h.Words = "Rule-based assessment", "The detector's rule-based text, built from the evidence."
	}
	for i, hy := range r.Hypotheses[:min(len(r.Hypotheses), maxHypotheses)] {
		limit := maxHypothesisRunes
		if i == 0 {
			limit = report.MaxTextChars
		}
		x := InvestigationHypothesis{Text: clip(hy.Text, limit), Status: string(hy.Status), Tone: "plain", Evidence: []string{}}
		if l, ok := hypothesisLabels[hy.Status]; ok {
			x.StatusLabel, x.Tone = l.label, l.tone
		}
		for _, id := range hy.Evidence {
			if evidenceIDPattern.MatchString(id) {
				x.Evidence = append(x.Evidence, id)
			}
		}
		h.Hypotheses = append(h.Hypotheses, x)
	}
	if len(r.Unknowns) > 0 {
		h.Unknown = clip(r.Unknowns[0], report.MaxTextChars)
	}
	if a, ok := assessmentLabels[r.Assessment]; ok {
		h.AssessmentLabel, h.Tone = a.label, a.tone
	}
	if label, ok := actionLabelOf(rec.Containment, r.RecommendedAction.Type); ok {
		h.Action, h.ActionLabel = string(r.RecommendedAction.Type), label
	}
	switch {
	case v.WatchReport != nil:
		watchHandoff(h, v, head)
	case v.SignIn != nil:
		h.Counts = signInCounts(head, *v.SignIn)
		h.Sentence, h.Limit = v.SignIn.Finding(), v.SignIn.Limit
		h.Detector, h.Coverage = v.SignIn.GroupedUnknowns(), v.SignIn.CoverageText()
		if len(h.Detector) > 0 || h.Coverage != "" {
			h.DetectorWords = detectorWords
		}
		// A report's unknown that repeats one of the detector's own shows once,
		// as the detector's.
		h.Unknown = ""
		for _, u := range r.Unknowns {
			if !slices.ContainsFunc(v.SignIn.DetectorUnknowns, func(w SignInUnknown) bool { return w.Text == u }) {
				h.Unknown = clip(u, report.MaxTextChars)
				break
			}
		}
	case check != nil && check.Answered:
		h.Counts = []InvestigationCount{
			{ID: "handoff-requests", Value: check.Requests, Label: "requests", Tone: "plain"},
			{ID: "handoff-matched", Value: check.Matched, Label: "matched", Tone: toneExplained},
			{ID: "handoff-unexplained", Value: check.Unexplained, Label: "unexplained",
				Tone: toneOf(check.Unexplained > 0, toneUnexplained, toneExplained)},
		}
		h.Sentence = accountSentence(check)
	default:
		h.Counts = []InvestigationCount{{ID: "handoff-requests", Value: head.Observed, Label: "requests", Tone: "plain"}}
		if noSource {
			h.Title, h.Sentence = noSourceTitle, report.ApprovalUnknown
			if s := caseSignal(rec); s != nil {
				h.Sentence = signalCount(s, noun(rec)) + " " + report.ApprovalUnknown
			}
		}
	}
	switch cases.Verification(v.Verification) {
	case cases.Verified:
		h.CheckedTone = toneHealthy
		if h.Checked == "" {
			h.Checked = "The detector independently verified the findings."
		}
	case cases.Rejected:
		h.Checked, h.CheckedTone = "The detector rejected the model's answer. This report comes from the evidence alone.", toneGap
	default:
		h.Checked, h.CheckedTone = "The detector could not check the findings.", toneGap
	}
	d, _ := firstPage(rec.Deliveries)
	switch {
	case page.State == pageHeld:
		h.State = HandoffWaiting
	case rec.Incident.State == cases.StateNeedsHuman:
		h.State = HandoffReady
		if page.State == pageAccepted {
			h.State = HandoffPaged
		}
	}
	if explainedDrop(d) && needsPerson(r.Assessment) {
		h.Differs = "The investigator's assessment differs. The detector's receipt check explained every request, so no page went out."
	}
	return h
}

// signInCounts are the counts of a sign-in handoff: the failed sign-ins of
// the case window, the sessions that started in it and the sessions that
// the investigator followed.
func signInCounts(head InvestigationHead, s SignInView) []InvestigationCount {
	review := 0
	if s.ReviewSession != "" {
		review = 1
	}
	return []InvestigationCount{
		{ID: "handoff-failed", Value: head.Observed, Label: "failed sign-ins", Tone: "plain"},
		{ID: "handoff-sessions", Value: s.SessionsStarted, Label: "sessions started", Tone: "plain"},
		{ID: "handoff-followed", Value: len(s.Followed), Label: "followed", Tone: "plain"},
		{ID: "handoff-review", Value: review, Label: "to review", Tone: toneOf(review > 0, toneUnexplained, toneExplained)},
	}
}

// accountSentence says how many of the case's requests signed jobs account
// for, by the detector's own check.
func accountSentence(check *LiveCheck) string {
	switch check.Unexplained {
	case 0:
		return fmt.Sprintf("Signed jobs account for all %s.", requestWord(check.Requests))
	case 1:
		return fmt.Sprintf("Signed jobs account for %s of %s. The remaining 1 needs investigation.", thousands(check.Matched),
			requestWord(check.Requests))
	}
	return fmt.Sprintf("Signed jobs account for %s of %s. The remaining %s need investigation.", thousands(check.Matched),
		requestWord(check.Requests), thousands(check.Unexplained))
}

// unconfirmedPage says that a channel's service may have delivered a page.
const unconfirmedPage = "The service answered, but the configured receipt or ok value was missing. The page may have arrived."

// investigationPage says what happened to the case's first page. The detector
// sees only its own outbox and the notifier's answer, so the text names
// the notifier Sprite and claims nothing else about it.
func investigationPage(rec cases.CaseRecord, notifier string) *InvestigationPage {
	d, ok := firstPage(rec.Deliveries)
	switch {
	case !ok:
		return &InvestigationPage{State: pageNone, Text: "No page is queued.", Tone: "plain"}
	case watchPageHeld(rec):
		return &InvestigationPage{State: pageHeld, Text: "The page waits for a new approval of its recipients.", Tone: "plain"}
	case d.TriageHold == cases.TriageHeld:
		return &InvestigationPage{State: pageHeld, Text: "Paging on-call when the hold ends.", Tone: "plain"}
	case d.TriageHold == cases.TriageDropped && explainedDrop(d):
		return &InvestigationPage{State: pageNotSent, Text: "No page sent. Approved, signed work explains every request.",
			Tone: toneExplained}
	case d.TriageHold == cases.TriageDropped:
		return &InvestigationPage{State: pageNotSent, Text: "No page sent. " + cases.TriageText(d.TriageReason), Tone: "plain"}
	case d.Status == cases.DeliveryAccepted:
		t, _ := auditTime(rec, cases.AuditDeliveryResult, d.Key(), "accepted", true)
		return &InvestigationPage{State: pageAccepted, Text: "Page accepted " + clockSecond(t) + " UTC", Tone: toneHealthy,
			At: optionalTime(t)}
	case d.MayHaveArrived():
		return &InvestigationPage{State: pageFailed, Tone: toneUnexplained, Text: unconfirmedPage}
	case d.Status == cases.DeliveryFailed:
		return &InvestigationPage{State: pageFailed, Tone: toneUnexplained,
			Text: fmt.Sprintf("The page failed after %d attempts. No person got it.", d.Attempts)}
	}
	p := &InvestigationPage{State: pageSending, Text: "Sending page", Tone: "plain", Sprite: notifier}
	if notifier != "" {
		p.Text = "Sending page on Fly Sprite"
	}
	return p
}

// dropEarlierAttempts keeps the batches of the current attempt only.
func (inv *Investigation) dropEarlierAttempts() {
	inv.Batches = slices.DeleteFunc(inv.Batches, func(b InvestigationBatch) bool { return b.Earlier })
}

// HandoffState is the state of the handoff, or none.
func (inv *Investigation) HandoffState() string {
	if inv.Handoff == nil {
		return "none"
	}
	return inv.Handoff.State
}

// AssessmentState is the assessment of the shown report, or none.
func (inv *Investigation) AssessmentState() string {
	if inv.Handoff == nil {
		return "none"
	}
	return inv.Handoff.Assessment
}

// Icon names the symbol of a call's result.
func (c InvestigationCall) Icon() string {
	switch c.Result {
	case "ok":
		return "check"
	case "failed":
		return "x-circle"
	}
	return "gap"
}

// callOutcomes word each result of a call for the record on the case page.
var callOutcomes = map[string]string{
	"ok": "Answered", "partial": "Partial answer", "missing": "No evidence", "failed": "Failed", "other": "Another window",
}

// Outcome words the call's result.
func (c InvestigationCall) Outcome() string { return callOutcomes[c.Result] }

// Icon names the symbol of a note's tone.
func (n InvestigationNote) Icon() string {
	if n.Tone == toneHealthy {
		return "check-circle"
	}
	return "gap"
}
