package watchman

import (
	_ "embed"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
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
// hypotheses of a shown report. Those are the investigator's words only
// when Watchman's check verified its report, and they are clipped. The
// model's other choices show only through fixed labels of the checked
// enums.
type Investigation struct {
	// State is none, dispatched, running, waiting, reported, fallback,
	// unchecked or failed. A job runs only after its first evidence call:
	// until then it is dispatched.
	State string `json:"state"`
	// Head is the case's count, frozen by its job.
	Head InvestigationHead `json:"head"`
	Hold InvestigationHold `json:"hold"`
	// Runner names where the investigator runs, Sprite the investigator
	// Sprite's name from the config, and RunnerText the job's state.
	Runner     string `json:"runner"`
	Sprite     string `json:"sprite,omitempty"`
	RunnerText string `json:"runner_text"`
	// Model is the model that wrote the shown report. It is set only for
	// a report from the model that passed Watchman's check.
	Model string `json:"model,omitempty"`
	// Source is model or deterministic once a report shows, and
	// SourceText labels a rule-based report.
	Source     string `json:"source,omitempty"`
	SourceText string `json:"source_text,omitempty"`
	// Batches are the finished evidence calls, grouped by the calls that
	// reached the evidence service together, oldest first. Calls counts
	// them.
	Batches []InvestigationBatch `json:"batches"`
	Calls   int                  `json:"calls"`
	// Pending says what the job waits for while it runs, or is empty.
	Pending string `json:"pending,omitempty"`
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
// requests in its window, and the usual count, or nil while the baseline
// did not know it.
type InvestigationHead struct {
	Observed  int    `json:"observed"`
	Text      string `json:"text"`
	Usual     *int   `json:"usual"`
	UsualText string `json:"usual_text"`
	window    time.Duration
}

// InvestigationHold is the triage hold of the case's first page. State is
// none, held, released, dropped or not_held. Until is the deadline while
// the page is held, and At the time the hold ended. Text is the value
// beside the label; while the page is held, the page's script replaces it
// with the time left.
type InvestigationHold struct {
	State string     `json:"state"`
	Label string     `json:"label"`
	Until *time.Time `json:"until,omitempty"`
	At    *time.Time `json:"at,omitempty"`
	Text  string     `json:"text"`
}

// InvestigationBatch is the evidence calls that reached the evidence
// service together.
type InvestigationBatch struct {
	At    time.Time           `json:"at"`
	Calls []InvestigationCall `json:"calls"`
}

// InvestigationCall is one finished evidence call, without its arguments
// or data. Result is ok, partial, missing or failed.
type InvestigationCall struct {
	Tool       string    `json:"tool"`
	Label      string    `json:"label"`
	Result     string    `json:"result"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	At         time.Time `json:"at"`
}

// InvestigationNote is one limit of the evidence. Tone is gap, or healthy
// for a feed that Watchman verified.
type InvestigationNote struct {
	Tone string `json:"tone"`
	Text string `json:"text"`
}

// InvestigationHandoff is the outcome of a shown report. State is ready
// while a person must review the case, paged once the notifier's provider
// accepted its page, and report when no person must act. Counts are
// Watchman's own, from its scheduler check of this case. Hypotheses are
// the report's first ones, and Words says whose words they are.
type InvestigationHandoff struct {
	State           string                    `json:"state"`
	Title           string                    `json:"title"`
	Assessment      string                    `json:"assessment"`
	AssessmentLabel string                    `json:"assessment_label"`
	Tone            string                    `json:"tone"`
	Counts          []InvestigationCount      `json:"counts"`
	Action          string                    `json:"action,omitempty"`
	ActionLabel     string                    `json:"action_label,omitempty"`
	Checked         string                    `json:"checked"`
	CheckedTone     string                    `json:"checked_tone"`
	Hypotheses      []InvestigationHypothesis `json:"hypotheses"`
	Words           string                    `json:"words,omitempty"`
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

// The states of an InvestigationHandoff.
const (
	HandoffReport = "report"
	HandoffReady  = "ready"
	HandoffPaged  = "paged"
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
	// explanations short enough for the live view.
	maxHypotheses      = 3
	maxHypothesisRunes = 180
)

// hypothesisLabels name each hypothesis status, with the tone of its
// meaning for the case.
var hypothesisLabels = map[report.HypothesisStatus]struct{ label, tone string }{
	report.HypothesisSupported:    {"Supported", "plain"},
	report.HypothesisContradicted: {"Contradicted", "plain"},
	report.HypothesisOpen:         {"Open", toneGap},
}

// creditedModel returns name when a view may show it: a short model ID of
// plain characters, and otherwise "". The name comes from a provider's
// response, through the investigator, so Watchman trusts neither.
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
	report.ToolMatchJobs:         {"Matched requests to scheduled jobs", "No scheduler receipts available"},
	report.ToolSummarizeExposure: {"Checked what the requests returned", "No access ledger available"},
	report.ToolCheckAdvisory:     {"Checked provider notices", "No provider notice available"},
	report.ToolLinkRequest:       {"Linked the request to a job", "No gateway or scheduler record available"},
	report.ToolJobActivity:       {"Checked the job's activity", "No job activity available"},
	report.ToolOwnershipHistory:  {"Checked who changed the code", "No change history available"},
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
}

// actionLabels name each recommended action.
var actionLabels = map[report.ActionType]string{
	report.ActionReviewSuspension:       "Review suspending and rotating the credential.",
	report.ActionReviewProviderGuidance: "Review the provider's guidance for the credential.",
	report.ActionPreserveAndEscalate:    "Preserve the evidence and escalate the case.",
	report.ActionObserve:                "Keep watching the credential. No action is needed now.",
}

// caseHead is the head of an investigation from the case's job: the
// frozen count of its window, and the usual count when the job froze one.
func caseHead(rec cases.CaseRecord) InvestigationHead {
	for _, j := range rec.Jobs {
		if s := j.Signal; s != nil {
			var usual *int
			if s.ExpectedRequests > 0 {
				n := s.ExpectedRequests
				usual = &n
			}
			return investigationHead(s.Reads, usual, s.Window)
		}
	}
	return investigationHead(rec.Incident.BaselineMembers, nil, 0)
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
		h.UsualText = fmt.Sprintf("Usual %d", *usual)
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

// investigationOf builds the investigation of a case from its record and
// its view, or returns nil for a case without a job.
func investigationOf(rec cases.CaseRecord, v CaseView, head InvestigationHead, sprites spriteNames) *Investigation {
	if len(rec.Jobs) == 0 {
		return nil
	}
	inv := &Investigation{Head: head, Hold: investigationHold(rec), Runner: investigatorRunner, Sprite: sprites.investigator,
		Batches: []InvestigationBatch{}, Notes: []InvestigationNote{}, Page: investigationPage(rec, sprites.notifier)}
	j := rec.Jobs[len(rec.Jobs)-1]
	var answered *cases.JobResult
	for _, job := range rec.Jobs {
		if job.Result != nil {
			answered = job.Result
		}
	}
	inv.Batches, inv.Calls = investigationCalls(v, answered)
	setInvestigationState(inv, rec, j, v, answered)
	check := liveCheck(rec)
	inv.Notes = investigationNotes(v, check, head, inv.Batches)
	if v.Report != nil && answered != nil {
		inv.Handoff = investigationHandoff(rec, v, check, head, inv.Page)
	}
	return inv
}

// setInvestigationState sets the state of the job j, the runner's text and
// the source of a shown report. A job runs once it has made an evidence
// call, because only that call shows that the investigator works.
func setInvestigationState(inv *Investigation, rec cases.CaseRecord, j cases.JobRecord, v CaseView, answered *cases.JobResult) {
	switch j.Status {
	case cases.JobPending:
		var last *cases.AuditEntry
		for i, a := range rec.Audit {
			if (a.Action == cases.AuditJobClaimed || a.Action == cases.AuditJobResult) && !a.At.Before(j.CreatedAt) {
				last = &rec.Audit[i]
			}
		}
		switch {
		case last == nil:
			inv.State, inv.RunnerText, inv.Pending = InvestigationDispatched, "Queued", "Queued. The investigator has not started."
		case last.Action == cases.AuditJobResult:
			inv.State, inv.RunnerText = InvestigationWaiting, "Next attempt due"
			inv.Pending = "No answer yet. Watchman runs the next attempt when it is due."
		case inv.Calls == 0:
			inv.State, inv.RunnerText = InvestigationDispatched, "Started at "+clockSecond(last.At)+" UTC"
			inv.Pending = "Waiting for the first evidence call."
		default:
			inv.State, inv.RunnerText = InvestigationRunning, "Working since "+clockSecond(last.At)+" UTC"
			inv.Pending = "Waiting for the next result."
		}
	case cases.JobFailed:
		inv.State, inv.RunnerText = InvestigationFailed, "Could not finish"
	case cases.JobCancelled:
		inv.State, inv.RunnerText = InvestigationFailed, "Cancelled when the case was resolved"
	default:
		setAnsweredState(inv, v, answered)
	}
}

// setAnsweredState sets the state of a job that ended with an answer, or
// that Watchman's fixed rule decided in rules-only mode. A model is
// credited only for a model report that passed Watchman's check.
func setAnsweredState(inv *Investigation, v CaseView, answered *cases.JobResult) {
	switch {
	case answered == nil:
		inv.State, inv.RunnerText = InvestigationFallback, "Not woken"
		inv.SourceText = "Rules-only mode: Watchman decided by its fixed rule. No model ran."
	case v.Report != nil && v.Report.Source == report.SourceModel && v.Verification == string(cases.Verified):
		inv.State, inv.Source, inv.RunnerText = InvestigationReported, string(report.SourceModel), "Model report"
		inv.Model = creditedModel(answered.ResponseModel)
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
		inv.SourceText = "Watchman could not check the answer, so this view shows no report."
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
		return "Watchman rejected the model's answer"
	}
	if reason, ok := fallbackReasons[fallbackStatus(r)]; ok {
		return reason
	}
	return "the model gave no accepted answer"
}

// investigationCalls groups the investigator's evidence calls. They come
// from the evidence service, or from the answer's trace while the service
// does not answer. A trace marks each model turn, so its batches are the
// turns.
func investigationCalls(v CaseView, answered *cases.JobResult) ([]InvestigationBatch, int) {
	batches := []InvestigationBatch{}
	n := 0
	add := func(c InvestigationCall, split bool) {
		if k := len(batches); k == 0 || split {
			batches = append(batches, InvestigationBatch{At: c.At})
		}
		k := len(batches) - 1
		batches[k].Calls = append(batches[k].Calls, c)
		n++
	}
	if v.EvidenceError == "" {
		for _, e := range v.Evidence {
			if e.Kind != evidenceKindTool {
				continue
			}
			label, result := callLabel(e.Tool, e.Status, e.Coverage)
			split := len(batches) > 0 && e.CollectedAt.Sub(batches[len(batches)-1].At) >= batchSpread
			add(InvestigationCall{Tool: e.Tool, Label: label, Result: result, EvidenceID: e.EvidenceID, At: e.CollectedAt}, split)
		}
		return batches, n
	}
	if answered == nil {
		return batches, n
	}
	turn := true
	for _, t := range traceViews(answered.Trace) {
		switch {
		case t.Kind == investigator.TraceModel:
			turn = true
		case t.Kind == investigator.TraceTool && t.Name != "" && t.Name != "rejected_calls":
			label, result := callLabel(t.Name, t.Status, "")
			add(InvestigationCall{Tool: t.Name, Label: label, Result: result, EvidenceID: t.EvidenceID, At: t.At}, turn)
			turn = false
		}
	}
	return batches, n
}

// investigationHold shows the triage hold of the case's first page.
func investigationHold(rec cases.CaseRecord) InvestigationHold {
	d, ok := firstPage(rec.Deliveries)
	switch {
	case !ok:
		return InvestigationHold{State: "none", Label: "No page is queued"}
	case d.TriageHold == cases.TriageHeld:
		return InvestigationHold{State: "held", Label: "Watchman held the page", Until: optionalTime(d.TriageUntil),
			Text: "until " + clockSecond(d.TriageUntil) + " UTC"}
	case d.TriageHold == cases.TriageReleased:
		return InvestigationHold{State: "released", Label: "Watchman released the page", At: optionalTime(d.TriageDecidedAt),
			Text: "at " + clockSecond(d.TriageDecidedAt) + " UTC"}
	case d.TriageHold == cases.TriageDropped:
		return InvestigationHold{State: "dropped", Label: "Watchman dropped the page", At: optionalTime(d.TriageDecidedAt),
			Text: "at " + clockSecond(d.TriageDecidedAt) + " UTC"}
	}
	return InvestigationHold{State: "not_held", Label: "The page was not held", Text: "sent at once"}
}

// investigationNotes say what the evidence of the case cannot see: an
// evidence service that did not answer, partial scheduler coverage, and
// requests that Watchman could not check, apart from those that it checked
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
	case !check.Answered:
		gap("Watchman's scheduler check got no answer, so no request is checked yet.")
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
	return fmt.Sprintf("%d requests %s", n, many)
}

// investigationHandoff is the outcome of the shown report, with
// Watchman's own counts of the case and its first page.
func investigationHandoff(rec cases.CaseRecord, v CaseView, check *LiveCheck, head InvestigationHead,
	page *InvestigationPage) *InvestigationHandoff {
	r := v.Report
	h := &InvestigationHandoff{State: HandoffReport, Title: "Investigator assessment", Assessment: string(r.Assessment),
		AssessmentLabel: "Needs review", Tone: toneGap, Hypotheses: []InvestigationHypothesis{},
		Words: "The investigator's words, checked by Watchman."}
	if r.Source == report.SourceDeterministic {
		h.Title, h.Words = "Rule-based assessment", "Watchman's rule-based text, built from the evidence."
	}
	for _, hy := range r.Hypotheses[:min(len(r.Hypotheses), maxHypotheses)] {
		x := InvestigationHypothesis{Text: clip(hy.Text, maxHypothesisRunes), Status: string(hy.Status), Tone: "plain",
			Evidence: []string{}}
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
	if a, ok := assessmentLabels[r.Assessment]; ok {
		h.AssessmentLabel, h.Tone = a.label, a.tone
	}
	if label, ok := actionLabels[r.RecommendedAction.Type]; ok {
		h.Action, h.ActionLabel = string(r.RecommendedAction.Type), label
	}
	switch {
	case check != nil && check.Answered:
		h.Counts = []InvestigationCount{
			{ID: "handoff-requests", Value: check.Requests, Label: "requests", Tone: "plain"},
			{ID: "handoff-matched", Value: check.Matched, Label: "matched", Tone: toneExplained},
			{ID: "handoff-unexplained", Value: check.Unexplained, Label: "unexplained",
				Tone: toneOf(check.Unexplained > 0, toneUnexplained, toneExplained)},
		}
	default:
		h.Counts = []InvestigationCount{{ID: "handoff-requests", Value: head.Observed, Label: "requests", Tone: "plain"}}
	}
	switch cases.Verification(v.Verification) {
	case cases.Verified:
		h.Checked, h.CheckedTone = "Watchman independently verified the findings.", toneHealthy
	case cases.Rejected:
		h.Checked, h.CheckedTone = "Watchman rejected the model's answer. This report comes from the evidence alone.", toneGap
	default:
		h.Checked, h.CheckedTone = "Watchman could not check the findings.", toneGap
	}
	if rec.Incident.State == cases.StateNeedsHuman {
		h.State = HandoffReady
		if page.State == pageAccepted {
			h.State = HandoffPaged
		}
	}
	return h
}

// investigationPage says what happened to the case's first page. Watchman
// sees only its own outbox and the notifier's answer, so the text names
// the notifier Sprite and claims nothing else about it.
func investigationPage(rec cases.CaseRecord, notifier string) *InvestigationPage {
	d, ok := firstPage(rec.Deliveries)
	switch {
	case !ok:
		return &InvestigationPage{State: pageNone, Text: "No page is queued.", Tone: "plain"}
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

// Icon names the symbol of a note's tone.
func (n InvestigationNote) Icon() string {
	if n.Tone == toneHealthy {
		return "check-circle"
	}
	return "gap"
}
