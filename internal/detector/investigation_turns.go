package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The origins of a call, as the data-origin hook of the views names them.
const (
	originFirst    = "first"
	originRequired = "required"
	originChosen   = "chosen"
	originFurther  = "further"
	originFallback = "fallback"
	originUnknown  = "unknown"
)

// The kinds of an InvestigationBatch.
const (
	batchTurn     = "turn"
	batchFallback = "fallback"
	batchChecks   = "checks"
)

const (
	initiatorModel    = "model"
	initiatorFallback = "fallback"
	needRequired      = "required"
	needPrescribed    = "prescribed"
	needOptional      = "optional"
	// maxOriginTurn bounds the turn of an origin. A recipe allows a few
	// model turns, so a larger number is not a turn of this job.
	maxOriginTurn = 32
)

// The surge prompts that only evidence rows of earlier cases name.
// promptExpertV5 named every call and left none to the model.
const (
	promptExpertV5 = "expert.v5"
	promptExpertV6 = "expert.v6"
)

// expertV6Choices are the tools that promptExpertV6 left to the model.
var expertV6Choices = []string{report.ToolGetDeployment, report.ToolIdentityHistory}

// originPrompts are the prompt versions that an origin may name.
var originPrompts = map[string]bool{
	promptExpertV5: true, promptExpertV6: true, investigator.PromptExpert: true,
	"guard.v4": true, "access.v4": true, investigator.PromptSignIn: true, "signin.v1": true, investigator.PromptWatch: true,
}

// callOrigin is an origin that passed checkedOrigin.
type callOrigin struct {
	turn                    int
	initiator, need, prompt string
}

// checkedOrigin returns the origin of a call when every value is one that
// the detector knows and the values agree. The evidence service stores what
// the investigator sent, so any other origin counts as none.
func checkedOrigin(o *client.Origin) (callOrigin, bool) {
	if o == nil || !originPrompts[o.Prompt] || o.Turn < 0 || o.Turn > maxOriginTurn {
		return callOrigin{}, false
	}
	switch {
	case o.Initiator == initiatorFallback && o.Turn == 0 && o.Need == needRequired:
	case o.Initiator == initiatorModel && o.Turn > 0 &&
		(o.Need == needRequired || o.Need == needPrescribed || o.Need == needOptional):
	default:
		return callOrigin{}, false
	}
	return callOrigin{turn: o.Turn, initiator: o.Initiator, need: o.Need, prompt: o.Prompt}, true
}

// chosenByModel reports a call that the model chose: an optional call of a
// tool that the prompt version leaves to the model.
func chosenByModel(o callOrigin, tool string) bool {
	choices := investigator.OptionalTools(o.prompt)
	if o.prompt == promptExpertV6 {
		choices = expertV6Choices
	}
	return o.initiator == initiatorModel && o.need == needOptional && slices.Contains(choices, tool)
}

// callQuestions are the fixed questions that each evidence tool answers.
// match_jobs asks about the signal's count, so its question is built.
var callQuestions = map[string]string{
	report.ToolCompareActivity:   "How unusual is this?",
	report.ToolGetDeployment:     "Could a deployment explain the change?",
	report.ToolIdentityHistory:   "Did the credential's permissions change?",
	report.ToolSummarizeExposure: "What did the responses return?",
	report.ToolCheckAdvisory:     "Does a provider notice apply?",
	report.ToolLinkRequest:       "Which job, if any, sent the request?",
	report.ToolJobActivity:       "What else did the job do?",
	report.ToolOwnershipHistory:  "Who changed the job's code?",

	report.ToolCompareResponseShape: "Did the usual reads stop, or did a second pattern appear beside them?",
	report.ToolSessionsStarted:      "Which sessions started during the surge?",
	report.ToolSessionActivity:      "What did this session do, and is it new for its account?",
	report.ToolSummarizeRequests:    "What happened in one period?",
	report.ToolComparePeriods:       "What is new against the earlier periods?",
}

// accessTools are the tools of the access recipe.
var accessTools = []string{report.ToolLinkRequest, report.ToolJobActivity, report.ToolOwnershipHistory}

func callQuestion(tool string, observed int) string {
	switch {
	case tool == report.ToolMatchJobs && observed == 1:
		return "Could an approved job explain the request?"
	case tool == report.ToolMatchJobs && observed > 1:
		return fmt.Sprintf("Could approved jobs explain all %s requests?", thousands(observed))
	case tool == report.ToolMatchJobs:
		return "Could approved jobs explain the requests?"
	}
	if q, ok := callQuestions[tool]; ok {
		return q
	}
	return "Ran an evidence query"
}

// findingBasis is what the findings of a case rest on: the signal, its
// count and its window, and the word for what opened the case.
type findingBasis struct {
	signal report.Signal
	known  bool
	window time.Duration
	noun   string
	// opened is what opened the case of a watch.
	opened requestset.Trigger
}

// span names the signal window in a finding: "minute" or "window".
func (b findingBasis) span() string {
	if b.window == time.Minute {
		return "minute"
	}
	return "window"
}

// rate names the length of the signal window after a count, such as "a
// minute" or "in 5 minutes".
func (b findingBasis) rate() string {
	if b.window == time.Minute {
		return "a minute"
	}
	if w := windowWords(b.window); w != "" {
		return "in " + w
	}
	return "in the window"
}

// statusFinding is the finding of a call that brought no answer to read,
// with its result. It is empty for an answer.
func statusFinding(tool, status string) (finding, result string) {
	switch status {
	case "ok":
		return "", ""
	case "ambiguous":
		if tool == report.ToolCheckAdvisory {
			return "", ""
		}
	case "missing":
		if l, ok := callLabels[tool]; ok {
			return l.missing + ".", "missing"
		}
		return "No evidence for this question.", "missing"
	case "denied":
		return "The evidence service refused the query.", "failed"
	case "timeout":
		return "The query timed out.", "failed"
	case statusDiffers:
		return answerDiffers, "failed"
	}
	return "The query got no usable answer.", "failed"
}

// rowFinding is the finding of one evidence row, from the fact that
// report.BuildFacts makes of the row alone, so the views decide facts as
// the check does. A row for another window stays citable, but its
// finding says so. A finding holds only fixed text and counts.
func rowFinding(r client.OperatorEvidence, b findingBasis) (finding, result string) {
	if finding, result = statusFinding(r.Tool, r.Status); result != "" {
		return finding, result
	}
	_, result = callLabel(r.Tool, r.Status, r.Coverage)
	if sessionTool(r.Tool) {
		if finding = sessionFinding(r); finding == "" {
			return "The answer could not be read.", "failed"
		}
		return finding, result
	}
	if requestTool(r.Tool) {
		if finding, result = requestFinding(r, b.opened); finding == "" {
			return "The answer could not be read.", "failed"
		}
		return finding, result
	}
	if !b.known || !factTool(r.Tool) {
		return "", result
	}
	items := evidenceItems([]client.OperatorEvidence{r})
	f := report.BuildFacts(b.signal, items)
	if text, res, ok := factFinding(r, f, b); ok {
		return text, res
	}
	items[0].WindowStart, items[0].WindowEnd = b.signal.WindowStart, b.signal.WindowEnd
	if _, _, ok := factFinding(r, report.BuildFacts(b.signal, items), b); ok {
		return fmt.Sprintf("This answer is for another window, not the signal %s.", b.span()), "other"
	}
	return "The answer could not be read.", "failed"
}

// factTool reports a tool whose answer report.BuildFacts can make a fact.
func factTool(tool string) bool {
	return slices.ContainsFunc(topicRules, func(t topicRule) bool { return t.tool == tool })
}

// factFinding words the fact that f holds for the row's tool. It reports
// false when f holds none.
func factFinding(r client.OperatorEvidence, f report.Facts, b findingBasis) (string, string, bool) {
	switch r.Tool {
	case report.ToolMatchJobs:
		if f.Jobs == nil {
			return "", "", false
		}
		text, result := jobsFinding(*f.Jobs, b)
		return text, result, true
	case report.ToolCompareActivity:
		if f.Activity == nil {
			return "", "", false
		}
		if n := f.Activity.Expected; n > 0 {
			return fmt.Sprintf("The credential usually makes %s %s.", requestWord(n), b.rate()), "ok", true
		}
		return fmt.Sprintf("The credential usually makes no requests %s.", b.rate()), "ok", true
	case report.ToolGetDeployment:
		if f.Deployment == nil {
			return "", "", false
		}
		n, near := f.Deployment.ReleasesInWindow, grantSpan(r)
		switch n {
		case 0:
			return "No release " + near + ".", "ok", true
		case 1:
			return "1 release " + near + ".", "ok", true
		}
		return fmt.Sprintf("%s releases %s.", thousands(n), near), "ok", true
	case report.ToolIdentityHistory:
		if f.Identity == nil {
			return "", "", false
		}
		switch n := f.Identity.ScopeChanges; n {
		case 0:
			return "No scope changes recorded.", "ok", true
		case 1:
			return "1 scope change " + grantSpan(r) + ".", "ok", true
		default:
			return fmt.Sprintf("%s scope changes %s.", thousands(n), grantSpan(r)), "ok", true
		}
	case report.ToolSummarizeExposure:
		if f.Exposure == nil {
			return "", "", false
		}
		if f.Exposure.DistinctRecords == nil {
			return "Some responses did not list their records.", "partial", true
		}
		n := *f.Exposure.DistinctRecords
		records := "distinct records"
		if n == 1 {
			records = "distinct record"
		}
		return fmt.Sprintf("%s %s in the %s, approved requests included.", thousands(n), records, b.span()), "ok", true
	case report.ToolCompareResponseShape:
		if f.Shape == nil {
			return "", "", false
		}
		text, partial := shapeFinding(*f.Shape)
		if partial || r.Coverage != "complete" {
			return text, "partial", true
		}
		return text, "ok", true
	case report.ToolCheckAdvisory:
		switch a := f.Advisory; {
		case a == nil:
			return "", "", false
		case a.Several:
			return "Several notices may apply.", "partial", true
		case a.Applies:
			return "A provider notice applies.", "ok", true
		}
		return "No provider notice applies.", "ok", true
	}
	return "", "", false
}

// jobsFinding words a match_jobs fact. Only complete coverage lets the
// finding say that the scheduler covered the window.
func jobsFinding(j report.Jobs, b findingBasis) (string, string) {
	var text string
	switch total := j.Matched + j.Unmatched; {
	case total == 0:
		text = fmt.Sprintf("No requests in the %s.", b.span())
	case j.Matched == 0:
		text = "None matched."
	case j.Unmatched == 0:
		text = fmt.Sprintf("All %s matched.", thousands(total))
	default:
		text = fmt.Sprintf("Only %s matched.", thousands(j.Matched))
	}
	switch j.Coverage {
	case report.CoverageComplete:
		return text + " The scheduler covered the whole " + b.span() + ".", "ok"
	case report.CoveragePartial:
		return text + " The scheduler reported only part of the " + b.span() + ".", "partial"
	}
	return text + " The scheduler reported nothing for the " + b.span() + ".", "partial"
}

// grantSpan names the window that a tool without a window of its own used:
// the window of the job's grant, as the evidence service stored it.
func grantSpan(r client.OperatorEvidence) string {
	start, end := effectiveWindow(r.Request)
	if start.IsZero() || end.IsZero() {
		return "near the window"
	}
	return "from " + clockMinute(start) + " to " + clockMinute(end) + " UTC"
}

func requestWord(n int) string {
	if n == 1 {
		return "1 request"
	}
	return thousands(n) + " requests"
}

// investigatorAttempts groups the investigator's calls by the grant that
// they carried. Every dispatch attempt mints its own grant, so each group
// is one attempt. The groups keep the order of their first calls in the
// ledger.
func investigatorAttempts(rows []client.OperatorEvidence) [][]client.OperatorEvidence {
	var out [][]client.OperatorEvidence
	index := map[string]int{}
	for _, r := range rows {
		if r.Kind != evidenceKindTool {
			continue
		}
		i, ok := index[r.GrantJTI]
		if !ok {
			i = len(out)
			index[r.GrantJTI] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], r)
	}
	return out
}

// newAttemptStarted reports a pending job whose latest claim came after
// the first call of the latest attempt: the claim started an attempt that
// has made no call yet. The attempts and the backoff between them last
// seconds, so the clocks of the detector and the evidence service agree well
// enough here.
func newAttemptStarted(rec cases.CaseRecord, latest []client.OperatorEvidence) bool {
	if len(rec.Jobs) == 0 || len(latest) == 0 {
		return false
	}
	j := rec.Jobs[len(rec.Jobs)-1]
	if j.Status != cases.JobPending {
		return false
	}
	last := lastAttemptAudit(rec, j)
	return last != nil && last.Action == cases.AuditJobClaimed && last.At.After(latest[0].CollectedAt)
}

// lastAttemptAudit is the latest claim or result of the job j, or nil.
func lastAttemptAudit(rec cases.CaseRecord, j cases.JobRecord) *cases.AuditEntry {
	var last *cases.AuditEntry
	for i, a := range rec.Audit {
		if (a.Action == cases.AuditJobClaimed || a.Action == cases.AuditJobResult) && !a.At.Before(j.CreatedAt) {
			last = &rec.Audit[i]
		}
	}
	return last
}

// attemptBatches groups the calls of one attempt by the model turn that
// asked for them. Calls without an origin keep the grouping by time, and
// never count as a choice. Only the current attempt credits choices, and
// only the first call of a tool in it, so a retry is never a choice. Each
// session that session_activity follows is a choice of its own, and so is
// each different query of a request tool.
func attemptBatches(rows []client.OperatorEvidence, b findingBasis, current bool, observed int) ([]InvestigationBatch, int) {
	var batches []InvestigationBatch
	byKey := map[string]int{}
	called := map[string]bool{}
	timed := -1
	chosen := 0
	for _, r := range rows {
		o, ok := checkedOrigin(r.Origin)
		c := investigationCall(r, b, observed)
		k := -1
		switch {
		case !ok:
			if timed >= 0 && timed == len(batches)-1 && r.CollectedAt.Sub(batches[timed].At) < batchSpread {
				k = timed
			} else {
				batches = append(batches, InvestigationBatch{At: r.CollectedAt, Kind: batchChecks})
				k = len(batches) - 1
				timed = k
			}
		default:
			c.Turn, c.Need, c.Initiator = o.turn, needText(o, r.Tool), initiatorText(o.initiator)
			key, kind := fmt.Sprintf("turn-%d", o.turn), batchTurn
			if o.initiator == initiatorFallback {
				key, kind = initiatorFallback, batchFallback
			}
			var found bool
			if k, found = byKey[key]; !found {
				batches = append(batches, InvestigationBatch{At: r.CollectedAt, Kind: kind, Turn: o.turn, prompt: o.prompt})
				k = len(batches) - 1
				byKey[key] = k
			}
			c.Origin = callOriginOf(o, current && !called[choiceKey(r)] && chosenByModel(o, r.Tool))
		}
		if c.Origin == originChosen {
			chosen++
		}
		called[choiceKey(r)] = true
		batches[k].Calls = append(batches[k].Calls, c)
	}
	for i := range batches {
		batches[i].Heading = batchHeading(batches[i])
		if !current {
			batches[i].Earlier = true
			batches[i].Heading = "Earlier attempt - " + batches[i].Heading
		}
	}
	return batches, chosen
}

// choiceKey names what a call chose: its tool, for session_activity also
// the session that it followed, and for a request tool also its query.
func choiceKey(r client.OperatorEvidence) string {
	if requestTool(r.Tool) {
		return r.Tool + " " + string(callArgs(r))
	}
	if r.Tool != report.ToolSessionActivity {
		return r.Tool
	}
	var req struct {
		Args struct {
			SessionRef string `json:"session_ref"`
		} `json:"args"`
	}
	_ = json.Unmarshal(r.Request, &req)
	return r.Tool + " " + req.Args.SessionRef
}

// investigationCall is one call of the ledger as the views show it.
func investigationCall(r client.OperatorEvidence, b findingBasis, observed int) InvestigationCall {
	label, _ := callLabel(r.Tool, r.Status, r.Coverage)
	finding, result := rowFinding(r, b)
	question := callQuestion(r.Tool, observed)
	if requestTool(r.Tool) {
		question = requestQuestion(r, nil, b.opened)
	}
	return InvestigationCall{Tool: r.Tool, Label: label, Question: question, Finding: finding,
		Result: result, EvidenceID: r.EvidenceID, At: r.CollectedAt, Origin: originUnknown, Need: "not recorded",
		Initiator: "not recorded"}
}

func callOriginOf(o callOrigin, chosen bool) string {
	switch {
	case o.initiator == initiatorFallback:
		return originFallback
	case chosen:
		return originChosen
	case o.turn == 1:
		return originFirst
	case o.need == needRequired:
		return originRequired
	}
	return originFurther
}

// needText words the need of a call for the case page's record. Only a
// call that the credit rule accepts reads as chosen.
func needText(o callOrigin, tool string) string {
	switch {
	case o.need == needRequired:
		return "required"
	case o.need == needPrescribed:
		return "named by the recipe"
	case chosenByModel(o, tool):
		return "chosen by the investigator"
	}
	return "optional"
}

func initiatorText(initiator string) string {
	if initiator == initiatorFallback {
		return "fixed rule"
	}
	return "investigator"
}

// batchHeading names a batch by what asked for its calls. A later turn
// counts its choices, because the turn may also hold required calls.
func batchHeading(b InvestigationBatch) string {
	chosen := 0
	for _, c := range b.Calls {
		if c.Origin == originChosen {
			chosen++
		}
	}
	switch {
	case b.Kind == batchFallback:
		return "Checks by the fixed rule"
	case b.Kind != batchTurn:
		return "Checks"
	case b.Turn == 1 && b.prompt == promptExpertV5:
		return "Checks the recipe names"
	case b.Turn == 1:
		return "First checks"
	case chosen > 0:
		return fmt.Sprintf("Follow-up - %d chosen by the investigator", chosen)
	}
	return "Further checks"
}

// topicRule names one topic of the findings and the tool that answers it.
type topicRule struct {
	id, tool, topic string
}

// topicRules are the topics of an activity case, in the order the views
// list them.
var topicRules = []topicRule{
	{"topic-backfill", report.ToolMatchJobs, "Scheduled backfill"},
	{"topic-activity", report.ToolCompareActivity, "Usual activity"},
	{"topic-pattern", report.ToolCompareResponseShape, "Response pattern"},
	{"topic-deployment", report.ToolGetDeployment, "Recent deployment"},
	{"topic-permissions", report.ToolIdentityHistory, "Credential permissions"},
	{"topic-records", report.ToolSummarizeExposure, "Data returned"},
	{"topic-notice", report.ToolCheckAdvisory, "Provider notice"},
}

// investigationTopics are the findings of the current attempt by topic. A
// topic shows only once a call of its tool finished. Its verdict rests on
// the attempt's facts; without a fact, it is unknown and repeats the
// finding of the tool's latest call.
func investigationTopics(f report.Facts, calls []InvestigationCall, b findingBasis) []InvestigationTopic {
	topics := []InvestigationTopic{}
	for _, rule := range topicRules {
		i := lastCall(calls, rule.tool)
		if i < 0 {
			continue
		}
		last := calls[i]
		t := InvestigationTopic{ID: rule.id, Topic: rule.topic, Verdict: "Unknown", Text: last.Finding, Tone: toneGap}
		topicVerdict(&t, rule.tool, f, b, last)
		topics = append(topics, t)
	}
	return topics
}

func lastCall(calls []InvestigationCall, tool string) int {
	for i, c := range slices.Backward(calls) {
		if c.Tool == tool {
			return i
		}
	}
	return -1
}

// topicVerdict sets the verdict of a topic from the fact of its tool.
func topicVerdict(t *InvestigationTopic, tool string, f report.Facts, b findingBasis, last InvestigationCall) {
	plain := func(verdict, detail string) { t.Verdict, t.Text, t.Tone = verdict, detail, "plain" }
	switch tool {
	case report.ToolMatchJobs:
		if j := f.Jobs; j != nil {
			jobsVerdict(t, *j, b)
		}
	case report.ToolCompareActivity:
		switch a := f.Activity; {
		case a == nil:
		case a.Observed > a.Expected:
			plain("Above the usual", fmt.Sprintf("%s against a usual %s.", requestWord(a.Observed), thousands(a.Expected)))
			t.Tone = toneUnexplained
		default:
			plain("Within the usual", fmt.Sprintf("%s against a usual %s.", requestWord(a.Observed), thousands(a.Expected)))
		}
	case report.ToolGetDeployment:
		switch d := f.Deployment; {
		case d == nil:
		case d.ReleasesInWindow == 0:
			plain("No release near the window", last.Finding)
		default:
			plain("Released near the window", last.Finding)
			t.Tone = toneGap
		}
	case report.ToolIdentityHistory:
		switch id := f.Identity; {
		case id == nil:
		case id.ScopeChanges == 0:
			plain("No change recorded", last.Finding)
		default:
			plain("Changed near the window", last.Finding)
			t.Tone = toneGap
		}
	case report.ToolSummarizeExposure:
		switch e := f.Exposure; {
		case e == nil:
		case e.DistinctRecords == nil:
			plain("Not fully known", "Some responses did not list their records.")
			t.Tone = toneGap
		case *e.DistinctRecords == 1:
			plain("1 distinct record", "Approved requests included.")
		default:
			plain(thousands(*e.DistinctRecords)+" distinct records", "Approved requests included.")
		}
	case report.ToolCompareResponseShape:
		if s := f.Shape; s != nil {
			plain(shapeVerdict(*s), last.Finding)
			if s.NewRows != nil {
				t.Tone = toneUnexplained
			} else if s.RegularRows == nil {
				t.Tone = toneGap
			}
		}
	case report.ToolCheckAdvisory:
		switch a := f.Advisory; {
		case a == nil:
		case a.Several:
			plain("Several may apply", "More than one provider notice covers the "+b.span()+".")
			t.Tone = toneGap
		case a.Applies:
			plain("A notice applies", "A provider notice covers the "+b.span()+".")
			t.Tone = toneGap
		default:
			plain("None applies", "No provider notice covers the "+b.span()+".")
		}
	}
}

// jobsVerdict sets the verdict of the scheduled backfill. Unmatched
// requests under partial coverage may still belong to a job that the
// scheduler has not reported, so they settle nothing.
func jobsVerdict(t *InvestigationTopic, j report.Jobs, b findingBasis) {
	total := j.Matched + j.Unmatched
	switch {
	case total == 0:
		t.Verdict, t.Text, t.Tone = "No requests to explain", fmt.Sprintf("The scheduler ledger holds no request in the %s.", b.span()), "plain"
	case j.Unmatched == 0:
		t.Verdict, t.Text, t.Tone = "Explains every request", fmt.Sprintf("All %s match signed receipts.", thousands(total)), toneExplained
	case j.Coverage != report.CoverageComplete:
		t.Verdict, t.Tone = "Not settled", toneGap
		t.Text = fmt.Sprintf("%s no receipt yet. The scheduler reported only part of the %s.", haveWord(j.Unmatched), b.span())
		if j.Coverage == report.CoverageNone {
			t.Text = fmt.Sprintf("%s no receipt yet. The scheduler reported nothing for the %s.", haveWord(j.Unmatched), b.span())
		}
	case j.Matched == 0:
		t.Verdict, t.Text, t.Tone = "Does not explain the "+b.noun, "No request matches a signed receipt.", toneUnexplained
	default:
		t.Verdict, t.Tone = "Only partly explains the "+b.noun, toneUnexplained
		t.Text = fmt.Sprintf("%s no matching receipt.", haveWord(j.Unmatched))
	}
}

func haveWord(n int) string {
	if n == 1 {
		return "1 request has"
	}
	return thousands(n) + " requests have"
}

// shapeFinding words a compare_response_shape fact with its measured
// counts. It says that the usual reads continued only when some of them
// came during the new reads. partial reports a pattern without an earlier
// group to compare.
func shapeFinding(s report.Shape) (text string, partial bool) {
	switch {
	case s.RegularRows == nil && s.NewRows == nil:
		return "No response with a row count to compare.", true
	case s.NewRows == nil:
		return fmt.Sprintf("No new response size. %s of %s, against %s in the earlier window.",
			readWord(s.RegularCurrent), recordWord(*s.RegularRows), thousands(s.RegularEarlier)), false
	case s.RegularRows == nil:
		return fmt.Sprintf("%s of %s arrived in %s. The earlier window holds no response to compare.",
			readWord(s.NewResponses), recordWord(*s.NewRows), secondWord(s.NewSpanSeconds)), true
	case *s.RegularInNewSpan > 0:
		return fmt.Sprintf("%s of %s continued, %s of them during the new reads. %s of %s arrived in %s.",
			readWord(s.RegularCurrent), recordWord(*s.RegularRows), thousands(*s.RegularInNewSpan),
			readWord(s.NewResponses), recordWord(*s.NewRows), secondWord(s.NewSpanSeconds)), false
	}
	return fmt.Sprintf("%s of %s arrived in %s. No read of %s came in that time.",
		readWord(s.NewResponses), recordWord(*s.NewRows), secondWord(s.NewSpanSeconds), recordWord(*s.RegularRows)), false
}

// shapeVerdict names a compare_response_shape fact in a few words.
func shapeVerdict(s report.Shape) string {
	switch {
	case s.NewRows == nil && s.RegularRows != nil:
		return "No new response size"
	case s.RegularRows == nil:
		return "Nothing earlier to compare"
	case *s.RegularInNewSpan > 0:
		return "A second pattern beside the usual reads"
	}
	return "New reads without the usual ones"
}

func readWord(n int) string {
	if n == 1 {
		return "1 read"
	}
	return thousands(n) + " reads"
}

func recordWord(n int) string {
	if n == 1 {
		return "1 record"
	}
	return thousands(n) + " records"
}

func secondWord(n int) string {
	if n == 1 {
		return "1 second"
	}
	return fmt.Sprintf("%d seconds", n)
}
