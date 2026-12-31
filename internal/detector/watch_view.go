package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Fixed texts of a watch case with an investigation.
const (
	// watchUnchecked takes the place of answerUnchecked for a watch answer,
	// which the detector checks only when it arrives.
	watchUnchecked = "The investigator answered, but the detector could not check its report: the evidence service did not answer. " +
		"The detector checks a watch report only when it arrives, so this case shows no report."
	watchUncheckedStep = "Answer the question by hand from the request logs. The detector does not check this answer again."
	// watchAsked says who wrote the question of a watch case.
	watchAsked = "Question from the operator"
)

// resolveStep ends the next step of an open watch case.
func resolveStep(t requestset.Trigger) string {
	return "Resolve the case when you know. " + t.Reopens()
}

// watchTrigger is what opened the case of a watch.
func watchTrigger(rec cases.CaseRecord) requestset.Trigger {
	if rec.Watch == nil {
		return requestset.Trigger{}
	}
	return rec.Watch.Rule.Trigger
}

// maxShownKeys bounds the groups that the finding of one query names.
const maxShownKeys = 3

// WatchReportView is the part of a watch report beside its text: the
// assessment in plain words, the queries that the investigator chose, and
// what the detector recomputed. Queries are missing while the evidence
// service does not answer.
type WatchReportView struct {
	AssessmentText string       `json:"assessment_text"`
	NextStep       string       `json:"next_step"`
	Queries        []WatchQuery `json:"queries"`
	Check          WatchCheck   `json:"detector_check"`
	CheckText      string       `json:"detector_check_text"`
}

// addQueries sets the queries. The detector checked the stored answers when
// the report arrived, so a later change gets its own sentence.
func (v *WatchReportView) addQueries(qs []WatchQuery) {
	v.Queries = qs
	n := 0
	for _, q := range qs {
		if q.Finding == answerDiffers {
			n++
		}
	}
	if n > v.Check.Different {
		v.CheckText += fmt.Sprintf(" Since then, %s changed in the evidence service.", countOf(n-v.Check.Different, "stored answer"))
	}
}

// Text says what the report found in one paragraph, in fixed words.
func (v WatchReportView) Text() string { return v.AssessmentText + " " + v.CheckText }

// statusDiffers marks a row of a request tool whose stored answer is not the
// one that the detector computes from its own copy.
const statusDiffers = "differs"

const answerDiffers = "The stored answer differs from the one that the detector computes from its own copy, so it is not shown."

// ownAnswers replaces the answers of the request tools with the detector's
// own, from the frozen copy of the case. So no count and no name of the
// evidence service stands beside a finding unchecked. A stored answer that
// differs, or that no copy can confirm, loses its content.
func ownAnswers(rec cases.CaseRecord, rows []client.OperatorEvidence) []client.OperatorEvidence {
	if !watchInvestigation(rec) {
		return rows
	}
	out := slices.Clone(rows)
	for i, r := range out {
		if r.Kind != evidenceKindTool || r.Status != statusOK || !requestTool(r.Tool) {
			continue
		}
		var (
			a  requestAnswer
			ok bool
		)
		if rec.RequestSet != nil {
			a, ok = computeAnswer(*rec.RequestSet, r)
		}
		if !ok || !sameJSON(a.strict, r.Strict) {
			out[i].Status, out[i].Coverage, out[i].Strict, out[i].Operator = statusDiffers, "", nil, nil
			continue
		}
		out[i].Coverage, out[i].Strict = a.coverage, a.strict
		out[i].Operator, _ = json.Marshal(map[string]any{"names": a.names})
	}
	return out
}

// WatchQuery is one query of the investigator, in words, with what it
// found and the largest groups of its answer. Only operators see it: it
// names the real callers and tenants beside their refs.
type WatchQuery struct {
	EvidenceID string     `json:"evidence_id"`
	Question   string     `json:"question"`
	Finding    string     `json:"finding"`
	Rows       []WatchRow `json:"rows"`
}

// WatchRow is one group of an answer: its key, and its counts in words.
type WatchRow struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Cited returns the queries behind the evidence IDs of a finding. A check
// can tell that a number is real, and not that the sentence uses it for
// the right thing, so the views show both side by side.
func (v WatchReportView) Cited(evidence []string) []WatchQuery {
	var out []WatchQuery
	for _, q := range v.Queries {
		if slices.Contains(evidence, q.EvidenceID) {
			out = append(out, q)
		}
	}
	return out
}

// watchRecord reports a job of a watch case.
func watchRecord(j cases.JobRecord) bool {
	return j.Signal != nil && j.Signal.Signal == detect.WatchMatch
}

// watchInvestigation reports a watch case with a job.
func watchInvestigation(rec cases.CaseRecord) bool { return rec.Watch != nil && len(rec.Jobs) > 0 }

// decodeWatchDisplay decodes the watch report that the detector stored. It
// returns nil for any other report.
func decodeWatchDisplay(raw json.RawMessage) *watchDisplay {
	if raw == nil {
		return nil
	}
	var d watchDisplay
	if json.Unmarshal(raw, &d) != nil {
		return nil
	}
	switch d.Assessment {
	case report.AssessmentNeedsAttention, report.AssessmentMatchesHistory, report.AssessmentCannotTell:
		return &d
	}
	return nil
}

// watchReportView is the view of a stored watch report without its queries.
func watchReportView(d watchDisplay) *WatchReportView {
	return &WatchReportView{AssessmentText: capitalized(assessmentPhrase(d.Assessment)) + ".", NextStep: d.RecommendedAction.Text,
		Queries: []WatchQuery{}, Check: d.Check, CheckText: d.Check.Text()}
}

func capitalized(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// watchReportText returns the text of a watch report in the shape that
// every view renders.
func watchReportText(d watchDisplay) *report.Report {
	r := &report.Report{Assessment: d.Assessment, Summary: d.Summary, Observations: []report.Observation{},
		Hypotheses: []report.Hypothesis{}, Unknowns: d.Unknowns, Source: d.Source,
		RecommendedAction: report.Action{Type: report.ActionType(d.RecommendedAction.Step), Evidence: []string{}}}
	for _, f := range d.Findings {
		r.Observations = append(r.Observations, report.Observation(f))
	}
	return r
}

// watchQueries are the answered queries of the investigator, in evidence
// order, from rows that ownAnswers returned.
func watchQueries(rows []client.OperatorEvidence, t requestset.Trigger) []WatchQuery {
	out := []WatchQuery{}
	for _, r := range rows {
		if r.Kind != evidenceKindTool || !requestTool(r.Tool) {
			continue
		}
		if r.Status == statusDiffers {
			out = append(out, WatchQuery{EvidenceID: r.EvidenceID, Question: requestQuestion(r, nil, t), Finding: answerDiffers, Rows: []WatchRow{}})
		}
		if r.Status == statusOK {
			finding, _ := requestFinding(r, t)
			names := requestNames(r)
			out = append(out, WatchQuery{EvidenceID: r.EvidenceID, Question: requestQuestion(r, names, t), Finding: finding, Rows: requestRows(r, names, t)})
		}
	}
	return out
}

// matchConflicted reports a job that ended because no match was left.
func matchConflicted(j cases.JobRecord) bool {
	return j.Status == cases.JobFailed && j.LastError == errMatchConflict.Error()
}

// noInvestigationNote says why a watch with a question has no investigation:
// which daily limit stopped it, or that its match is in conflict. Else it
// is "".
func noInvestigationNote(rec cases.CaseRecord) string {
	if slices.ContainsFunc(rec.Jobs, matchConflicted) {
		return capitalized(matchConflictText)
	}
	for _, a := range rec.Audit {
		switch {
		case a.Action != cases.AuditJobSkipped:
		case a.Result == cases.DailyLimitReached:
			return fmt.Sprintf("None. All watches together had already started %d investigations on this UTC day, which is the limit.",
				cases.MaxDailyInvestigations)
		default:
			return fmt.Sprintf("None. The watch had already started %d investigations on this UTC day, which is the limit.",
				cases.MaxWatchInvestigations)
		}
	}
	return ""
}

// askedQuestion is the question that the case of a watch opened with, or
// "".
func askedQuestion(rec cases.CaseRecord) string {
	for _, j := range rec.Jobs {
		if j.Question != "" {
			return j.Question
		}
	}
	return ""
}

// watchHead is the head of a watch investigation: the matches in the
// minute that the job investigates, or the matches so far while the job has
// not counted that minute.
func watchHead(rec cases.CaseRecord) InvestigationHead {
	h := InvestigationHead{Observed: rec.Incident.WatchMatches, Text: "matches so far", UsualText: watchAsked, window: time.Minute}
	when := " so far"
	if s := caseSignal(rec); s != nil && s.Reads > 0 {
		h.Observed, when = s.Reads, " in "+rec.Watch.Rule.FirstMinute()
		if t := watchTrigger(rec); t.Several() {
			when += " of " + t.Reach()
		}
	}
	h.Text = "matches" + when
	if h.Observed == 1 {
		h.Text = "match" + when
	}
	return h
}

// watchMissing names the required tool of a watch investigation that has
// not answered.
func watchMissing(rows []client.OperatorEvidence) []string {
	if slices.ContainsFunc(rows, func(r client.OperatorEvidence) bool {
		return r.Tool == report.ToolComparePeriods && r.Status == statusOK
	}) {
		return nil
	}
	return []string{report.ToolComparePeriods}
}

// watchPageHeld reports whether the first page of a watch case waits for a
// new approval of its recipients.
func watchPageHeld(rec cases.CaseRecord) bool {
	d, ok := firstPage(rec.Deliveries)
	return ok && rec.Watch != nil && rec.Watch.Holds(d)
}

// watchHandoff completes the handoff of a watch report: the summary, the
// detector's own counts, the fixed next step and what the detector
// recomputed.
func watchHandoff(h *InvestigationHandoff, v CaseView, head InvestigationHead) {
	wr := v.WatchReport
	h.Summary = clip(v.Report.Summary, maxShownRunes)
	h.Counts = []InvestigationCount{
		{ID: "handoff-matches", Value: head.Observed, Label: "in the minute", Tone: "plain"},
		{ID: "handoff-copied", Value: wr.Check.Copied, Label: "compared", Tone: "plain"},
		{ID: "handoff-answers", Value: wr.Check.Answers, Label: "answers checked", Tone: "plain"},
	}
	h.Action, h.ActionLabel = string(v.Report.RecommendedAction.Type), wr.NextStep
	if v.Verification == string(cases.Verified) {
		h.Checked = wr.CheckText
	}
}

var groupWords = map[string]string{
	requestset.ByOperation: "operation", requestset.ByCaller: "caller", requestset.ByOutcome: "outcome",
	requestset.ByStatus: "status", requestset.ByRegion: "region", requestset.ByTenant: "tenant",
}

// periodWords names a period of the copy of requests, such as P0.
func periodWords(name string, t requestset.Trigger) string {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "P"))
	switch {
	case err != nil || n < 0:
		return "one period"
	case n == 0:
		return t.FirstMinute()
	case n == 1:
		return "the hour before the match"
	case n == 2:
		return "the same time 1 day before"
	}
	return fmt.Sprintf("the same time %d days before", n-1)
}

func filterWords(f requestset.Filter, names map[string]string) string {
	var parts []string
	if f.Operation != "" {
		parts = append(parts, f.Operation)
	}
	if f.Caller == requestset.KeyNone {
		parts = append(parts, "no known caller")
	} else if f.Caller != "" {
		parts = append(parts, "caller "+named(f.Caller, names))
	}
	if f.Outcome != "" {
		parts = append(parts, "outcome "+strings.ReplaceAll(f.Outcome, "_", " "))
	}
	if len(parts) == 0 {
		return ""
	}
	return " Only " + strings.Join(parts, ", ") + "."
}

// requestQuestion words the query of a request tool from its stored
// arguments. The evidence service accepted them for an answer with status
// ok; any other call gets the fixed question of its tool. names may be nil,
// and t is what opened the case.
func requestQuestion(r client.OperatorEvidence, names map[string]string, t requestset.Trigger) string {
	args := callArgs(r)
	switch r.Tool {
	case report.ToolSummarizeRequests:
		var a requestset.SummarizeArgs
		if json.Unmarshal(args, &a) == nil && groupWords[a.GroupBy] != "" {
			return fmt.Sprintf("What happened in %s, by %s?%s", periodWords(a.Period, t), groupWords[a.GroupBy], filterWords(a.Filter, names))
		}
	case report.ToolComparePeriods:
		var a requestset.CompareArgs
		if json.Unmarshal(args, &a) == nil && groupWords[a.GroupBy] != "" {
			return fmt.Sprintf("What is new against the earlier periods, by %s?%s", groupWords[a.GroupBy], filterWords(a.Filter, names))
		}
	}
	return callQuestions[r.Tool]
}

// requestNames are the real callers and tenants behind the refs of an
// answer, as ownAnswers set them.
func requestNames(r client.OperatorEvidence) map[string]string {
	var op struct {
		Names map[string]string `json:"names"`
	}
	_ = json.Unmarshal(r.Operator, &op)
	return op.Names
}

func named(ref string, names map[string]string) string {
	if n := names[ref]; n != "" {
		return ref + " (" + n + ")"
	}
	return ref
}

// maxShownRows bounds the groups that a view lists beside a finding.
const maxShownRows = 5

// requestRows are the largest groups of an answer with their counts, each
// with its unit.
func requestRows(r client.OperatorEvidence, names map[string]string, t requestset.Trigger) []WatchRow {
	out := []WatchRow{}
	left := 0
	switch r.Tool {
	case report.ToolSummarizeRequests:
		var s requestset.Summary
		if json.Unmarshal(r.Strict, &s) != nil {
			return out
		}
		for _, g := range s.Groups[:min(len(s.Groups), maxShownRows)] {
			out = append(out, WatchRow{Key: named(g.Key, names), Value: groupCounts(g)})
		}
		left = len(s.Groups) + s.OtherGroups - len(out)
	case report.ToolComparePeriods:
		var c requestset.Comparison
		if json.Unmarshal(r.Strict, &c) != nil {
			return out
		}
		judged := c.ForRule(t)
		for i, g := range c.Groups[:min(len(c.Groups), maxShownRows)] {
			g.New = judged.Groups[i].New
			out = append(out, WatchRow{Key: named(g.Key, names), Value: comparedCounts(g, c.Periods)})
		}
		left = len(c.Groups) + c.OtherGroups - len(out)
	}
	if left > 0 {
		out = append(out, WatchRow{Key: "...", Value: countOf(left, "more group")})
	}
	return out
}

func groupCounts(g requestset.Group) string {
	records, returned := "distinct records unknown", "rows returned unknown"
	if g.DistinctRecords != nil {
		records = countOf(*g.DistinctRecords, "distinct record")
	}
	if g.RowsReturned != nil {
		returned = countOf(*g.RowsReturned, "row") + " returned"
	}
	return requestWord(g.Requests) + ", " + records + ", " + returned
}

// comparedCounts words the requests of a group in the minute, in the hour
// before, and on the earlier days together. It names the periods that the
// copy may not hold in full, because a zero there proves nothing.
func comparedCounts(g requestset.ComparedGroup, periods []requestset.PeriodCount) string {
	var parts []string
	days, seen, total, holes := 0, 0, 0, 0
	for i, n := range g.Requests {
		if i > 0 && i < len(periods) && periods[i].Coverage != requestset.Complete {
			holes++
		}
		switch i {
		case 0:
			parts = append(parts, requestWord(n)+" in the minute")
		case 1:
			parts = append(parts, thousands(n)+" in the hour before")
		default:
			days++
			total += n
			if n > 0 {
				seen++
			}
		}
	}
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%s at the same time on %d of %d earlier days", thousands(total), seen, days))
	}
	status := map[string]string{requestset.Yes: "New", requestset.No: "Not new"}[g.New]
	if status == "" {
		status = "Unknown if new"
	}
	text := strings.Join(parts, ", ") + ". " + status + "."
	if holes > 0 {
		text += fmt.Sprintf(" The copy may not hold every request of %d of these %d earlier periods.", holes, len(g.Requests)-1)
	}
	return text
}

// requestFinding words the answer of a request tool. It is empty when the
// answer could not be read.
func requestFinding(r client.OperatorEvidence, t requestset.Trigger) (finding, result string) {
	result = "ok"
	if r.Coverage != requestset.Complete {
		result = "partial"
	}
	switch r.Tool {
	case report.ToolSummarizeRequests:
		var s requestset.Summary
		if json.Unmarshal(r.Strict, &s) != nil || s.Period == "" {
			return "", "failed"
		}
		finding = summaryWords(s)
	case report.ToolComparePeriods:
		var c requestset.Comparison
		if json.Unmarshal(r.Strict, &c) != nil || len(c.Periods) == 0 {
			return "", "failed"
		}
		finding = comparisonWords(c.ForRule(t))
	}
	return finding, result
}

func summaryWords(s requestset.Summary) string {
	text := "No request."
	if s.Requests > 0 {
		var parts []string
		for _, g := range s.Groups[:min(len(s.Groups), maxShownKeys)] {
			parts = append(parts, fmt.Sprintf("%s %s", g.Key, thousands(g.Requests)))
		}
		text = fmt.Sprintf("%s: %s%s.", requestWord(s.Requests), strings.Join(parts, ", "), moreWords(len(s.Groups)+s.OtherGroups-len(parts)))
	}
	if s.Coverage != requestset.Complete {
		text += " The copy may not hold every request of this period."
	}
	return text
}

func comparisonWords(c requestset.Comparison) string {
	var fresh []string
	for _, g := range c.Groups {
		if g.New == requestset.Yes {
			fresh = append(fresh, g.Key)
		}
	}
	earlier := countOf(c.CompletePrior, "complete earlier period")
	switch {
	case len(fresh) > 0:
		shown := fresh[:min(len(fresh), maxShownKeys)]
		return fmt.Sprintf("New against %s: %s%s.", earlier, strings.Join(shown, ", "), moreWords(len(fresh)-len(shown)))
	case c.CompletePrior < requestset.MinPriorPeriods:
		return fmt.Sprintf("Unknown what is new: the copy has %s.", earlier)
	}
	return fmt.Sprintf("Nothing is marked new against %s.", earlier)
}

func moreWords(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(" and %s more", thousands(n))
}

// watchFinding is the follow-up of a watch case whose report arrived: the
// question, the assessment and the next step in fixed words, and what
// the detector recomputed. No text of the model is in it. It reports false
// for any other case, and while no report shows.
func watchFinding(rec cases.CaseRecord) (time.Time, string, bool) {
	if !watchInvestigation(rec) {
		return time.Time{}, "", false
	}
	j := rec.Jobs[len(rec.Jobs)-1]
	if j.Result == nil {
		return time.Time{}, "", false
	}
	shown := answerToShow(j, nil)
	if shown.watch == nil {
		return time.Time{}, "", false
	}
	text := watchAsked + ": " + j.Question + " The investigation finished. "
	if shown.verification != cases.Verified {
		text += "The detector rejected the investigator's report, so this comes from the evidence alone. "
	}
	return j.Result.ReceivedAt, text + shown.watch.Text() + " Next step: " + shown.watch.NextStep, true
}

// signalSeen is what the model saw of a signal row. The strict projection
// of a watch signal names the raw caller, but the investigator replaces it
// with a ref before the model reads it. The operator projection keeps the
// raw signal. Any other signal stays as it is.
func signalSeen(r client.OperatorEvidence) json.RawMessage {
	var s investigator.Signal
	if json.Unmarshal(r.Strict, &s) != nil || s.Code != string(detect.WatchMatch) {
		return r.Strict
	}
	var op struct {
		Operation string `json:"operation"`
	}
	_ = json.Unmarshal(r.Operator, &op)
	s.EvidenceID, s.Operation = r.EvidenceID, op.Operation
	seen, err := investigator.WatchSignalSeen(s)
	if err != nil {
		return nil
	}
	return seen
}
