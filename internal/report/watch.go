package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The tools of a watch case.
const (
	ToolSummarizeRequests = "summarize_requests"
	ToolComparePeriods    = "compare_periods"
)

// WatchedCallerRef is the ref of the watched caller, when the watch names
// one.
const WatchedCallerRef = "C1"

// The assessments of a watch report.
const (
	AssessmentNeedsAttention Assessment = "needs_attention"
	AssessmentMatchesHistory Assessment = "matches_history"
	AssessmentCannotTell     Assessment = "cannot_tell"
)

// The list limits of a watch report.
const (
	MaxWatchFindings = 6
	MaxWatchUnknowns = 6
)

// WatchFinding is one statement of fact with the evidence behind it.
type WatchFinding struct {
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

// WatchJudgment is what an investigator decides about a match of a watch. A
// model submits it, or DeterministicWatch writes it.
type WatchJudgment struct {
	Assessment Assessment     `json:"assessment"`
	Summary    string         `json:"summary"`
	Findings   []WatchFinding `json:"findings"`
	Unknowns   []string       `json:"unknowns"`
	NextStep   WatchStep      `json:"next_step"`
}

// WatchReport is the report on a match of a watch.
type WatchReport struct {
	WatchJudgment
	RecommendedAction WatchAction `json:"recommended_action"`
	Source            Source      `json:"source"`
}

// WatchStep is what a person should do next about a match.
type WatchStep string

// The next steps of a watch report.
const (
	StepReviewCaller WatchStep = "review_caller"
	StepReviewChange WatchStep = "review_change"
	StepWatchLonger  WatchStep = "watch_longer"
	StepAdjustWatch  WatchStep = "adjust_watch"
)

// WatchAction is a next step with its fixed text.
type WatchAction struct {
	Step WatchStep `json:"step"`
	Text string    `json:"text"`
}

// watchAction returns the action of a step. An unknown step has no text.
func watchAction(s WatchStep) WatchAction {
	a := WatchAction{Step: s}
	switch s {
	case StepReviewCaller:
		a.Text = "Ask the owner of the caller whether this use is expected."
	case StepReviewChange:
		a.Text = "Check what changed in the app or in the caller before the match."
	case StepWatchLonger:
		a.Text = "Keep the watch, and compare again when more of the history is complete."
	case StepAdjustWatch:
		a.Text = "If this use is expected, change or remove the watch."
	}
	return a
}

// WatchFacts is what the evidence of a watch case establishes. Build it with
// BuildWatchFacts.
type WatchFacts struct {
	Signal Signal
	// EvidenceIDs lists the evidence IDs that a report may cite: the signal
	// and every usable answer.
	EvidenceIDs []string
	Summaries   []WatchSummary
	Comparisons []WatchComparison
}

// WatchSummary is one usable summarize_requests answer and its question.
type WatchSummary struct {
	EvidenceID string
	Args       requestset.SummarizeArgs
	Answer     requestset.Summary
}

// WatchComparison is one usable compare_periods answer and its question.
type WatchComparison struct {
	EvidenceID string
	Args       requestset.CompareArgs
	// Answer is what the tool gave, as the rule of the watch reads it, and
	// Stated is the answer unchanged.
	Answer, Stated requestset.Comparison
}

// BuildWatchFacts reads the answers of summarize_requests and
// compare_periods with status ok, in evidence order. An answer whose
// question is missing or does not fit it is not a fact, because nobody can
// tell what it counts.
func BuildWatchFacts(signal Signal, items []EvidenceItem) WatchFacts {
	f := WatchFacts{Signal: signal}
	seen := map[string]bool{}
	cite := func(id string) {
		seen[id] = true
		f.EvidenceIDs = append(f.EvidenceIDs, id)
	}
	if evidenceIDPattern.MatchString(signal.EvidenceID) {
		cite(signal.EvidenceID)
	}
	usable := slices.DeleteFunc(slices.Clone(items), func(it EvidenceItem) bool {
		return it.Status != "ok" || !evidenceIDPattern.MatchString(it.EvidenceID)
	})
	slices.SortStableFunc(usable, func(a, b EvidenceItem) int { return evidenceNumber(a.EvidenceID) - evidenceNumber(b.EvidenceID) })
	for _, it := range usable {
		if seen[it.EvidenceID] {
			continue
		}
		switch it.Tool {
		case ToolSummarizeRequests:
			s := WatchSummary{EvidenceID: it.EvidenceID}
			if decodeExact(it.Args, &s.Args) && decodeExact(it.Data, &s.Answer) && s.valid() {
				cite(it.EvidenceID)
				f.Summaries = append(f.Summaries, s)
			}
		case ToolComparePeriods:
			c := WatchComparison{EvidenceID: it.EvidenceID}
			if decodeExact(it.Args, &c.Args) && decodeExact(it.Data, &c.Stated) && c.valid() {
				c.Answer = c.Stated.ForRule(signal.Rule)
				cite(it.EvidenceID)
				f.Comparisons = append(f.Comparisons, c)
			}
		}
	}
	return f
}

func decodeExact(raw json.RawMessage, dst any) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil
}

func (s WatchSummary) valid() bool {
	return s.Answer.Period != "" && s.Answer.Period == s.Args.Period && s.Answer.GroupBy == s.Args.GroupBy
}

func (c WatchComparison) valid() bool {
	n := len(c.Stated.Periods)
	return n > 0 && c.Stated.GroupBy == c.Args.GroupBy &&
		!slices.ContainsFunc(c.Stated.Groups, func(g requestset.ComparedGroup) bool { return len(g.Requests) != n })
}

// watchedUse returns the requests that the watch counts in each period, by
// the watched caller when the watch names one. ok is false when the
// comparison does not cover them. A watch matches only requests with the
// outcome of its rule, so a count that may hold others is no history of a
// match.
// Without a watched caller, only a comparison by caller covers the watch,
// because any other one can hide a new caller.
func (c WatchComparison) watchedUse(s Signal) (counts []int, ok bool) {
	f := c.Args.Filter
	oneOperation := f.Operation == s.Operation
	if s.Operation == "" || f.Outcome != s.Rule.Filter() || (f.Operation != "" && !oneOperation) {
		return nil, false
	}
	key := ""
	switch {
	case !s.CallerWatched && !(oneOperation && f.Caller == "" && c.Args.GroupBy == requestset.ByCaller):
		return nil, false
	case !s.CallerWatched, oneOperation && f.Caller == WatchedCallerRef:
		for _, p := range c.Answer.Periods {
			counts = append(counts, p.Requests)
		}
		return counts, true
	case f.Caller == WatchedCallerRef && c.Args.GroupBy == requestset.ByOperation:
		key = s.Operation
	case oneOperation && f.Caller == "" && c.Args.GroupBy == requestset.ByCaller:
		key = WatchedCallerRef
	default:
		return nil, false
	}
	for _, g := range c.Answer.Groups {
		if g.Key == key {
			return g.Requests, true
		}
	}
	return nil, false
}

// showsHistory reports that the comparison has the watched use in at least
// requestset.MinPriorPeriods complete earlier periods.
func (c WatchComparison) showsHistory(s Signal) bool {
	counts, ok := c.watchedUse(s)
	if !ok {
		return false
	}
	n := 0
	for i, p := range c.Answer.Periods {
		if i > 0 && p.Coverage == requestset.Complete && counts[i] > 0 {
			n++
		}
	}
	return n >= requestset.MinPriorPeriods
}

// unsettled reports that the comparison leaves open whether some group of
// the minute is new. The groups with requests in the minute come first, so
// a group that the answer leaves out can be one of them only when the last
// listed one is. With a count, it can also be one of the hour before.
func (c WatchComparison) unsettled(s Signal) bool {
	gs := c.Answer.Groups
	return slices.ContainsFunc(gs, func(g requestset.ComparedGroup) bool { return g.New == requestset.Unknown && g.Requests[0] > 0 }) ||
		(c.Answer.OtherGroups > 0 && len(gs) > 0 && (s.Rule.Several() || gs[len(gs)-1].Requests[0] > 0))
}

// newKeys lists the groups that are new with the match. A new tenant
// or region is normal in many jobs, such as a daily export for each
// customer, so only the other groupings count.
func (c WatchComparison) newKeys() []string {
	var out []string
	switch c.Args.GroupBy {
	case requestset.ByOperation, requestset.ByCaller, requestset.ByOutcome, requestset.ByStatus:
		for _, g := range c.Answer.Groups {
			if g.New == requestset.Yes {
				out = append(out, g.Key)
			}
		}
	}
	return out
}

// numbers lists every number that a report may state: those that the signal
// and the answers state in digits, and how many earlier periods there are,
// are complete and have requests of a group.
func (f WatchFacts) numbers() map[int]bool {
	out := map[int]bool{f.Signal.ObservedRequests: true, requestset.MinPriorPeriods: true}
	if r := f.Signal.Rule; r.Several() {
		out[r.Count], out[int(r.Within)] = true, true
	}
	add := func(ns ...int) {
		for _, n := range ns {
			out[n] = true
		}
	}
	key := func(groupBy, k string) {
		if n, err := strconv.Atoi(k); (groupBy == requestset.ByStatus || groupBy == requestset.ByRows) && err == nil {
			add(n)
		}
	}
	for _, s := range f.Summaries {
		add(s.Answer.Requests, s.Answer.OtherGroups, s.Answer.OtherRequests)
		for _, g := range s.Answer.Groups {
			key(s.Answer.GroupBy, g.Key)
			add(g.Requests)
			if g.BusiestMinute > 0 {
				add(g.BusiestMinute)
			}
			for _, n := range []*int{g.DistinctRecords, g.RowsReturned} {
				if n != nil {
					add(*n)
				}
			}
		}
	}
	var answers []requestset.Comparison
	for _, c := range f.Comparisons {
		answers = append(answers, c.Stated, c.Answer)
	}
	for _, c := range answers {
		earlier := 0
		for i := range c.Periods {
			if c.Earlier(i) {
				earlier++
			}
		}
		add(c.CompletePrior, c.OtherGroups, earlier)
		for _, p := range c.Periods {
			add(p.Requests)
			// The daily periods reach back 7 days.
			if back := c.Periods[0].Start.Sub(p.Start); back >= 7*24*time.Hour && back < 8*24*time.Hour {
				add(7)
			}
		}
		for _, g := range c.Groups {
			key(c.GroupBy, g.Key)
			add(g.Requests...)
			used := 0
			for _, n := range []*int{g.PerMinute, g.UsualPerMinute} {
				if n != nil {
					add(*n)
				}
			}
			for i, n := range g.Requests {
				if n > 0 && c.Earlier(i) {
					used++
				}
			}
			add(used)
		}
	}
	return out
}

// dates lists every date that a report may state: those of the signal, of
// the periods and of the requests in the answers, in UTC.
func (f WatchFacts) dates() map[string]bool {
	out := map[string]bool{}
	add := func(ts ...time.Time) {
		for _, t := range ts {
			out[t.UTC().Format(time.DateOnly)] = true
		}
	}
	add(f.Signal.WindowStart, f.Signal.WindowEnd)
	for _, s := range f.Summaries {
		add(s.Answer.Start, s.Answer.End)
		for _, g := range s.Answer.Groups {
			add(g.FirstAt, g.LastAt)
		}
	}
	for _, c := range f.Comparisons {
		for _, p := range c.Answer.Periods {
			add(p.Start, p.End)
		}
	}
	return out
}

// BuildWatch builds the report from a judgment. The next step decides the
// action, whose text is fixed. The investigator and the detector both call
// it, and ValidateWatch then checks the report against the facts of each.
func BuildWatch(j WatchJudgment, _ WatchFacts, source Source) WatchReport {
	j.Findings = slices.Clone(nonNilList(j.Findings))
	for i := range j.Findings {
		j.Findings[i].Evidence = slices.Clone(nonNilList(j.Findings[i].Evidence))
	}
	j.Unknowns = slices.Clone(nonNilList(j.Unknowns))
	return WatchReport{WatchJudgment: j, RecommendedAction: watchAction(j.NextStep), Source: source}
}

// ValidateWatch checks a watch report against the facts of its case and
// returns every problem it finds. A valid report returns nil.
func ValidateWatch(r WatchReport, f WatchFacts) []Problem {
	c := newChecker(Facts{EvidenceIDs: f.EvidenceIDs})
	names := f.names()
	text := func(field, s string, limit int) {
		rest := names.withoutRoutes(s)
		c.proseNaming(field, s, rest, limit)
		for _, problem := range names.check(rest) {
			c.add(field, "%s", problem)
		}
	}

	text("summary", r.Summary, MaxSummaryChars)
	switch n := len(r.Findings); {
	case n == 0 && r.Assessment != AssessmentCannotTell:
		c.add("findings", "must list at least one finding")
	case n > MaxWatchFindings:
		c.add("findings", "has %d entries; the limit is %d", n, MaxWatchFindings)
	}
	for i, fd := range r.Findings {
		field := fmt.Sprintf("findings[%d]", i)
		text(field+".text", fd.Text, MaxTextChars)
		c.watchCites(field+".evidence", fd.Evidence)
	}
	switch n := len(r.Unknowns); {
	case n == 0:
		c.add("unknowns", "must list at least one thing the evidence cannot tell")
	case n > MaxWatchUnknowns:
		c.add("unknowns", "has %d entries; the limit is %d", n, MaxWatchUnknowns)
	}
	for i, u := range r.Unknowns {
		text(fmt.Sprintf("unknowns[%d]", i), u, MaxTextChars)
	}
	if want := watchAction(r.NextStep); want.Text == "" {
		c.add("next_step", "must be review_caller, review_change, watch_longer or adjust_watch")
	} else if r.RecommendedAction != want {
		c.add("recommended_action", "must be the fixed action of next_step")
	}
	if r.Source != SourceModel && r.Source != SourceDeterministic {
		c.add("source", "must be model or deterministic")
	}
	c.watchAssessment(r, f)
	return c.problems
}

// watchCites is cites with a message for an ID that exists in the case but
// holds no usable answer.
func (c *checker) watchCites(field string, ids []string) {
	if len(ids) == 0 {
		c.add(field, "must cite at least 1 evidence ID")
	}
	if len(ids) > MaxCitations {
		c.add(field, "cites %d IDs; the limit is %d", len(ids), MaxCitations)
	}
	for i, id := range ids {
		switch {
		case !evidenceIDPattern.MatchString(id):
			c.add(fmt.Sprintf("%s[%d]", field, i), "is not an evidence ID such as E2")
		case !c.known[id]:
			c.add(fmt.Sprintf("%s[%d]", field, i), "%s is neither the signal nor a tool result with status ok", id)
		}
	}
}

// watchAssessment checks that the evidence carries the assessment.
func (c *checker) watchAssessment(r WatchReport, f WatchFacts) {
	cited := func(id string) bool {
		return slices.ContainsFunc(r.Findings, func(fd WatchFinding) bool { return slices.Contains(fd.Evidence, id) })
	}
	switch r.Assessment {
	case AssessmentCannotTell:
	case AssessmentNeedsAttention:
		if !slices.ContainsFunc(f.EvidenceIDs, func(id string) bool { return id != f.Signal.EvidenceID && cited(id) }) {
			c.add("assessment", "needs_attention needs a finding that cites a tool result, not only the signal")
		}
	case AssessmentMatchesHistory:
		history, unsettled := false, ""
		for _, cmp := range f.Comparisons {
			if cited(cmp.EvidenceID) && cmp.showsHistory(f.Signal) {
				if !f.Signal.CallerWatched && cmp.unsettled(f.Signal) {
					unsettled = cmp.EvidenceID
				} else {
					history = true
				}
			}
			// An uncited comparison counts too, so a report cannot hide
			// what is new by leaving it out.
			if keys := cmp.newKeys(); len(keys) > 0 {
				marks := "marks %s as new"
				if f.Signal.Rule.Several() {
					marks = "shows %s in the minute or the hour before it, and in no earlier period"
				}
				c.add("assessment", "must not be matches_history, because the comparison %s "+marks+"; use needs_attention or cannot_tell", cmp.EvidenceID, strings.Join(keys, ", "))
			}
		}
		switch {
		case history:
		case unsettled != "":
			c.add("assessment", "must not be matches_history, because the comparison %s leaves open whether a caller of the minute is new; use cannot_tell or needs_attention", unsettled)
		default:
			how := "group_by caller, filter.operation set to the watched operation and no filter.caller"
			if f.Signal.CallerWatched {
				how = "filter.operation set to the watched operation and filter.caller C1"
			}
			except := ""
			if f.Signal.Rule.Several() {
				except = ", not counting the hour before the minute"
			}
			c.add("assessment", "matches_history needs a finding that cites a compare_periods result with %s, and with requests in at least %d earlier periods with complete coverage%s. %s Otherwise use cannot_tell or needs_attention",
				how, requestset.MinPriorPeriods, except, OutcomeAdvice(f.Signal.Rule))
		}
	default:
		c.add("assessment", "must be needs_attention, matches_history or cannot_tell")
	}
}

// OutcomeAdvice tells a model which filter.outcome selects the requests that
// a rule counts.
func OutcomeAdvice(r requestset.Trigger) string {
	if r.Filter() == "" {
		return "Leave filter.outcome out, because the watch matches requests with any outcome."
	}
	return fmt.Sprintf("Set filter.outcome to %s, because the watch matches only %s.", r.Filter(), r.Noun(2))
}

// WatchRuleQueries are the fixed questions of the rule-based investigator.
// They ask about the watched operation alone, because the copy keeps its
// requests first and so has its most complete history. With a watched
// caller they count that caller. Without one they ask who used the
// operation. Both count only requests with the outcome of the watch's rule.
func WatchRuleQueries(s Signal) (requestset.CompareArgs, requestset.SummarizeArgs) {
	by, filter := requestset.ByCaller, requestset.Filter{Operation: s.Operation, Outcome: s.Rule.Filter()}
	if s.CallerWatched {
		by, filter.Caller = requestset.ByOperation, WatchedCallerRef
	}
	return requestset.CompareArgs{GroupBy: by, Filter: filter},
		requestset.SummarizeArgs{Period: requestset.PeriodName(0), GroupBy: by, Filter: filter}
}

// DeterministicWatch builds the report from the facts alone, in fixed
// templates. It says what the watched caller did in the minute and whether
// that is new. It never says matches_history, because no rule can answer
// the operator's question. With f.Signal, it always passes ValidateWatch.
func DeterministicWatch(f WatchFacts) WatchReport {
	compareArgs, summarizeArgs := WatchRuleQueries(f.Signal)
	operation := f.operationName()
	j := WatchJudgment{
		Assessment: AssessmentCannotTell,
		Summary:    fmt.Sprintf("The logs show %s for %s in the minute of the match.", matchCount(f.Signal.ObservedRequests), operation),
		Findings:   []WatchFinding{},
		Unknowns: []string{
			"The answer to the operator's question. No checked answer from a model exists.",
			"Why the requests were sent. The logs show requests, not reasons.",
		},
		NextStep: StepReviewCaller,
	}

	if r := f.Signal.Rule; r.Several() {
		j.Summary = "The watch reached its count of " + r.Reach() + "."
		j.Findings = append(j.Findings, WatchFinding{Evidence: []string{f.Signal.EvidenceID},
			Text: fmt.Sprintf("The minute that reached the count holds %s.", matchCount(f.Signal.ObservedRequests))})
	}

	// about is the group that the last finding describes: the new one, or
	// the largest when it is empty.
	about := ""
	if f.Signal.CallerWatched {
		about = f.Signal.Operation
	}
	if i := slices.IndexFunc(f.Comparisons, func(c WatchComparison) bool { return c.Args == compareArgs }); i >= 0 {
		c := f.Comparisons[i]
		text, newKey := f.newness(c, operation)
		isNew := newKey != ""
		if isNew {
			about = newKey
		}
		j.Summary += " " + text
		j.Findings = append(j.Findings, WatchFinding{Text: text, Evidence: []string{c.EvidenceID}})
		switch {
		case isNew:
			j.Assessment = AssessmentNeedsAttention
		case c.Answer.CompletePrior < requestset.MinPriorPeriods:
			j.NextStep = StepWatchLonger
		}
	} else {
		j.Unknowns = append(j.Unknowns, "Whether this use is new. No usable comparison with earlier periods exists.")
	}
	if i := slices.IndexFunc(f.Summaries, func(s WatchSummary) bool { return s.Args == summarizeArgs }); i >= 0 {
		s := f.Summaries[i]
		if text := f.returned(s, operation, about); text != "" {
			j.Findings = append(j.Findings, WatchFinding{Text: text, Evidence: []string{s.EvidenceID}})
		}
	}
	return BuildWatch(j, f, SourceDeterministic)
}

// newness says whether the watched use is new, from the comparison of
// WatchRuleQueries, and returns the key of the group that is new, if any.
func (f WatchFacts) newness(c WatchComparison, operation string) (text, newKey string) {
	earlier := fmt.Sprintf("Earlier periods with complete logs: %d.", c.Answer.CompletePrior)
	gs, rule := c.Answer.Groups, f.Signal.Rule
	when := "in that minute"
	if rule.Several() {
		when = "in that minute or the hour before,"
	}
	if !f.Signal.CallerWatched {
		if keys := c.newKeys(); len(keys) > 0 {
			key := keys[0]
			return fmt.Sprintf("Caller %s had %s for %s %s and in no earlier period of the copy. %s", key, rule.Noun(2), operation, when, earlier), key
		}
		if len(gs) > 0 && gs[0].Requests[0] > 0 && !c.unsettled(f.Signal) {
			return fmt.Sprintf("Every caller with a %s for the operation %s also had one in an earlier period. %s", rule.Noun(1), when, earlier), ""
		}
		return "The logs do not show whether a caller of the operation is new. " + earlier, ""
	}
	for _, g := range gs {
		if g.Key != f.Signal.Operation {
			continue
		}
		switch {
		case g.New == requestset.Yes:
			return fmt.Sprintf("The watched caller had %s for %s %s and in no earlier period of the copy. %s", rule.Noun(2), operation, when, earlier), g.Key
		case g.New == requestset.No && g.Requests[0] > 0:
			return fmt.Sprintf("The watched caller also had %s for %s in an earlier period. %s", rule.Noun(2), operation, earlier), ""
		}
	}
	return "The logs do not show whether this use is new for the watched caller. " + earlier, ""
}

// returned says what the app returned to the group with the key in the
// minute, or to the largest group without a key. It uses the summary of
// WatchRuleQueries, and is "" when the summary does not list the group.
func (f WatchFacts) returned(s WatchSummary, operation, key string) string {
	i := slices.IndexFunc(s.Answer.Groups, func(g requestset.Group) bool { return g.Key == key || key == "" })
	if i < 0 {
		return ""
	}
	g := s.Answer.Groups[i]
	count := f.Signal.Rule.Requests(g.Requests)
	switch {
	case f.Signal.CallerWatched:
		return fmt.Sprintf("The watched caller had %s for %s in that minute.%s", count, operation, returnedSentence(g))
	case key != "":
		return fmt.Sprintf("Caller %s had %s for the operation in that minute.%s", g.Key, count, returnedSentence(g))
	case g.Key == requestset.KeyNone:
		return fmt.Sprintf("A caller that the logs do not name had %s for the operation in that minute, and no caller had more.%s", count, returnedSentence(g))
	}
	return fmt.Sprintf("Caller %s had %s for the operation in that minute, and no caller had more.%s", g.Key, count, returnedSentence(g))
}

func returnedSentence(g requestset.Group) string {
	switch {
	case g.DistinctRecords != nil:
		return fmt.Sprintf(" The app returned %s.", countWords(*g.DistinctRecords, "distinct record"))
	case g.RowsReturned != nil:
		return fmt.Sprintf(" The app returned %s. The logs do not list every record.", countWords(*g.RowsReturned, "row"))
	}
	return " The logs do not say how many records the app returned."
}

func matchCount(n int) string {
	if n == 1 {
		return "1 matching request"
	}
	return fmt.Sprintf("%d matching requests", n)
}

// operationName returns the watched operation for a fixed text, or plain
// words when the name is too long or would break a text rule.
func (f WatchFacts) operationName() string {
	const maxName = 80
	op := f.Signal.Operation
	if blank(op) || !utf8.ValidString(op) || utf8.RuneCountInString(op) > maxName || hasControl(op) || hasLink(op) {
		return "the watched operation"
	}
	return op
}
