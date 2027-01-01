package detector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	day = 24 * time.Hour
	// watchDaysBack is how many earlier days an investigation of a watch
	// compares the match with.
	watchDaysBack = requestset.MaxPeriods - 2
	// watchHour is the hour before the minute of the match.
	watchHour = time.Hour

	// problemRequestAnswer marks a tool answer that the detector did not
	// get again from its own copy of the requests.
	problemRequestAnswer = "request_answer_mismatch"
)

// errRulesOnly ends a job that was queued before the detector restarted in
// rules-only mode.
var errRulesOnly = errors.New("rules-only mode runs no investigation of a watch")

// errMatchConflict ends a job whose first minute holds no match any more,
// because another log line with the same key and different values arrived
// for each of them. A second attempt would find the same.
var errMatchConflict = errors.New("every match of the minute is now in conflict with another log line")

// matchConflictText says the same to a person.
const matchConflictText = "the match is now in conflict with another log line, so nobody can tell which one is true, and no investigation ran."

// runWatchJob runs one attempt of the investigation of a watch case. The
// first attempt freezes the copy of requests, and every attempt and the
// check use that copy. The case's page went out before, so nothing waits
// for the attempt.
func (w *Detector) runWatchJob(ctx context.Context, c cases.JobClaim, recipe string) {
	if w.rulesOnly {
		if err := w.store.EndJob(ctx, c, errRulesOnly.Error(), "", w.clock.Now()); err != nil {
			w.log.Error("record job failure", "case_id", c.CaseID(), "job_id", c.ID, "err", err)
		}
		return
	}
	wa, err := w.store.Watch(ctx, c.WatchID)
	var set requestset.Set
	if err == nil {
		set, err = w.watchRequests(ctx, &c, wa.Rule)
	}
	switch {
	case errors.Is(err, errMatchConflict):
		w.log.Warn("no match is left to investigate", "case_id", c.CaseID(), "job_id", c.ID)
		if err := w.store.EndJob(ctx, c, errMatchConflict.Error(), w.watchSymptom(ctx, c, matchConflictText+" Open the case and decide what to do."),
			w.clock.Now()); err != nil {
			w.log.Error("record job failure", "case_id", c.CaseID(), "job_id", c.ID, "err", err)
		}
		return
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job not sent: a later claim owns the job or it has finished", "case_id", c.CaseID(), "job_id", c.ID)
		return
	case err != nil:
		w.jobFailed(ctx, c, fmt.Errorf("copy the requests: %w", err))
		return
	}
	sig := jobSignal(c, cases.CaseSubject{})
	sig.Rule = wa.Rule.Trigger
	w.wakeEvidence(ctx, c)
	evidenceID, err := w.evidence.Signal(ctx, c.CaseID(), sig)
	if err != nil {
		w.jobFailed(ctx, c, fmt.Errorf("register the signal: %w", err))
		return
	}
	if err := w.evidence.RequestSet(ctx, c.CaseID(), set); err != nil {
		w.jobFailed(ctx, c, fmt.Errorf("send the requests: %w", err))
		return
	}
	from, _ := set.Span()
	job, err := w.newJob(c, sig, evidenceID, recipe, w.dispatch.deadline, from, set.Periods[0].End)
	if err != nil {
		w.jobFailed(ctx, c, err)
		return
	}
	job.Question, job.Signal.Operation, job.Signal.Rule = c.Question, sig.Operation, sig.Rule
	res, sent, err := w.sendJob(ctx, ctx, c, job)
	switch {
	case !sent:
		return
	case err != nil:
		w.jobFailed(ctx, c, err)
		return
	}
	w.wakeEvidence(ctx, c)
	outcome, err := w.checkWatch(ctx, c, sig, evidenceID, set, res)
	if err != nil {
		w.jobFailed(ctx, c, err)
		return
	}
	w.recordOutcome(ctx, c, outcome, false)
}

// watchRequests returns the frozen copy of requests of the job of a watch
// with this rule, and sets
// the signal's count to the number of matches in its first period. The
// first call builds the copy and freezes it.
func (w *Detector) watchRequests(ctx context.Context, c *cases.JobClaim, rule detect.Watch) (requestset.Set, error) {
	set, found, err := w.store.FrozenRequestSet(ctx, c.ID)
	if err != nil || found {
		return set, err
	}
	feed, err := w.store.MatchFeed(ctx, c.IncidentID, c.Signal.WindowStart)
	if err != nil {
		return requestset.Set{}, err
	}
	sc := cases.RequestScope{Rule: rule, Feed: feed, IncidentID: c.IncidentID}
	periods := watchPeriods(c.Signal.WindowStart)
	if err := w.coverPeriods(ctx, &sc, periods); err != nil {
		return requestset.Set{}, err
	}
	set, matches, err := w.store.RequestCopy(ctx, sc, periods)
	if err != nil {
		return requestset.Set{}, err
	}
	if matches == 0 {
		return requestset.Set{}, errMatchConflict
	}
	set.CountPartial()
	if err := w.store.FreezeRequestSet(ctx, *c, set, matches, w.clock.Now()); err != nil {
		return requestset.Set{}, err
	}
	c.Signal.Reads = matches
	return set, nil
}

// watchPeriods are the periods of an investigation of a match in the
// minute that starts at minute: that minute, the hour before it, and the
// same span of time on each of the seven days before.
func watchPeriods(minute time.Time) []requestset.Period {
	minute = minute.UTC()
	end := minute.Add(time.Minute)
	out := []requestset.Period{{Start: minute, End: end}, {Start: minute.Add(-watchHour), End: minute}}
	for k := 1; k <= watchDaysBack; k++ {
		at := end.Add(-time.Duration(k) * day)
		out = append(out, requestset.Period{Start: at.Add(-watchHour - time.Minute), End: at})
	}
	return out
}

// coverPeriods sets the coverage of each period from what the store knows
// about the feed, as the baseline does, and the scope of the earlier
// periods. The copy holds requests on every route of the matched callers,
// so a period is complete only when the feed observed all of its approved
// routes for the whole period. A feed that the config does not pair
// covers nothing.
func (w *Detector) coverPeriods(ctx context.Context, sc *cases.RequestScope, periods []requestset.Period) error {
	for i := range periods {
		periods[i].Coverage = requestset.None
	}
	for _, f := range w.feeds {
		if f.Name != sc.Feed {
			continue
		}
		p, err := w.readPairing(ctx, f, false)
		if err != nil {
			return err
		}
		sc.Baseline = &p.whole
		now := w.clock.Now()
		from, to := requestset.Set{Periods: periods}.Span()
		var groups []*inquiry.FeedCoverage
		for _, g := range p.groups {
			cov, err := w.store.BaselineCoverage(ctx, g, from, to)
			if err != nil {
				return err
			}
			groups = append(groups, feedCoverage(cov, staleSince(p.pairedAt, p.status, now), now, w.baseline.window))
		}
		for i := range periods {
			periods[i].Coverage = coverageOf(groups, inquiry.Interval{From: periods[i].Start, To: periods[i].End})
			if i > 0 && periods[i].Coverage == requestset.Complete && seenThrough(p.status).Before(periods[i].End) {
				periods[i].Coverage = requestset.Partial
			}
		}
		if periods[0].Coverage == requestset.Complete && seenThrough(p.status).Before(periods[0].End) {
			periods[0].Coverage = requestset.Partial
		}
	}
	return nil
}

// seenThrough is the latest time at which the feed showed that it still
// delivers.
func seenThrough(st cases.FeedStatus) time.Time {
	at := st.LastCheckAt
	for _, t := range []time.Time{st.LastMessageAt, st.LastObservationAt} {
		if t.After(at) {
			at = t
		}
	}
	return at
}

// coverageOf is the coverage of w by every group of routes: complete when
// each group observed all of it, and none when no group observed any of
// it.
func coverageOf(groups []*inquiry.FeedCoverage, w inquiry.Interval) string {
	complete, none := len(groups) > 0, true
	for _, g := range groups {
		complete = complete && !g.Partial(w)
		none = none && !observedAny(g, w)
	}
	switch {
	case complete:
		return requestset.Complete
	case none:
		return requestset.None
	}
	return requestset.Partial
}

// observedAny reports whether the feed observed some part of w. The gaps
// are in the order of their start.
func observedAny(f *inquiry.FeedCoverage, w inquiry.Interval) bool {
	at, end := w.From, w.To
	if f.Span.From.After(at) {
		at = f.Span.From
	}
	if f.Span.To.Before(end) {
		end = f.Span.To
	}
	for _, g := range f.Gaps {
		if g.From.After(at) {
			break
		}
		if g.To.After(at) {
			at = g.To
		}
	}
	return at.Before(end)
}

// watchDisplay is the watch report that operators see: the investigator's
// report when it passed the detector's check, else the rule-based report.
// Check says what the detector recomputed.
type watchDisplay struct {
	report.WatchReport
	Check WatchCheck `json:"detector_check"`
}

// WatchCheck is what the detector recomputed from its own copy of the
// requests: how many tool answers it computed again, how many of them did
// not agree, and how many requests the copy holds of those that it
// counted. TextRefused marks a report whose numbers agree and whose text
// or assessment broke a rule.
type WatchCheck struct {
	Answers   int `json:"answers"`
	Different int `json:"different"`
	Copied    int `json:"copied_requests"`
	Counted   int `json:"counted_requests"`

	TextRefused bool `json:"text_refused"`
}

// Text says what the detector checked.
func (c WatchCheck) Text() string {
	copied := fmt.Sprintf("its own copy of %s", countOf(c.Copied, "request"))
	if c.Copied < c.Counted {
		copied = fmt.Sprintf("its own copy, which holds %s of %s", thousands(c.Copied), countOf(c.Counted, "request"))
	}
	switch {
	case c.Answers == 0:
		return "The investigation got no usable answer that the detector could compute again."
	case c.Different > 0:
		return fmt.Sprintf("The detector computed %s again from %s. %s did not agree, so it rejected the report.",
			countOf(c.Answers, "answer"), copied, thousands(c.Different))
	}
	text := fmt.Sprintf("The detector computed %s answers again from %s, and all of them agree.", thousands(c.Answers), copied)
	if c.Answers == 1 {
		text = fmt.Sprintf("The detector computed the 1 answer again from %s, and it agrees.", copied)
	}
	if c.TextRefused {
		text += " The numbers agree, but the text of the report broke a rule, so the detector rejected the report."
	}
	return text
}

// WatchAnswerCheck is the outcome of the detector's check of a watch
// answer: verified or rejected, the fields of the problems, the report
// that operators see and what the detector recomputed.
type WatchAnswerCheck struct {
	Verification cases.Verification
	Problems     []string
	Shown        report.WatchReport
	Check        WatchCheck
}

// recomputedFacts computes every usable answer of the two request tools again
// from set. It returns the facts of those that agree, how many answers there
// are and how many of them differ.
func recomputedFacts(caseID string, sig client.Signal, evidenceID string, set requestset.Set,
	rows []client.OperatorEvidence) (facts report.WatchFacts, answers, different int) {
	own := slices.DeleteFunc(slices.Clone(rows), func(r client.OperatorEvidence) bool { return r.CaseID != caseID || ownCheckRow(r) })
	items := evidenceItems(own)
	for i, row := range own {
		if row.Kind != evidenceKindTool || row.Status != statusOK || !requestTool(row.Tool) {
			continue
		}
		answers++
		if !sameAnswer(set, row) {
			different++
			items[i].Status = statusUnchecked
		}
	}
	return report.BuildWatchFacts(watchFactsSignal(sig, evidenceID), items), answers, different
}

// CheckWatchAnswer checks a watch report against the case's evidence rows
// and the frozen copy of requests. It computes every usable answer of the
// two request tools again with the arguments in its row. One answer that
// differs rejects the report, and it is no fact for the rule-based report
// that takes its place. The report is built again from its judgment, so
// its action is the fixed one, and report.ValidateWatch then checks it. A
// report that claims to be rule-based gives way to the detector's own, so
// nobody can sign free text with that source. A nil report is rejected.
func CheckWatchAnswer(caseID string, sig client.Signal, evidenceID string, set requestset.Set, rows []client.OperatorEvidence,
	r *report.WatchReport) WatchAnswerCheck {
	out := WatchAnswerCheck{Verification: cases.Rejected, Check: WatchCheck{Copied: len(set.Rows)}}
	for _, p := range set.Periods {
		out.Check.Counted += p.Total
	}
	var facts report.WatchFacts
	facts, out.Check.Answers, out.Check.Different = recomputedFacts(caseID, sig, evidenceID, set, rows)
	out.Shown = report.DeterministicWatch(facts)
	switch {
	case r == nil:
		out.Problems = []string{"watch_report"}
	case r.Source == report.SourceDeterministic:
		if out.Check.Different == 0 {
			out.Verification = cases.Verified
		}
	default:
		built := report.BuildWatch(r.WatchJudgment, facts, r.Source)
		out.Problems = problemFields(report.ValidateWatch(built, facts))
		if len(out.Problems) == 0 && out.Check.Different == 0 {
			out.Shown, out.Verification = built, cases.Verified
		}
		out.Check.TextRefused = len(out.Problems) > 0 && out.Check.Different == 0
	}
	if out.Check.Different > 0 {
		out.Problems = append([]string{problemRequestAnswer}, out.Problems...)
	}
	return out
}

// watchFactsSignal is the signal of a watch case as the facts of its
// report read it.
func watchFactsSignal(sig client.Signal, evidenceID string) report.Signal {
	s := factsSignal(sig, evidenceID)
	s.Operation, s.CallerWatched, s.Rule = sig.Operation, sig.CredentialRef != "", sig.Rule
	return s
}

// requestTool reports a tool that answers from the copy of requests.
func requestTool(tool string) bool {
	return tool == report.ToolSummarizeRequests || tool == report.ToolComparePeriods
}

// requestAnswer is what set gives to the arguments of a row of a request
// tool, with its coverage and the real callers and tenants behind the refs
// that it shows.
type requestAnswer struct {
	strict   json.RawMessage
	coverage string
	names    map[string]string
}

// computeAnswer computes the answer of a request tool again. It reports
// false for arguments that set cannot answer.
func computeAnswer(set requestset.Set, r client.OperatorEvidence) (requestAnswer, bool) {
	var (
		answer  any
		out     = requestAnswer{coverage: requestset.Complete, names: map[string]string{}}
		groupBy string
		keys    []string
		filter  requestset.Filter
	)
	switch r.Tool {
	case report.ToolSummarizeRequests:
		var a requestset.SummarizeArgs
		if json.Unmarshal(callArgs(r), &a) != nil {
			return out, false
		}
		s, err := set.Summarize(a)
		if err != nil {
			return out, false
		}
		answer, out.coverage, groupBy, filter = s, s.Coverage, a.GroupBy, a.Filter
		for _, g := range s.Groups {
			keys = append(keys, g.Key)
		}
	case report.ToolComparePeriods:
		var a requestset.CompareArgs
		if json.Unmarshal(callArgs(r), &a) != nil {
			return out, false
		}
		c, err := set.Compare(a)
		if err != nil {
			return out, false
		}
		answer, groupBy, filter = c, a.GroupBy, a.Filter
		for _, g := range c.Groups {
			keys = append(keys, g.Key)
		}
		if slices.ContainsFunc(c.Periods, func(p requestset.PeriodCount) bool { return p.Coverage != requestset.Complete }) {
			out.coverage = requestset.Partial
		}
	default:
		return out, false
	}
	name := func(refs map[string]string, shown []string) {
		for value, ref := range refs {
			if value != "" && slices.Contains(shown, ref) {
				out.names[ref] = value
			}
		}
	}
	switch groupBy {
	case requestset.ByCaller:
		name(set.Callers(), keys)
	case requestset.ByTenant:
		name(set.Tenants(), keys)
	}
	name(set.Callers(), []string{filter.Caller})
	var err error
	out.strict, err = json.Marshal(answer)
	return out, err == nil
}

// sameAnswer reports whether the stored strict answer of a request tool is
// the one that set gives to the row's arguments.
func sameAnswer(set requestset.Set, r client.OperatorEvidence) bool {
	a, ok := computeAnswer(set, r)
	return ok && sameJSON(a.strict, r.Strict)
}

// sameJSON compares two JSON documents by value, so the order of keys and
// the spacing do not count.
func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// callArgs are the arguments of a tool call, as the evidence service
// stored them.
func callArgs(r client.OperatorEvidence) json.RawMessage {
	var req struct {
		Args json.RawMessage `json:"args"`
	}
	_ = json.Unmarshal(r.Request, &req)
	return req.Args
}

// checkWatch checks a watch.v1 answer against the case's evidence rows,
// which the detector fetches itself, with CheckWatchAnswer. A report that
// fails stays on record, and operators see the rule-based one. Only a
// checked report that the match fits its history needs no person. An error
// means the check was cut short by shutdown.
func (w *Detector) checkWatch(ctx context.Context, c cases.JobClaim, sig client.Signal, evidenceID string, set requestset.Set,
	res investigator.Result) (cases.JobOutcome, error) {
	o := cases.JobOutcome{
		Status: res.Status,
		Report: marshalPresent(res.WatchReport),
		Trace:  marshalPresent(res.Trace),
		Usage:  marshalPresent(res.Usage),
		State:  cases.StateNeedsHuman,
		// The name came from the provider, through the investigator.
		ResponseModel: creditedModel(res.ResponseModel),
	}
	rows, err := w.evidence.Evidence(ctx, c.CaseID())
	if err != nil {
		if ctx.Err() != nil {
			return cases.JobOutcome{}, fmt.Errorf("fetch the evidence: %w", err)
		}
		w.log.Warn("evidence service did not answer, so the investigator's watch report stays unverified",
			"case_id", c.CaseID(), "job_id", c.ID, "err", err)
		o.Verification, o.Problems = cases.Unverified, []string{problemEvidenceUnanswered}
		o.Symptom = w.watchSymptom(ctx, c, "the detector could not check the report. "+reviewStep(o.State))
		return o, nil
	}
	check := CheckWatchAnswer(c.CaseID(), sig, evidenceID, set, rows, res.WatchReport)
	o.Verification, o.Problems = check.Verification, check.Problems
	o.DisplayedReport = marshalPresent(&watchDisplay{WatchReport: check.Shown, Check: check.Check})
	o.Assessment = string(check.Shown.Assessment)
	if check.Verification == cases.Verified && res.Status == investigator.StatusReported &&
		check.Shown.Assessment == report.AssessmentMatchesHistory {
		o.State = cases.StateReported
	}
	finding := assessmentPhrase(check.Shown.Assessment) + "."
	if check.Verification == cases.Rejected {
		finding = rejectedReport + finding
	}
	o.Symptom = w.watchSymptom(ctx, c, finding+" "+reviewStep(o.State))
	return o, nil
}

// watchSymptom is the text of the update after an investigation: the
// watch's headline, a fixed finding, and the detector's own count of the
// first minute or the count that the watch reached. It holds no model text
// and no text of the question.
func (w *Detector) watchSymptom(ctx context.Context, c cases.JobClaim, finding string) string {
	head, counted := "Watch "+cases.WatchID(c.WatchID)+" matched.", ""
	if n := c.Signal.Reads; n > 0 {
		counted = "\nThe first minute had " + matchWord(n) + "."
	}
	if wa, err := w.store.Watch(ctx, c.WatchID); err == nil {
		head = cases.WatchHeadline(wa)
		if wa.Rule.Several() {
			counted = "\nThe watch reached its count of " + wa.Rule.Reach() + "."
		}
	}
	return head + "\nInvestigation: " + finding + counted
}

func matchWord(n int) string {
	if n == 1 {
		return "1 match"
	}
	return thousands(n) + " matches"
}

// watchFailureSymptom is the text of the update when an investigation used
// up its attempts.
func (w *Detector) watchFailureSymptom(ctx context.Context, c cases.JobClaim) string {
	return w.watchSymptom(ctx, c, "could not finish. Open the case and decide what to do.")
}
