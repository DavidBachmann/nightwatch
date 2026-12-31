package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const watchedOp = "GET /v1/guests"

var watchMinute = time.Date(2026, 12, 30, 3, 41, 0, 0, time.UTC)

func watchSignal(watched bool) Signal {
	return Signal{EvidenceID: "E1", ObservedRequests: 1, Operation: watchedOp, CallerWatched: watched}
}

// watchCopy has one match by worker, who returned 17 records. With history,
// worker also used the operation in each of four earlier periods. Otherwise
// only web did.
func watchCopy(history bool) requestset.Set {
	s := requestset.Set{Service: "app", Environment: "production", Operation: watchedOp, Caller: "worker",
		Periods: []requestset.Period{{Start: watchMinute, End: watchMinute.Add(time.Minute), Coverage: requestset.Complete}}}
	add := func(p int, op, who string, records int) {
		row := requestset.Row{Period: p, At: s.Periods[p].Start, Operation: op, Caller: who, Outcome: "success", Status: 200, Records: []string{}}
		for i := range records {
			row.Records = append(row.Records, strings.Repeat("r", i+1))
		}
		s.Rows = append(s.Rows, row)
		s.Periods[p].Total++
		if op == s.Operation {
			s.Periods[p].Watched++
		}
	}
	add(0, watchedOp, "worker", 17)
	for d := 1; d <= 4; d++ {
		start := watchMinute.Add(-time.Duration(d) * time.Hour)
		s.Periods = append(s.Periods, requestset.Period{Start: start, End: start.Add(time.Hour), Coverage: requestset.Complete})
		if history {
			add(d, watchedOp, "worker", 1)
		} else {
			add(d, watchedOp, "web", 1)
			add(d, "GET /v1/thumbnails", "worker", 1)
		}
	}
	return s
}

func asJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func compared(t *testing.T, id string, s requestset.Set, a requestset.CompareArgs) EvidenceItem {
	t.Helper()
	c, err := s.Compare(a)
	if err != nil {
		t.Fatal(err)
	}
	return EvidenceItem{EvidenceID: id, Tool: ToolComparePeriods, Status: "ok", Args: asJSON(t, a), Data: asJSON(t, c)}
}

func summarized(t *testing.T, id string, s requestset.Set, a requestset.SummarizeArgs) EvidenceItem {
	t.Helper()
	c, err := s.Summarize(a)
	if err != nil {
		t.Fatal(err)
	}
	return EvidenceItem{EvidenceID: id, Tool: ToolSummarizeRequests, Status: "ok", Args: asJSON(t, a), Data: asJSON(t, c)}
}

func judgment(a Assessment, cites ...string) WatchJudgment {
	return WatchJudgment{Assessment: a, Summary: "The worker read guest data.", Unknowns: []string{"Why it did."}, NextStep: StepReviewCaller,
		Findings: []WatchFinding{{Text: "C1 used " + watchedOp + ".", Evidence: cites}}}
}

func watchProblems(j WatchJudgment, f WatchFacts) string {
	var out []string
	for _, p := range ValidateWatch(BuildWatch(j, f, SourceModel), f) {
		out = append(out, p.String())
	}
	return strings.Join(out, "\n")
}

func TestWatchAssessments(t *testing.T) {
	byOp := requestset.CompareArgs{GroupBy: requestset.ByOperation, Filter: requestset.Filter{Caller: "C1", Outcome: "success"}}
	everyone := requestset.CompareArgs{GroupBy: requestset.ByOperation, Filter: requestset.Filter{Outcome: "success"}}
	byCaller := requestset.CompareArgs{GroupBy: requestset.ByCaller, Filter: requestset.Filter{Operation: watchedOp, Outcome: "success"}}
	byOutcome := requestset.CompareArgs{GroupBy: requestset.ByOutcome, Filter: byCaller.Filter}
	mixed := byOp
	mixed.Filter.Outcome = ""
	refused := watchCopy(true)
	for i := range refused.Rows[1:] {
		refused.Rows[i+1].Outcome, refused.Rows[i+1].Status = "denied", 403
	}
	unnamed := watchCopy(true)
	unnamed.Rows[0].Caller = ""
	denied := byOp
	denied.Filter.Outcome = "denied"
	partial := watchCopy(true)
	partial.Periods[1].Coverage, partial.Periods[2].Coverage = requestset.Partial, requestset.Partial
	noArgs := compared(t, "E2", watchCopy(true), byOp)
	noArgs.Args = nil
	failed := compared(t, "E2", watchCopy(true), byOp)
	failed.Status = "missing"

	for _, tc := range []struct {
		name    string
		watched bool
		item    EvidenceItem
		j       WatchJudgment
		want    string // "" when the report is valid
	}{
		{"attention with a result", true, compared(t, "E2", watchCopy(false), byOp), judgment(AssessmentNeedsAttention, "E2"), ""},
		{"attention with the signal alone", true, compared(t, "E2", watchCopy(false), byOp), judgment(AssessmentNeedsAttention, "E1"), "assessment: needs_attention needs"},
		{"history of the caller by operation", true, compared(t, "E2", watchCopy(true), byOp), judgment(AssessmentMatchesHistory, "E2"), ""},
		{"history of the caller by caller", true, compared(t, "E2", watchCopy(true), byCaller), judgment(AssessmentMatchesHistory, "E2"), ""},
		{"history that is not cited", true, compared(t, "E2", watchCopy(true), byOp), judgment(AssessmentMatchesHistory, "E1"), "matches_history needs"},
		{"history with something new", true, compared(t, "E2", watchCopy(false), byOp), judgment(AssessmentMatchesHistory, "E2"), "marks " + watchedOp + " as new"},
		{"history of another caller", true, compared(t, "E2", watchCopy(false), everyone), judgment(AssessmentMatchesHistory, "E2"), "matches_history needs"},
		{"history of any caller", false, compared(t, "E2", watchCopy(true), byCaller), judgment(AssessmentMatchesHistory, "E2"), ""},
		{"any caller, not compared by caller", false, compared(t, "E2", watchCopy(false), byOutcome), judgment(AssessmentMatchesHistory, "E2"), "group_by caller"},
		{"any caller, one is new", false, compared(t, "E2", watchCopy(false), byCaller), judgment(AssessmentMatchesHistory, "E2"), "the comparison E2 marks C1 as new"},
		{"any caller, one has no name", false, compared(t, "E2", unnamed, byCaller), judgment(AssessmentMatchesHistory, "E2"), "leaves open whether a caller"},
		{"earlier refusals without an outcome", true, compared(t, "E2", refused, mixed), judgment(AssessmentMatchesHistory, "E2"), "Set filter.outcome to success"},
		{"earlier refusals with success", true, compared(t, "E2", refused, byOp), judgment(AssessmentMatchesHistory, "E2"), "as new"},
		{"history with two complete periods", true, compared(t, "E2", partial, byOp), judgment(AssessmentMatchesHistory, "E2"), "matches_history needs"},
		{"history of refused requests", true, compared(t, "E2", watchCopy(true), denied), judgment(AssessmentMatchesHistory, "E2"), "matches_history needs"},
		{"an answer without its question", true, noArgs, judgment(AssessmentMatchesHistory, "E2"), "E2 is neither"},
		{"an answer that failed", true, failed, judgment(AssessmentNeedsAttention, "E2"), "E2 is neither"},
		{"an ID that does not exist", true, failed, judgment(AssessmentCannotTell, "E9"), "E9 is neither"},
		{"cannot tell", true, failed, judgment(AssessmentCannotTell, "E1"), ""},
		{"another assessment", true, failed, judgment(AssessmentSuspectedMisuse, "E1"), "assessment: must be needs_attention"},
	} {
		got := watchProblems(tc.j, BuildWatchFacts(watchSignal(tc.watched), []EvidenceItem{tc.item}))
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A report cannot hide a comparison that marks something new by leaving it
// out. A new tenant or region is normal, so it blocks nothing.
func TestWatchHistoryRefusesAnUncitedNewGroup(t *testing.T) {
	set := watchCopy(true)
	for i := range set.Rows {
		set.Rows[i].Region, set.Rows[i].Tenant = "iad", "old"
	}
	set.Rows[0].Region, set.Rows[0].Tenant, set.Rows[0].Status = "ams", "new", 206
	set.Rows = append(set.Rows, set.Rows[0])
	set.Rows[len(set.Rows)-1].Status = 207
	set.Periods[0].Total++
	set.Periods[0].Watched++
	history := compared(t, "E2", set, requestset.CompareArgs{GroupBy: requestset.ByOperation, Filter: requestset.Filter{Caller: "C1", Outcome: "success"}})
	j := judgment(AssessmentMatchesHistory, "E2")
	for by, want := range map[string]string{
		requestset.ByRegion: "", requestset.ByTenant: "", requestset.ByStatus: "the comparison E3 marks 206, 207 as new",
	} {
		f := BuildWatchFacts(watchSignal(true), []EvidenceItem{history, compared(t, "E3", set, requestset.CompareArgs{GroupBy: by})})
		if got := watchProblems(j, f); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("by %s: problems %q, want %q", by, got, want)
		}
	}
}

func TestWatchNumbersAndNames(t *testing.T) {
	set := watchCopy(false)
	set.Operation, set.Rows[0].Operation, set.Rows[0].Region = "GET /v1/proof/:id", "GET /v1/proof/:id", "us-east-1"
	set.Periods[4].Start = watchMinute.Add(-7*24*time.Hour - time.Hour)
	set.Periods[4].End = set.Periods[4].Start.Add(61 * time.Minute)
	for i, r := range set.Rows {
		if r.Period == 4 {
			set.Rows[i].At = set.Periods[4].Start
		}
	}
	// The worker used the thumbnails in only two of the four earlier
	// periods.
	for _, i := range []int{2, 4} {
		set.Rows[i].Caller = "web"
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	sg := watchSignal(true)
	sg.Operation = set.Operation
	f := BuildWatchFacts(sg, []EvidenceItem{
		compared(t, "E2", set, requestset.CompareArgs{GroupBy: requestset.ByOperation, Filter: requestset.Filter{Caller: "C1", Outcome: "success"}}),
		summarized(t, "E3", set, requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByRegion}),
	})
	for text, want := range map[string]string{
		"New in at least 3 earlier periods.":                         "",
		"Not on each of the 7 days before.":                          "",
		"Used in 2 of the 4 earlier periods.":                        "",
		"C1 got 17 records in us-east-1 at 03:41:05Z on 2026-12-30.": "",
		"See E2: 2026-12-30T03:41:00.5Z.":                            "",
		"C1 used GET /v1/proof/:id, also written /v1/proof/:id.":     "",
		"About 99k records.":                                         "states 99k",
		"About 17k records.":                                         "states 17k",
		"About 17 thousand records.":                                 "states 17 thousand",
		"About 17% of them.":                                         "states 17%",
		"About 17 000 records.":                                      "states 000",
		"Some 50-60 records.":                                        "states 60",
		"Some 99/100 records.":                                       "states 99",
		"At 99:99.":                                                  "states 99",
		"On 2025-12-30.":                                             "names the date 2025-12-30",
		"At 2025-12-30T03:41:00Z.":                                   "names the date 2025-12-30",
		"On 2026-99-99.":                                             "states 2026",
		"Some 9\u0669 or \u00bd records.":                            "digits 0 to 9",
		"C9 did it.":                                                 "names C9",
		"New in P0.":                                                 "names a period such as P0",
		"In eu-west-9.":                                              "states 9",
		"This is proof.":                                             "must not say",
		"It is not GET /v1/proof/:id confirmed.":                     "must not say",
	} {
		j := judgment(AssessmentNeedsAttention, "E2")
		j.Findings[0].Text = text
		if got := watchProblems(j, f); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: problems %q, want %q", text, got, want)
		}
	}
}

func TestWatchTextRules(t *testing.T) {
	set := watchCopy(false)
	set.Rows = append(set.Rows, requestset.Row{Period: 0, At: watchMinute, Operation: "GET /v1/2024 x", Caller: "worker", Outcome: "denied", Status: 403})
	set.Periods[0].Total++
	f := BuildWatchFacts(watchSignal(true), []EvidenceItem{
		summarized(t, "E2", set, requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByOperation}),
		summarized(t, "E3", set, requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByStatus}),
	})
	long := strings.Repeat("a", MaxTextChars+1)
	for name, tc := range map[string]struct {
		edit func(*WatchJudgment)
		want string
	}{
		"measured numbers":       {func(j *WatchJudgment) { j.Summary = "At 03:41 C1 got 17 records, and HTTP 403 for GET /v1/2024 x." }, ""},
		"no findings":            {func(j *WatchJudgment) { j.Assessment, j.Findings = AssessmentCannotTell, nil }, ""},
		"a computed number":      {func(j *WatchJudgment) { j.Summary = "C1 got 16 more records." }, "summary: states 16"},
		"a number in a finding":  {func(j *WatchJudgment) { j.Findings[0].Text = "C1 got 99 records." }, "findings[0].text: states 99"},
		"a number in an unknown": {func(j *WatchJudgment) { j.Unknowns[0] = "What the other 42 callers did." }, "unknowns[0]: states 42"},
		"a proof word":           {func(j *WatchJudgment) { j.Summary = "Misuse confirmed." }, "summary: must not say"},
		"a link":                 {func(j *WatchJudgment) { j.Unknowns[0] = "See www.example.test." }, "unknowns[0]: must not hold a link"},
		"a control character":    {func(j *WatchJudgment) { j.Findings[0].Text = "a\nb" }, "findings[0].text: contains a control"},
		"a long summary":         {func(j *WatchJudgment) { j.Summary = strings.Repeat("a", MaxSummaryChars+1) }, "summary: has 401"},
		"a long unknown":         {func(j *WatchJudgment) { j.Unknowns[0] = long }, "unknowns[0]: has 301"},
		"no unknowns":            {func(j *WatchJudgment) { j.Assessment, j.Unknowns = AssessmentCannotTell, nil }, "unknowns: must list"},
		"seven unknowns":         {func(j *WatchJudgment) { j.Unknowns = strings.Split("a,b,c,d,e,f,g", ",") }, "unknowns: has 7"},
		"attention, no findings": {func(j *WatchJudgment) { j.Findings = nil }, "findings: must list"},
		"seven findings": {func(j *WatchJudgment) {
			for range 6 {
				j.Findings = append(j.Findings, j.Findings[0])
			}
		}, "findings: has 7"},
		"a finding without evidence": {func(j *WatchJudgment) { j.Findings[0].Evidence = nil }, "findings[0].evidence: must cite"},
		"another step":               {func(j *WatchJudgment) { j.NextStep = "end_session" }, "next_step: must be"},
	} {
		j := judgment(AssessmentNeedsAttention, "E2")
		tc.edit(&j)
		if got := watchProblems(j, f); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems %q, want %q", name, got, tc.want)
		}
	}
	r := BuildWatch(judgment(AssessmentNeedsAttention, "E2"), f, SourceModel)
	r.RecommendedAction.Text = "Block the caller."
	if ps := ValidateWatch(r, f); len(ps) != 1 || ps[0].Field != "recommended_action" {
		t.Errorf("a changed action text = %v", ps)
	}
}

func TestDeterministicWatch(t *testing.T) {
	early := watchCopy(false)
	early.Periods = early.Periods[:2]
	early.Rows = early.Rows[:3]
	anyCaller := func(s requestset.Set) requestset.Set { s.Caller = ""; return s }
	for _, tc := range []struct {
		name    string
		watched bool
		set     *requestset.Set
		op      string
		want    Assessment
		step    WatchStep
		text    string
	}{
		{"new for the caller", true, new(watchCopy(false)), watchedOp, AssessmentNeedsAttention, StepReviewCaller, "in no earlier period of the copy. Earlier periods with complete logs: 4."},
		{"used before", true, new(watchCopy(true)), watchedOp, AssessmentCannotTell, StepReviewCaller, "also had successful requests for GET /v1/guests in an earlier period"},
		{"too little history", true, &early, watchedOp, AssessmentCannotTell, StepWatchLonger, "do not show whether this use is new"},
		{"a new caller", false, new(anyCaller(watchCopy(false))), watchedOp, AssessmentNeedsAttention, StepReviewCaller, "Caller C1 had successful requests"},
		{"a known caller", false, new(anyCaller(watchCopy(true))), watchedOp, AssessmentCannotTell, StepReviewCaller, "Every caller with a successful request"},
		{"no answers", true, nil, watchedOp, AssessmentCannotTell, StepReviewCaller, "1 matching request for GET /v1/guests"},
		{"a name that breaks a rule", true, nil, "GET /proof/www.x", AssessmentCannotTell, StepReviewCaller, "for the watched operation"},
		{"a long name", true, nil, "GET /" + strings.Repeat("a", 250), AssessmentCannotTell, StepReviewCaller, "for the watched operation"},
	} {
		sg := watchSignal(tc.watched)
		sg.Operation = tc.op
		var items []EvidenceItem
		if tc.set != nil {
			ca, sa := WatchRuleQueries(sg)
			items = []EvidenceItem{compared(t, "E2", *tc.set, ca), summarized(t, "E3", *tc.set, sa)}
		}
		f := BuildWatchFacts(sg, items)
		r := DeterministicWatch(f)
		if ps := ValidateWatch(r, f); ps != nil {
			t.Errorf("%s: problems %v in %+v", tc.name, ps, r)
		}
		if r.Assessment != tc.want || r.NextStep != tc.step || !strings.Contains(r.Summary, tc.text) || r.Source != SourceDeterministic {
			t.Errorf("%s: %+v", tc.name, r)
		}
		if tc.set != nil && !strings.Contains(r.Findings[1].Text, "17 distinct records") {
			t.Errorf("%s: findings %+v", tc.name, r.Findings)
		}
	}
}

// The rule-based report never takes earlier refusals for earlier use, and
// it describes the caller that is new, not the largest one.
func TestDeterministicWatchDescribesWhatIsNew(t *testing.T) {
	build := func(watched bool, set requestset.Set) WatchReport {
		sg := watchSignal(watched)
		ca, sa := WatchRuleQueries(sg)
		f := BuildWatchFacts(sg, []EvidenceItem{compared(t, "E2", set, ca), summarized(t, "E3", set, sa)})
		r := DeterministicWatch(f)
		if ps := ValidateWatch(r, f); ps != nil {
			t.Errorf("problems %v in %+v", ps, r)
		}
		return r
	}
	refused := watchCopy(true)
	for i := range refused.Rows[1:] {
		refused.Rows[i+1].Outcome = "denied"
	}
	if r := build(true, refused); r.Assessment != AssessmentNeedsAttention || strings.Contains(r.Summary, "also") {
		t.Errorf("after refusals: %+v", r)
	}

	set := watchCopy(true)
	set.Caller = ""
	set.Rows = append(set.Rows, set.Rows[0], set.Rows[0])
	last := len(set.Rows) - 1
	set.Rows[last].Caller, set.Rows[last].Records = "stranger", []string{"a", "b"}
	set.Periods[0].Total += 2
	set.Periods[0].Watched += 2
	if r := build(false, set); r.Assessment != AssessmentNeedsAttention || !strings.Contains(r.Summary, "Caller C2") ||
		!strings.Contains(r.Findings[1].Text, "Caller C2 had 1 successful request") || !strings.Contains(r.Findings[1].Text, "2 distinct records") {
		t.Errorf("a new caller beside a larger one: %+v", r)
	}
}

// Ordinary requests of a busy caller fill the copy. The history of the
// watched operation is still whole, so both answers stay in reach.
func TestWatchBusyCaller(t *testing.T) {
	compareArgs, _ := WatchRuleQueries(watchSignal(true))
	if compareArgs.Filter != (requestset.Filter{Operation: watchedOp, Caller: "C1", Outcome: "success"}) {
		t.Fatalf("first comparison = %+v", compareArgs)
	}
	for _, history := range []bool{true, false} {
		set := watchCopy(history)
		for i := range set.Periods {
			set.Periods[i].Total += 300
		}
		if err := set.Validate(); err != nil {
			t.Fatal(err)
		}
		f := BuildWatchFacts(watchSignal(true), []EvidenceItem{compared(t, "E2", set, compareArgs)})
		if got := watchProblems(judgment(AssessmentMatchesHistory, "E2"), f); (got == "") != history {
			t.Errorf("history %v: problems %q", history, got)
		}
		if got := DeterministicWatch(f).Assessment; (got == AssessmentNeedsAttention) == history {
			t.Errorf("history %v: rule-based report says %s", history, got)
		}
	}
}

// With a count, the hour before the minute holds a part of the match. So a
// caller that only those two hold is new, and the hour is no history.
func TestWatchCountReachesIntoTheHourBefore(t *testing.T) {
	op := "GET /v1/" + strings.Repeat("x", 72)
	copyOf := func(historyDays int) requestset.Set {
		s := requestset.Set{Service: "app", Environment: "production", Operation: op, Periods: []requestset.Period{
			{Start: watchMinute, End: watchMinute.Add(time.Minute)}, {Start: watchMinute.Add(-time.Hour), End: watchMinute}}}
		for d := 1; d <= 4; d++ {
			s.Periods = append(s.Periods, requestset.Period{Start: watchMinute.AddDate(0, 0, -d), End: watchMinute.AddDate(0, 0, -d).Add(time.Minute)})
		}
		for p := range s.Periods {
			s.Periods[p].Coverage = requestset.Complete
			n := map[int]int{0: 1, 1: 4}[p]
			if p > 1 && p-1 <= historyDays {
				n = 1
			}
			for range n {
				s.Rows = append(s.Rows, requestset.Row{Period: p, At: s.Periods[p].Start, Operation: op, Caller: "partner", Outcome: "client_error", Status: 404})
				s.Periods[p].Total++
				s.Periods[p].Watched++
			}
		}
		return s
	}
	for _, watched := range []bool{true, false} {
		sig := watchSignal(watched)
		sig.Operation, sig.Rule = op, requestset.Trigger{Outcome: "client_error", Count: 5, Within: 10}
		compare, summarize := WatchRuleQueries(sig)
		if compare.Filter.Outcome != "client_error" {
			t.Fatalf("query = %+v", compare)
		}
		for days, want := range map[int]string{0: "in no earlier period", 2: "matches_history needs", 3: ""} {
			set := copyOf(days)
			if watched {
				set.Caller = "partner"
			}
			f := BuildWatchFacts(sig, []EvidenceItem{compared(t, "E2", set, compare), summarized(t, "E3", set, summarize)})
			j := judgment(AssessmentMatchesHistory, "E2")
			j.Findings[0].Text = "C1 got 5 client errors within 10 minutes."
			if got := watchProblems(j, f); want == "" && got != "" || !strings.Contains(got, want) {
				t.Errorf("watched %t, %d days of history: problems = %q, want %q", watched, days, got, want)
			}
			r := DeterministicWatch(f)
			if ps := ValidateWatch(r, f); ps != nil {
				t.Errorf("watched %t, %d days: the rule-based report breaks a rule: %v", watched, days, ps)
			}
			wantAssessment := AssessmentCannotTell
			if days == 0 {
				wantAssessment = AssessmentNeedsAttention
			}
			if r.Assessment != wantAssessment || !strings.HasPrefix(r.Summary, "The watch reached its count of 5 requests with a client error within 10 minutes. ") {
				t.Errorf("watched %t, %d days: report = %+v", watched, days, r)
			}
		}
	}
}
