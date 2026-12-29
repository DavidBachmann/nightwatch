package inquiry

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	syncCred  = "cred_vendor"
	recordsOp = "GET /v1/records"
)

// surgeWindow is a five-minute window whose prior windows lie one hour
// apart, as in the live demo.
var surgeWindow = Interval{From: time.Date(2026, 12, 28, 9, 10, 0, 0, time.UTC), To: time.Date(2026, 12, 28, 9, 15, 0, 0, time.UTC)}

var surgeRule = SurgeRule{Factor: 10, Floor: 500}

// hourly returns counts[k] successful completions of the records route by
// the sync credential in the window k hours before surgeWindow, spread
// over its first minute. A negative count leaves the window without
// observations.
func hourly(counts ...int) []observe.Observation {
	var out []observe.Observation
	for k, n := range counts {
		w := surgeWindow.Prior(k, time.Hour)
		for i := range n {
			out = append(out, observe.Observation{
				Source: "nw-demo", Service: "nw-demo", Environment: "production",
				Time:      w.From.Add(time.Duration(i) * time.Minute / time.Duration(n)),
				RequestID: fmt.Sprintf("r-%d-%d", k, i), Operation: recordsOp, Status: 200,
				Outcome: observe.OutcomeSuccess, CredentialRef: syncCred,
			})
		}
	}
	return out
}

// feedInfo is the import of a live feed's store that observed the whole
// day, except in gaps.
func feedInfo(obs []observe.Observation, gaps ...Interval) ImportInfo {
	in := info(obs, true)
	in.Lines, in.Completions, in.Ignored, in.Duplicates = len(obs), len(obs), 0, 0
	in.Feed = &FeedCoverage{Span: Interval{From: surgeWindow.From.Add(-24 * time.Hour), To: surgeWindow.To.Add(time.Minute)}, Gaps: gaps}
	return in
}

func surgeQuestion() Question {
	return Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule}
}

func caseText(t *testing.T, c *Case) string {
	t.Helper()
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// The comparison windows lie one period apart, and the case says so: in
// the facts, the text, the briefing and the JSON.
func TestHourlyPeriod(t *testing.T) {
	t.Parallel()
	obs := hourly(60, 60, 60, 60, 60, 60, 60, 60)
	export := observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production",
		Time: surgeWindow.From.Add(2 * time.Minute), RequestID: "export-1", Operation: "GET /v1/records/export",
		Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: syncCred}
	obs = append(obs, export)
	c := investigateWith(t, newStore(t), obs, feedInfo(obs), surgeQuestion())

	if c.Headline.Kind != HeadlineNewOperation || !c.Headline.Novel {
		t.Fatalf("headline = %+v, want a new operation", c.Headline)
	}
	for k := 1; k <= PriorDays; k++ {
		want := Interval{From: surgeWindow.From.Add(-time.Duration(k) * time.Hour), To: surgeWindow.To.Add(-time.Duration(k) * time.Hour)}
		if f := factOf(t, c, windowSubset, MetricSuccessful, want); f.int() != 60 || f.Coverage != CoverageComplete {
			t.Errorf("prior window %d = %d (%s), want 60 complete", k, f.int(), f.Coverage)
		}
	}
	if got := summaryOf(t, c); got.PriorWindowsObserved != 7 {
		t.Errorf("summary = %s", summaryJSON(t, got))
	}
	text := caseText(t, c)
	for _, want := range []string{
		"Period         1 hour",
		"Comparison, the same interval in each of the earlier windows, 1 hour apart",
		"2026-12-28 02:10",
		"2026-12-28 09:10 (case)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	brief, err := c.Briefing()
	if err != nil {
		t.Fatal(err)
	}
	if want := "and none at this time in 7 earlier hours."; !strings.Contains(brief, want) {
		t.Errorf("briefing lacks %q: %s", want, brief)
	}
	out, err := c.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"period_seconds": 3600`) {
		t.Errorf("JSON lacks the period: %s", out[:200])
	}
}

// A daily case keeps its words: the default period is one day.
func TestDailyPeriodWords(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "app", false)
	if c.Period != DefaultPeriod {
		t.Fatalf("period = %s, want 24h", c.Period)
	}
	brief, err := c.Briefing()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(brief, "on 7 earlier days") {
		t.Errorf("briefing = %s", brief)
	}
	if text := caseText(t, c); strings.Contains(text, "Period ") || !strings.Contains(text, "the same clock interval on each date") {
		t.Errorf("text:\n%s", text)
	}
}

func TestQuestionPeriodValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q    Question
		want string
	}{
		{Question{Window: surgeWindow, Period: 30 * time.Second}, "whole seconds from 1m"},
		{Question{Window: Interval{From: surgeWindow.From, To: surgeWindow.From.Add(2 * time.Hour)}, Period: time.Hour}, "longer than the comparison period"},
		{Question{Window: surgeWindow, Surge: SurgeRule{Factor: 10}}, "surge floor must be between 1"},
		{Question{Window: surgeWindow, Surge: SurgeRule{Floor: 10}}, "a surge floor needs a surge factor"},
		{Question{Window: surgeWindow, Surge: SurgeRule{Factor: 1001, Floor: 1}}, "surge factor must be between 0 and 1000"},
	} {
		if err := tc.q.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.q, err, tc.want)
		}
	}
}

// The surge rule compares the window with the median of the ordinary prior
// windows: ten times the median and at least 500. While fewer than three
// windows are ordinary, the floor alone applies.
func TestVolumeSurge(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		counts    []int
		gaps      []Interval
		surge     bool
		threshold int64
		learning  bool
	}{
		{"the crawl", []int{859, 60, 60, 60, 60, 60, 60, 60}, nil, true, 600, false},
		{"at the floor", []int{500, 40, 40, 40, 40, 40, 40, 40}, nil, true, 500, false},
		{"below the floor", []int{499, 40, 40, 40, 40, 40, 40, 40}, nil, false, 0, false},
		{"below the factor", []int{599, 60, 60, 60, 60, 60, 60, 60}, nil, false, 0, false},
		{"two spikes among the priors", []int{859, 60, 859, 60, 900, 60, 60, 60}, nil, true, 600, false},
		{"too few prior windows", []int{859, 60, 60, -1, -1, -1, -1, -1}, nil, true, 500, true},
		{"too few prior windows, below the floor", []int{499, 1, 1, -1, -1, -1, -1, -1}, nil, false, 0, true},
		{"a partly observed prior", []int{859, 60, 60, 60, -1, -1, -1, -1},
			[]Interval{{From: surgeWindow.Prior(2, time.Hour).From.Add(time.Minute), To: surgeWindow.Prior(2, time.Hour).From.Add(2 * time.Minute)}},
			true, 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := hourly(tc.counts...)
			c := investigateWith(t, newStore(t), obs, feedInfo(obs, tc.gaps...), surgeQuestion())
			if !tc.surge {
				if c.Headline.Kind == HeadlineVolumeSurge {
					t.Fatalf("headline = %+v, want no surge", c.Headline)
				}
				return
			}
			if c.Headline.Kind != HeadlineVolumeSurge || c.Headline.Novel {
				t.Fatalf("headline = %+v, want a volume surge", c.Headline)
			}
			head, _ := c.subset(c.Headline.Subset)
			if head.Selector.Operation != recordsOp || head.Selector.Credential != syncCred || head.Members != int64(tc.counts[0]) {
				t.Errorf("headline subset = %+v", head)
			}
			if f := factOf(t, c, head.Ref, MetricSurgeThreshold, c.span(MetricSurgeThreshold)); f.int() != tc.threshold {
				t.Errorf("threshold = %d, want %d", f.int(), tc.threshold)
			}
			if f := factOf(t, c, head.Ref, MetricPriorMedian, c.span(MetricPriorMedian)); f.known() == tc.learning {
				t.Errorf("median = %s (%s), learning %t", valueText(f.Value), f.Coverage, tc.learning)
			}
			// The raw count of every observed prior window stays a fact,
			// spikes too.
			for k := 1; k <= PriorDays; k++ {
				if f := factOf(t, c, head.Ref, MetricSuccessful, c.prior(k)); tc.counts[k] >= 0 && f.int() != int64(tc.counts[k]) {
					t.Errorf("prior window %d = %d, want %d", k, f.int(), tc.counts[k])
				}
			}
			text := caseText(t, c)
			want := fmt.Sprintf("%d successful requests for GET /v1/records come from credential cred_vendor, at or above the surge threshold of %d",
				tc.counts[0], tc.threshold)
			if tc.learning {
				want = "so its baseline is still learning, and the surge threshold is the floor alone, 500."
			}
			if !strings.Contains(text, want) {
				t.Errorf("text lacks %q:\n%s", want, text)
			}
		})
	}
}

// exceptionsIn marks every observation in the given prior windows as held
// by an earlier case.
func exceptionsIn(obs []observe.Observation, windows ...int) map[string]bool {
	out := map[string]bool{}
	for _, k := range windows {
		for _, o := range obs {
			if surgeWindow.Prior(k, time.Hour).contains(o.Time) {
				out[o.Key()] = true
			}
		}
	}
	return out
}

// A prior window whose completions an earlier case already holds is an
// exception: it stays visible, and it does not set the threshold.
func TestSurgeExceptionsStayOutOfTheBaseline(t *testing.T) {
	t.Parallel()
	counts := []int{859, 859, 60, 859, 60, 859, 60, 859}
	obs := hourly(counts...)

	// Four spikes among seven priors set a median of 859 when nothing marks
	// them.
	plain := investigateWith(t, newStore(t), obs, feedInfo(obs), surgeQuestion())
	if plain.Headline.Kind == HeadlineVolumeSurge {
		t.Fatalf("headline = %+v; four unmarked spikes must raise the median", plain.Headline)
	}

	in := feedInfo(obs)
	in.Exceptions = exceptionsIn(obs, 1, 3, 5, 7)
	c := investigateWith(t, newStore(t), obs, in, surgeQuestion())
	if c.Headline.Kind != HeadlineVolumeSurge {
		t.Fatalf("headline = %+v, want a volume surge", c.Headline)
	}
	head := c.Headline.Subset
	checkMetric := func(m Metric, want int64) {
		t.Helper()
		if f := factOf(t, c, head, m, c.span(m)); f.int() != want {
			t.Errorf("%s = %d, want %d", m, f.int(), want)
		}
	}
	checkMetric(MetricPriorWindowsOrdinary, 3)
	checkMetric(MetricPriorMedian, 60)
	checkMetric(MetricSurgeThreshold, 600)
	for k := 1; k <= PriorDays; k++ {
		want := int64(0)
		if k%2 == 1 {
			want = 859
		}
		if f := factOf(t, c, head, MetricPriorExceptions, c.prior(k)); f.int() != want {
			t.Errorf("exceptions in prior window %d = %d, want %d", k, f.int(), want)
		}
	}
	text := caseText(t, c)
	for _, want := range []string{
		"3 prior windows are ordinary for credential cred_vendor on this operation, and their median is 60.",
		"The surge threshold is 10 times the median and at least 500, so it is 600.",
		"4 prior windows are exceptions",
		"859 exception",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// A job of 859 in every period leaves no ordinary window, so the pair's
// baseline stays learning. The floor alone then applies, and an attack of
// 5,859 still surges.
func TestSurgeWhileLearningUsesTheFloor(t *testing.T) {
	t.Parallel()
	obs := hourly(5859, 859, 859, 859, 859, 859, 859, 859)
	in := feedInfo(obs)
	in.Exceptions = exceptionsIn(obs, 1, 2, 3, 4, 5, 6, 7)
	c := investigateWith(t, newStore(t), obs, in, surgeQuestion())
	if c.Headline.Kind != HeadlineVolumeSurge {
		t.Fatalf("headline = %+v, want a volume surge", c.Headline)
	}
	if f := factOf(t, c, c.Headline.Subset, MetricSurgeThreshold, c.span(MetricSurgeThreshold)); f.int() != 500 {
		t.Errorf("threshold = %d, want the floor", f.int())
	}
	if f := factOf(t, c, c.Headline.Subset, MetricPriorWindowsOrdinary, c.span(MetricPriorWindowsOrdinary)); f.int() != 0 {
		t.Errorf("ordinary windows = %d, want 0", f.int())
	}
	if text := caseText(t, c); !strings.Contains(text, "7 prior windows are exceptions") {
		t.Errorf("text:\n%s", text)
	}
}

// SurgeThreshold applies the surge rule to counts that a caller took
// itself: the lower median of the ordinary windows, the factor and the
// floor, and the floor alone while fewer than three windows are ordinary.
// It leaves the caller's counts in their order.
func TestSurgeThreshold(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		counts            []int64
		median, threshold int64
		learning          bool
	}{
		{nil, 0, 500, true},
		{[]int64{90, 90}, 0, 500, true},
		{[]int64{1, 2, 1}, 1, 500, false},
		{[]int64{90, 60, 70, 80}, 70, 700, false},
		{[]int64{3, 1, 2, 2844, 1, 1, 2}, 2, 500, false},
	} {
		in := slices.Clone(tc.counts)
		median, threshold, learning := SurgeThreshold(surgeRule, in)
		if median != tc.median || threshold != tc.threshold || learning != tc.learning {
			t.Errorf("SurgeThreshold(%v) = %d, %d, %t, want %d, %d, %t", tc.counts, median, threshold, learning, tc.median,
				tc.threshold, tc.learning)
		}
		if !slices.Equal(in, tc.counts) {
			t.Errorf("SurgeThreshold changed its input to %v", in)
		}
	}
}

// callerWindows builds windows of the records route: per window k, the
// count of each credential, where an empty credential names none.
func callerWindows(windows ...map[string]int) []observe.Observation {
	var out []observe.Observation
	for k, counts := range windows {
		w := surgeWindow.Prior(k, time.Hour)
		n := 0
		for _, cred := range slices.Sorted(maps.Keys(counts)) {
			for range counts[cred] {
				out = append(out, observe.Observation{
					Source: "nw-demo", Service: "nw-demo", Environment: "production",
					Time:      w.From.Add(time.Duration(n) * 50 * time.Millisecond),
					RequestID: fmt.Sprintf("c-%d-%d", k, n), Operation: recordsOp, Status: 200,
					Outcome: observe.OutcomeSuccess, CredentialRef: cred,
				})
				n++
			}
		}
	}
	return out
}

func assess(t *testing.T, s *Store, obs []observe.Observation, q Question) (int64, Assessment) {
	t.Helper()
	ctx := context.Background()
	snap, err := s.Import(ctx, obs, feedInfo(obs))
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Assess(ctx, snap, q)
	if err != nil {
		t.Fatal(err)
	}
	return snap, a
}

// A surge does not disappear when caller logging breaks: the whole
// operation surges too, and the case shows how many completions name no
// credential without ever naming the usual credential.
func TestSurgeOfTheWholeOperation(t *testing.T) {
	t.Parallel()
	steady := map[string]int{"cred_a": 12}
	tenNew := map[string]int{}
	for i := range 10 {
		tenNew[fmt.Sprintf("cred_new_%d", i)] = 86
	}
	for _, tc := range []struct {
		name string
		now  map[string]int
		want []Lead
		none int64
	}{
		{"all name the usual credential", map[string]int{"cred_a": 859},
			[]Lead{{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: "cred_a"}}, 0},
		{"some name it", map[string]int{"cred_a": 12, "": 847},
			[]Lead{{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: ""}}, 847},
		{"none name a credential", map[string]int{"": 859},
			[]Lead{{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: ""}}, 859},
		{"ten new credentials", tenNew, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			windows := []map[string]int{tc.now, steady, steady, steady, steady, steady, steady, steady}
			s := newStore(t)
			snap, a := assess(t, s, callerWindows(windows...), surgeQuestion())
			if got := AssessCounts(countedOf(windows), surgeRule, BreadthRule{}); !slices.Equal(got.Breaks, a.Breaks) {
				t.Errorf("counted breaks = %+v, snapshot breaks = %+v", got.Breaks, a.Breaks)
			}
			if tc.want == nil {
				// The ten new credentials surge as a whole; each is also a
				// new caller on the familiar route.
				if len(a.Breaks) != 11 || a.Breaks[0] != (Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: ""}) {
					t.Fatalf("breaks = %+v, want the operation surge first and ten new callers", a.Breaks)
				}
				tc.want = a.Breaks[:1]
			} else if !slices.Equal(a.Breaks, tc.want) {
				t.Fatalf("breaks = %+v, want %+v", a.Breaks, tc.want)
			}
			q := surgeQuestion()
			q.Lead = &tc.want[0]
			c, err := s.Investigate(context.Background(), snap, q)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			if f := factOf(t, c, c.Headline.Subset, MetricNoCredential, c.Window); f.int() != tc.none {
				t.Errorf("completions without a credential = %d, want %d", f.int(), tc.none)
			}
			text := caseText(t, c)
			if tc.want[0].Credential == "" && strings.Contains(strings.SplitN(text, "\n", 2)[0], "cred_a") {
				t.Errorf("the headline names the usual credential:\n%s", text)
			}
			if tc.none > 0 && !strings.Contains(text, fmt.Sprintf("%d of the 859 name no credential.", tc.none)) {
				t.Errorf("text lacks the unknown count:\n%s", text)
			}
		})
	}
}

// countedOf turns the counts of callerWindows into grouped counts of fully
// observed windows.
func countedOf(windows []map[string]int) [PriorDays + 1]CountedWindow {
	var counted [PriorDays + 1]CountedWindow
	for k, w := range windows {
		counted[k].Observed = true
		for cred, n := range w {
			counted[k].Counts = append(counted[k].Counts, Count{Operation: recordsOp, Credential: cred, Successful: int64(n)})
		}
	}
	return counted
}

// Completions without a credential surge against their own prior windows,
// so a large named baseline never hides them, and the case never puts them
// on the named credential. The same 900 under a new credential surge as
// that credential. Grouped counts give the same breaks as the snapshot.
func TestUnnamedCompletionsSurgeOnTheirOwn(t *testing.T) {
	t.Parallel()
	prior := map[string]int{"cred_a": 1000, "": 10}
	for _, tc := range []struct {
		name string
		now  map[string]int
		want Lead
		text string
	}{
		{"no credential", map[string]int{"cred_a": 1000, "": 900},
			Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp, NoCredential: true},
			"900 successful requests for GET /v1/records name no credential, at or above the surge threshold of 500"},
		{"a new credential", map[string]int{"cred_a": 1000, "cred_b": 900},
			Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: "cred_b"},
			"900 successful requests for GET /v1/records come from credential cred_b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			windows := []map[string]int{tc.now, prior, prior, prior, prior, prior, prior, prior}
			s := newStore(t)
			snap, a := assess(t, s, callerWindows(windows...), surgeQuestion())
			if !slices.Equal(a.Breaks, []Lead{tc.want}) {
				t.Fatalf("breaks = %+v, want %+v", a.Breaks, tc.want)
			}
			if got := AssessCounts(countedOf(windows), surgeRule, BreadthRule{}); !slices.Equal(got.Breaks, a.Breaks) || got.Ordinary != a.Ordinary || got.Full != a.Full {
				t.Errorf("counted assessment = %+v, snapshot assessment = %+v", got, a)
			}
			q := surgeQuestion()
			q.Lead = &tc.want
			c, err := s.Investigate(context.Background(), snap, q)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			text := caseText(t, c)
			if headline := strings.SplitN(text, "\n", 2)[0]; !strings.Contains(headline, tc.text) || strings.Contains(headline, "cred_a") {
				t.Errorf("headline:\n%s", headline)
			}
			if tc.want.NoCredential && c.Watch != nil {
				t.Errorf("the case proposes a watch %+v; no watch rule selects completions without a credential", c.Watch)
			}
		})
	}
}

// A window with two breaks lists both, and each becomes its own case with
// its own membership.
func TestEveryBreakIsALead(t *testing.T) {
	t.Parallel()
	obs := hourly(859, 60, 60, 60, 60, 60, 60, 60)
	export := observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production",
		Time: surgeWindow.From.Add(30 * time.Second), RequestID: "export-1", Operation: "GET /v1/records/export",
		Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: syncCred}
	obs = append(obs, export)
	s := newStore(t)
	snap, a := assess(t, s, obs, surgeQuestion())
	want := []Lead{{Kind: HeadlineNewOperation, Operation: "GET /v1/records/export", Credential: syncCred}, {Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: syncCred}}
	if !slices.Equal(a.Breaks, want) || a.Full != 7 || a.Ordinary != 7 {
		t.Fatalf("assessment = %+v, want %+v", a, want)
	}
	var members []int64
	for _, l := range a.Breaks {
		q := surgeQuestion()
		q.Lead = &l
		c, err := s.Investigate(context.Background(), snap, q)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Verify(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		if c.Headline.Kind != l.Kind {
			t.Errorf("case %s leads with %s, want %s", c.ID, c.Headline.Kind, l.Kind)
		}
		seqs, err := s.SubsetMembers(context.Background(), c, c.Headline.Subset)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, int64(len(seqs)))
		// A tampered lead fails the check.
		changed := clone(c)
		changed.Lead = &Lead{Kind: HeadlineCallerChange, Operation: recordsOp, Credential: syncCred}
		if err := s.Verify(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "the lead differs from the store") {
			t.Errorf("tampered lead: err = %v", err)
		}
	}
	if !slices.Equal(members, []int64{1, 859}) {
		t.Errorf("members = %v, want 1 and 859", members)
	}
	q := surgeQuestion()
	q.Lead = &Lead{Kind: HeadlineVolumeSurge, Operation: "GET /v1/records/export"}
	if _, err := s.Investigate(context.Background(), snap, q); err == nil || !strings.Contains(err.Error(), "the window has no volume_surge break") {
		t.Errorf("a lead that is no break: err = %v", err)
	}
}

// A case led by a route that the owner has not approved proposes no watch,
// because no watch would ever match it.
func TestUnapprovedRouteProposesNoWatch(t *testing.T) {
	t.Parallel()
	obs := hourly(60, 60, 60, 60, 60, 60, 60, 60)
	dump := observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production",
		Time: surgeWindow.From.Add(30 * time.Second), RequestID: "dump-1", Operation: "GET /v1/admin/dump",
		Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: syncCred, UnapprovedRoute: true}
	obs = append(obs, dump)
	c := investigateWith(t, newStore(t), obs, feedInfo(obs), surgeQuestion())
	if c.Headline.Kind != HeadlineNewOperation || !c.Unapproved || c.Watch != nil {
		t.Fatalf("case = %+v, unapproved %t, watch %+v", c.Headline, c.Unapproved, c.Watch)
	}
	if text := c.WatchText(); !strings.Contains(text, "not approved, so no watch can match it") {
		t.Errorf("watch text = %q", text)
	}
}

// An operation whose logs name no credential surges as a whole.
func TestSurgeWithoutCredentials(t *testing.T) {
	t.Parallel()
	obs := hourly(859, 60, 60, 60, 60, 60, 60, 60)
	for i := range obs {
		obs[i].CredentialRef = ""
	}
	c := investigateWith(t, newStore(t), obs, feedInfo(obs), surgeQuestion())
	head, _ := c.subset(c.Headline.Subset)
	if c.Headline.Kind != HeadlineVolumeSurge || head.Selector != (Selector{Window: surgeWindow, Operation: recordsOp}) {
		t.Fatalf("headline = %+v, subset %+v", c.Headline, head.Selector)
	}
}

// Verify recomputes the surge facts from the rows.
func TestVerifyRejectsTamperedSurge(t *testing.T) {
	t.Parallel()
	obs := hourly(859, 60, 60, 60, 60, 60, 60, 60)
	s := newStore(t)
	base := investigateWith(t, s, obs, feedInfo(obs), surgeQuestion())
	head := base.Headline.Subset
	index := func(c *Case, m Metric, w Interval) int {
		for i, f := range c.Facts {
			if f.Subset == head && f.Metric == m && f.Window.equal(w) {
				return i
			}
		}
		t.Fatalf("no %s fact", m)
		return -1
	}
	for _, tc := range []struct {
		name   string
		tamper func(c *Case)
		want   string
	}{
		{"threshold", func(c *Case) { *c.Facts[index(c, MetricSurgeThreshold, c.span(MetricSurgeThreshold))].Value = 8590 },
			"says 8590 (complete), the store gives 600"},
		{"median", func(c *Case) { *c.Facts[index(c, MetricPriorMedian, c.span(MetricPriorMedian))].Value = 859 },
			"says 859 (complete), the store gives 60"},
		{"an exception", func(c *Case) { *c.Facts[index(c, MetricPriorExceptions, c.prior(2))].Value = 60 },
			"says 60 (complete), the store gives 0"},
		{"the factor", func(c *Case) { c.Surge.Factor = 2 }, "the surge rule or the lead differs from the store"},
		{"the kind", func(c *Case) { c.Headline.Kind = HeadlineCallerChange }, "only a surge subset records surge facts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clone(base)
			tc.tamper(c)
			if err := s.Verify(context.Background(), c); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if err := s.Verify(context.Background(), base); err != nil {
		t.Errorf("the untouched case fails: %v", err)
	}
}

// Investigate without a surge rule never finds a surge, so nightwatch
// investigate keeps its headlines.
func TestNoSurgeWithoutARule(t *testing.T) {
	t.Parallel()
	obs := hourly(859, 60, 60, 60, 60, 60, 60, 60)
	c := investigateWith(t, newStore(t), obs, feedInfo(obs), Question{Window: surgeWindow, Period: time.Hour})
	if c.Headline.Kind != HeadlineObservedCounts {
		t.Errorf("headline = %+v", c.Headline)
	}
}
