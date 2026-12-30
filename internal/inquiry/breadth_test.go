package inquiry

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var breadthRule = BreadthRule{Factor: 5, Floor: 50}

// readSpec is one window of reads of the records route: n successful reads
// over distinct records, where read i returns record i mod distinct. The
// first noRefs reads carry no record refs. cred names the credential, or
// the sync credential when empty.
type readSpec struct {
	n, distinct, noRefs int
	cred                string
}

// refMarker prefixes every record ref, so a test can look for any ref in
// the output.
const refMarker = "recref-marker-"

// reads returns specs[k] in the window k hours before surgeWindow, spread
// over its first minute. A zero n leaves the window without observations.
func reads(specs ...readSpec) []observe.Observation {
	var out []observe.Observation
	for k, s := range specs {
		w := surgeWindow.Prior(k, time.Hour)
		cred := s.cred
		if cred == "" {
			cred = syncCred
		}
		for i := range s.n {
			o := observe.Observation{
				Source: "nw-demo", Service: "nw-demo", Environment: "production",
				Time:      w.From.Add(time.Duration(i) * time.Minute / time.Duration(s.n)),
				RequestID: fmt.Sprintf("b-%d-%s-%d", k, cred, i), Operation: recordsOp, Status: 200,
				Outcome: observe.OutcomeSuccess, CredentialRef: cred,
			}
			if i >= s.noRefs {
				o.RecordRefs = []string{fmt.Sprintf("%s%03d", refMarker, i%s.distinct)}
			}
			out = append(out, o)
		}
	}
	return out
}

// steadyReads is seven prior windows of 60 reads of three records.
func steadyReads(now readSpec) []observe.Observation {
	specs := []readSpec{now}
	for range PriorDays {
		specs = append(specs, readSpec{n: 60, distinct: 3})
	}
	return reads(specs...)
}

func breadthQuestion() Question {
	return Question{Window: surgeWindow, Period: time.Hour, Breadth: breadthRule}
}

// The scraping story: the same credential reads the same route as often as
// on every earlier hour, but 60 distinct records instead of 3. The case
// leads with a breadth change with every number as a fact, with or without
// the surge rule, because the volume stays flat.
func TestBreadthChange(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		q    Question
	}{
		{"breadth rule only", breadthQuestion()},
		{"volume flat under the surge rule", Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := steadyReads(readSpec{n: 60, distinct: 60})
			c := investigateWith(t, newStore(t), obs, feedInfo(obs), tc.q)
			if c.Headline.Kind != HeadlineBreadthChange || c.Headline.Novel || !slices.Equal(c.Headline.Breadth, []string{c.Headline.Subset}) {
				t.Fatalf("headline = %+v, want a breadth change", c.Headline)
			}
			head, _ := c.subset(c.Headline.Subset)
			if head.Selector != (Selector{Window: surgeWindow, Operation: recordsOp, Credential: syncCred}) || head.Members != 60 {
				t.Errorf("headline subset = %+v", head)
			}
			for k := 0; k <= PriorDays; k++ {
				want := int64(3)
				if k == 0 {
					want = 60
				}
				if f := factOf(t, c, head.Ref, MetricDistinctRecordsRead, c.prior(k)); f.int() != want || f.Unit != UnitRecords {
					t.Errorf("window %d holds %s distinct records (%s), want %d", k, valueText(f.Value), f.Unit, want)
				}
				if f := factOf(t, c, head.Ref, MetricSuccessful, c.prior(k)); f.int() != 60 {
					t.Errorf("window %d holds %d successful reads, want the flat 60", k, f.int())
				}
			}
			for m, want := range map[Metric]int64{MetricPriorMedianRecords: 3, MetricBreadthThreshold: 50,
				MetricPriorWindowsOrdinary: 7, MetricWithoutRecordRefs: 0} {
				if f := factOf(t, c, head.Ref, m, c.span(m)); f.int() != want || f.Coverage != CoverageComplete {
					t.Errorf("%s = %s (%s), want %d", m, valueText(f.Value), f.Coverage, want)
				}
			}
			if f := factOf(t, c, head.Ref, MetricBreadthFactor, Interval{}); f.int() != 5 || f.Unit != UnitTimes {
				t.Errorf("factor = %+v", f)
			}
			if f := factOf(t, c, head.Ref, MetricBreadthFloor, Interval{}); f.int() != 50 || f.Unit != UnitRecords {
				t.Errorf("floor = %+v", f)
			}
			text := caseText(t, c)
			for _, want := range []string{
				"60 successful requests for GET /v1/records from credential cred_vendor read 60 distinct records, " +
					"at or above the breadth threshold of 50 that the ordinary prior windows set.",
				"Under the breadth rule, 7 prior windows are ordinary for credential cred_vendor on this operation, and their median is 3 distinct records.",
				"The breadth threshold is 5 times the median and at least 50, so it is 50. In the window, credential cred_vendor on this operation read 60 distinct records.",
				"Every successful request in these windows carries record refs.",
				"An approved job, such as an indexer, can explain it.",
				"S2 records",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			brief, err := c.Briefing()
			if err != nil {
				t.Fatal(err)
			}
			if want := "which read 60 distinct records, at or above the breadth threshold of 50"; !strings.Contains(brief, want) {
				t.Errorf("briefing lacks %q: %s", want, brief)
			}
			if c.Watch == nil || c.Watch.Rule.Credential != syncCred {
				t.Errorf("watch = %+v, want one on the credential", c.Watch)
			}
		})
	}
}

// The rule needs the factor, the floor and MinPriorWindows ordinary prior
// windows. A window that reaches only part of it opens no breadth change.
func TestBreadthThresholds(t *testing.T) {
	t.Parallel()
	prior := func(distinct int) readSpec { return readSpec{n: 120, distinct: distinct} }
	for _, tc := range []struct {
		name  string
		specs []readSpec
		want  bool
	}{
		{"at the floor", []readSpec{{n: 60, distinct: 50}, prior(3), prior(3), prior(3), prior(3), prior(3), prior(3), prior(3)}, true},
		{"below the floor", []readSpec{{n: 60, distinct: 49}, prior(3), prior(3), prior(3), prior(3), prior(3), prior(3), prior(3)}, false},
		{"at the factor", []readSpec{{n: 120, distinct: 100}, prior(20), prior(20), prior(20), prior(20), prior(20), prior(20), prior(20)}, true},
		{"below the factor", []readSpec{{n: 120, distinct: 99}, prior(20), prior(20), prior(20), prior(20), prior(20), prior(20), prior(20)}, false},
		{"too few ordinary windows", []readSpec{{n: 60, distinct: 60}, prior(3), prior(3)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := reads(tc.specs...)
			s := newStore(t)
			_, a := assess(t, s, obs, breadthQuestion())
			if got := slices.ContainsFunc(a.Breaks, func(l Lead) bool { return l.Kind == HeadlineBreadthChange }); got != tc.want {
				t.Fatalf("breaks = %+v, want a breadth change %t", a.Breaks, tc.want)
			}
			if len(a.MissingRefs) != 0 {
				t.Errorf("breadth unknown = %+v; every read carries refs", a.MissingRefs)
			}
			c := investigateWith(t, s, obs, feedInfo(obs), breadthQuestion())
			if (c.Headline.Kind == HeadlineBreadthChange) != tc.want || (!tc.want && len(c.Headline.Breadth) != 0) {
				t.Errorf("headline = %+v", c.Headline)
			}
		})
	}
}

// One prior window holds reads without record refs. The rule makes no
// claim, the case still shows the pair and how many reads lack refs, and
// it says plainly that the logs lack the references to compare.
func TestBreadthUnknownWithoutRefs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		now, prior3   readSpec
		missing       int64
		windowRecords *int64
	}{
		{"a prior window", readSpec{n: 60, distinct: 60}, readSpec{n: 60, distinct: 3, noRefs: 10}, 10, i64(60)},
		{"the case window", readSpec{n: 60, distinct: 60, noRefs: 1}, readSpec{n: 60, distinct: 3}, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			specs := []readSpec{tc.now}
			for k := 1; k <= PriorDays; k++ {
				s := readSpec{n: 60, distinct: 3}
				if k == 3 {
					s = tc.prior3
				}
				specs = append(specs, s)
			}
			obs := reads(specs...)
			s := newStore(t)
			_, a := assess(t, s, obs, breadthQuestion())
			want := Lead{Operation: recordsOp, Credential: syncCred}
			if len(a.Breaks) != 0 || !slices.Equal(a.MissingRefs, []MissingRefs{{Lead: want, Completions: tc.missing}}) {
				t.Fatalf("assessment = %+v, want no break and the pair as unknown", a)
			}
			c := investigateWith(t, s, obs, feedInfo(obs), breadthQuestion())
			if c.Headline.Kind != HeadlineObservedCounts || len(c.Headline.Breadth) != 1 {
				t.Fatalf("headline = %+v, want the window with a breadth subset", c.Headline)
			}
			ref := c.Headline.Breadth[0]
			if sub, _ := c.subset(ref); sub.Selector != want.selector(surgeWindow) {
				t.Errorf("breadth subset = %+v", sub.Selector)
			}
			if f := factOf(t, c, ref, MetricWithoutRecordRefs, c.span(MetricWithoutRecordRefs)); f.int() != tc.missing || f.Unit != UnitRequests {
				t.Errorf("reads without refs = %s (%s), want %d", valueText(f.Value), f.Unit, tc.missing)
			}
			if f := factOf(t, c, ref, MetricDistinctRecordsRead, c.Window); !sameValue(f.Value, tc.windowRecords) {
				t.Errorf("window distinct records = %s (%s)", valueText(f.Value), f.Coverage)
			}
			for _, m := range []Metric{MetricPriorMedianRecords, MetricBreadthThreshold} {
				f := factOf(t, c, ref, m, c.span(m))
				if tc.missing == 10 && (f.known() || f.Coverage != CoverageIncomplete) {
					t.Errorf("%s = %s (%s), want no value", m, valueText(f.Value), f.Coverage)
				}
			}
			if f := factOf(t, c, ref, MetricDistinctRecordsRead, c.prior(3)); tc.missing == 10 && (f.known() || f.Coverage != CoverageIncomplete) {
				t.Errorf("prior window 3 = %s (%s), want unknown", valueText(f.Value), f.Coverage)
			}
			text := caseText(t, c)
			for _, want := range []string{
				fmt.Sprintf("For credential cred_vendor on GET /v1/records, %s in the case window and the 7 ordinary prior windows",
					count(tc.missing, UnitRequests, "successful")),
				"The logs lack the references to compare distinct records with earlier windows, so this case makes no breadth claim.",
				"Whether credential cred_vendor on GET /v1/records read more distinct records than before.",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			if tc.missing == 10 && !strings.Contains(text, "unknown") {
				t.Errorf("the comparison does not mark the window without refs:\n%s", text)
			}
		})
	}
}

// Logs without record refs never raise the question: the rule needs refs
// that already reach the floor.
func TestBreadthQuietWithoutAnyRefs(t *testing.T) {
	t.Parallel()
	obs := hourly(60, 60, 60, 60, 60, 60, 60, 60)
	s := newStore(t)
	_, a := assess(t, s, obs, breadthQuestion())
	if len(a.Breaks) != 0 || len(a.MissingRefs) != 0 {
		t.Fatalf("assessment = %+v", a)
	}
	if c := investigateWith(t, s, obs, feedInfo(obs), breadthQuestion()); len(c.Headline.Breadth) != 0 {
		t.Errorf("headline = %+v", c.Headline)
	}
}

// A prior window that an earlier case holds stays visible with its
// distinct count, and it does not set the median.
func TestBreadthExceptionStaysOutOfTheMedian(t *testing.T) {
	t.Parallel()
	specs := []readSpec{{n: 60, distinct: 60}}
	for k := 1; k <= PriorDays; k++ {
		s := readSpec{n: 60, distinct: 3}
		if k <= 4 {
			s.distinct = 40
		}
		specs = append(specs, s)
	}
	obs := reads(specs...)
	if c := investigateWith(t, newStore(t), obs, feedInfo(obs), breadthQuestion()); c.Headline.Kind == HeadlineBreadthChange {
		t.Fatalf("headline = %+v; four unmarked windows of 40 must raise the median", c.Headline)
	}
	in := feedInfo(obs)
	in.Exceptions = exceptionsIn(obs, 1, 2, 3, 4)
	c := investigateWith(t, newStore(t), obs, in, breadthQuestion())
	if c.Headline.Kind != HeadlineBreadthChange {
		t.Fatalf("headline = %+v, want a breadth change", c.Headline)
	}
	head := c.Headline.Subset
	if f := factOf(t, c, head, MetricPriorMedianRecords, c.span(MetricPriorMedianRecords)); f.int() != 3 {
		t.Errorf("median = %d, want 3", f.int())
	}
	if f := factOf(t, c, head, MetricDistinctRecordsRead, c.prior(1)); f.int() != 40 {
		t.Errorf("the exception window shows %d distinct records, want 40", f.int())
	}
	if text := caseText(t, c); !strings.Contains(text, "40 exception") || !strings.Contains(text, "4 prior windows are exceptions") {
		t.Errorf("text:\n%s", text)
	}
}

// A breadth change ranks after a surge and before the caller kinds, and it
// never repeats a surge or a new caller on the same reads. Grouped counts
// give the same breaks as the snapshot.
func TestBreadthRanking(t *testing.T) {
	t.Parallel()
	var obs []observe.Observation
	add := func(cred string, specs ...readSpec) {
		for i := range specs {
			specs[i].cred = cred
		}
		obs = append(obs, reads(specs...)...)
	}
	steady := func(now readSpec) []readSpec {
		out := []readSpec{now}
		for range PriorDays {
			out = append(out, readSpec{n: 60, distinct: 3})
		}
		return out
	}
	add("cred_crawl", steady(readSpec{n: 900, distinct: 900})...)
	add("cred_broad", steady(readSpec{n: 60, distinct: 60})...)
	add("cred_new", readSpec{n: 60, distinct: 60})
	q := Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}
	s := newStore(t)
	snap, a := assess(t, s, obs, q)
	want := []Lead{
		{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: "cred_crawl"},
		{Kind: HeadlineBreadthChange, Operation: recordsOp, Credential: "cred_broad"},
		{Kind: HeadlineNewCaller, Operation: recordsOp, Credential: "cred_new"},
	}
	if !slices.Equal(a.Breaks, want) {
		t.Fatalf("breaks = %+v, want %+v", a.Breaks, want)
	}
	if got := AssessCounts(countedReads(obs), surgeRule, breadthRule); !slices.Equal(got.Breaks, a.Breaks) {
		t.Errorf("counted breaks = %+v, snapshot breaks = %+v", got.Breaks, a.Breaks)
	}
	records, ordinary, noRefs, median, threshold, cov := CountedBreadth(countedReads(obs), breadthRule, want[1])
	if records != 60 || ordinary != 7 || noRefs != 0 || median != 3 || threshold != 50 || cov != CoverageComplete {
		t.Errorf("counted breadth = %d %d %d %d %d %s", records, ordinary, noRefs, median, threshold, cov)
	}
	q.Lead = &want[1]
	c, err := s.Investigate(context.Background(), snap, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Headline.Kind != HeadlineBreadthChange || !slices.Equal(c.Headline.Breadth, []string{c.Headline.Subset}) {
		t.Errorf("headline = %+v", c.Headline)
	}
}

// routeSurgeReads is the owner's review case: credentials A, B and C read
// the records route 60, 1 and 1 times in each of seven prior windows, and
// 60, 300 and 300 times in the case window. A reads 3 distinct records
// before and 60 now, and B reads bDistinct records now. With missingRef,
// one read of A in prior window 2 carries no record refs.
func routeSurgeReads(missingRef bool, bDistinct int) []observe.Observation {
	specs := func(cred string, now, prior readSpec) []readSpec {
		out := []readSpec{now}
		for range PriorDays {
			out = append(out, prior)
		}
		for i := range out {
			out[i].cred = cred
		}
		return out
	}
	a := specs("cred_a", readSpec{n: 60, distinct: 60}, readSpec{n: 60, distinct: 3})
	if missingRef {
		a[2].noRefs = 1
	}
	obs := reads(a...)
	obs = append(obs, reads(specs("cred_b", readSpec{n: 300, distinct: bDistinct}, readSpec{n: 1, distinct: 1})...)...)
	return append(obs, reads(specs("cred_c", readSpec{n: 300, distinct: 1}, readSpec{n: 1, distinct: 1})...)...)
}

// The route crosses its surge threshold of 620 while no caller crosses its
// own. The surge case still holds A's checked breadth comparison, credited
// to the breadth rule, and the window has no second break. Grouped counts
// give the same. Without one of A's record lists, the case says that A's
// breadth is unknown, and the route surge stays.
func TestBreadthStaysVisibleInARouteSurge(t *testing.T) {
	t.Parallel()
	surge := Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp}
	a := Lead{Operation: recordsOp, Credential: "cred_a"}
	q := Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}
	for _, tc := range []struct {
		name       string
		missingRef bool
		text       []string
	}{
		{"every read lists its records", false, []string{
			"Under the breadth rule, 7 prior windows are ordinary for credential cred_a on this operation, and their median is 3 distinct records.",
			"In the window, credential cred_a on this operation read 60 distinct records.",
			"The surge already covers these requests, so the breadth change opens no case of its own.",
		}},
		{"one read of A lists none", true, []string{
			"For credential cred_a on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
			"The logs lack the references to compare distinct records with earlier windows, so this case makes no breadth claim.",
			"Whether credential cred_a on GET /v1/records read more distinct records than before.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := routeSurgeReads(tc.missingRef, 1)
			s := newStore(t)
			_, as := assess(t, s, obs, q)
			counted := AssessCounts(countedReads(obs), surgeRule, breadthRule)
			for name, got := range map[string]Assessment{"snapshot": as, "grouped counts": counted} {
				if !slices.Equal(got.Breaks, []Lead{surge}) || len(got.SurgeBreadth) != 1 || !slices.Equal(got.SurgeBreadth[surge], []Lead{a}) ||
					len(got.MissingRefs) != 0 {
					t.Errorf("%s assessment = %+v, want the route surge alone, holding A's comparison", name, got)
				}
			}
			c := investigateWith(t, s, obs, feedInfo(obs), q)
			head, _ := c.subset(c.Headline.Subset)
			if c.Headline.Kind != HeadlineVolumeSurge || head.Selector != surge.selector(surgeWindow) || len(c.Headline.Breadth) != 1 {
				t.Fatalf("headline = %+v, subset %+v", c.Headline, head.Selector)
			}
			if f := factOf(t, c, head.Ref, MetricSurgeThreshold, c.span(MetricSurgeThreshold)); f.int() != 620 || head.Members != 660 {
				t.Errorf("surge threshold = %d with %d members, want 620 and 660", f.int(), head.Members)
			}
			ref := c.Headline.Breadth[0]
			if sub, _ := c.subset(ref); sub.Selector != a.selector(surgeWindow) {
				t.Errorf("breadth subset = %+v", sub.Selector)
			}
			median := factOf(t, c, ref, MetricPriorMedianRecords, c.span(MetricPriorMedianRecords))
			if tc.missingRef != !median.known() || (!tc.missingRef && median.int() != 3) {
				t.Errorf("median = %s (%s)", valueText(median.Value), median.Coverage)
			}
			text := caseText(t, c)
			for _, want := range append(tc.text, "The window holds 660 successful requests for GET /v1/records, at or above the surge threshold of 620") {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			js, err := c.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(text, refMarker) || strings.Contains(string(js), refMarker) {
				t.Error("the case prints a record ref")
			}
			// Without the breadth subset, A's breadth facts fail the check.
			changed := clone(c)
			changed.Headline.Breadth = nil
			if err := s.Verify(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "only a breadth subset records breadth facts") {
				t.Errorf("a case without its breadth subset: err = %v", err)
			}
		})
	}
}

// The owner's fixture: in the same 660 reads, B reads 100 distinct records
// across its 300 reads. With one record list of A missing, the one surge
// case shows B's increase and A's unknown breadth together, from the
// snapshot and from grouped counts. With A's list restored, it shows both
// increases, still in one case. Each comparison is credited to the rule.
func TestBreadthOwnersFixtureShowsBothCallers(t *testing.T) {
	t.Parallel()
	surge := Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp}
	a, b := Lead{Operation: recordsOp, Credential: "cred_a"}, Lead{Operation: recordsOp, Credential: "cred_b"}
	q := Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}
	increaseB := "Under the breadth rule, 7 prior windows are ordinary for credential cred_b on this operation, and their median is 1 distinct record."
	for _, tc := range []struct {
		name       string
		missingRef bool
		text       []string
	}{
		{"A lacks one record list", true, []string{
			increaseB,
			"In the window, credential cred_b on this operation read 100 distinct records.",
			"For credential cred_a on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
			"Whether credential cred_a on GET /v1/records read more distinct records than before.",
		}},
		{"A's list restored", false, []string{
			increaseB,
			"In the window, credential cred_b on this operation read 100 distinct records.",
			"In the window, credential cred_a on this operation read 60 distinct records.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := routeSurgeReads(tc.missingRef, 100)
			s := newStore(t)
			_, as := assess(t, s, obs, q)
			counted := AssessCounts(countedReads(obs), surgeRule, breadthRule)
			for name, got := range map[string]Assessment{"snapshot": as, "grouped counts": counted} {
				if !slices.Equal(got.Breaks, []Lead{surge}) || !slices.Equal(got.SurgeBreadth[surge], []Lead{b, a}) {
					t.Errorf("%s assessment = %+v, want the route surge alone, holding B and A", name, got)
				}
			}
			c := investigateWith(t, s, obs, feedInfo(obs), q)
			if c.Headline.Kind != HeadlineVolumeSurge || len(c.Headline.Breadth) != 2 {
				t.Fatalf("headline = %+v, want the route surge with two breadth subsets", c.Headline)
			}
			bRef, aRef := c.Headline.Breadth[0], c.Headline.Breadth[1]
			if f := factOf(t, c, bRef, MetricBreadthThreshold, c.span(MetricBreadthThreshold)); f.int() != 50 {
				t.Errorf("B's threshold = %s (%s), want 50", valueText(f.Value), f.Coverage)
			}
			if f := factOf(t, c, aRef, MetricBreadthThreshold, c.span(MetricBreadthThreshold)); f.known() == tc.missingRef {
				t.Errorf("A's threshold = %s (%s), known %t", valueText(f.Value), f.Coverage, !tc.missingRef)
			}
			text := caseText(t, c)
			for _, want := range tc.text {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			js, err := c.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(text, refMarker) || strings.Contains(string(js), refMarker) {
				t.Error("the case prints a record ref")
			}
		})
	}
}

// twoBroadReads is the verifier's probe: A and D each read the records
// route 60 times over 3 records in every prior window, and B, C, E and F
// once. In the case window A reads 60 distinct records, D 55, and B, C, E
// and F others reads each. With missingRef, one read of D in prior window 3
// carries no record refs.
func twoBroadReads(others int, missingRef bool) []observe.Observation {
	specs := func(cred string, now, prior readSpec) []readSpec {
		out := []readSpec{now}
		for range PriorDays {
			out = append(out, prior)
		}
		for i := range out {
			out[i].cred = cred
		}
		return out
	}
	d := specs("cred_d", readSpec{n: 60, distinct: 55}, readSpec{n: 60, distinct: 3})
	if missingRef {
		d[3].noRefs = 1
	}
	obs := append(reads(specs("cred_a", readSpec{n: 60, distinct: 60}, readSpec{n: 60, distinct: 3})...), reads(d...)...)
	for _, cred := range []string{"cred_b", "cred_c", "cred_e", "cred_f"} {
		obs = append(obs, reads(specs(cred, readSpec{n: others, distinct: 1}, readSpec{n: 1, distinct: 1})...)...)
	}
	return obs
}

// A route surge covers two callers that broaden. The surge case shows both
// comparisons, A first with more distinct records, each with its facts and
// checked, and the grouped counts list both. Without one of D's record
// lists, D's breadth is unknown, A's change stays, and so does the surge.
// With a little less volume, the route does not surge, and A and D are two
// breadth changes of their own.
func TestBreadthOfEveryCallerStaysInARouteSurge(t *testing.T) {
	t.Parallel()
	surge := Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp}
	a, d := Lead{Operation: recordsOp, Credential: "cred_a"}, Lead{Operation: recordsOp, Credential: "cred_d"}
	q := Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}
	t.Run("below the route's threshold", func(t *testing.T) {
		t.Parallel()
		obs := twoBroadReads(275, false)
		_, as := assess(t, newStore(t), obs, q)
		want := []Lead{{Kind: HeadlineBreadthChange, Operation: recordsOp, Credential: "cred_a"},
			{Kind: HeadlineBreadthChange, Operation: recordsOp, Credential: "cred_d"}}
		if !slices.Equal(as.Breaks, want) {
			t.Errorf("breaks = %+v, want two breadth changes", as.Breaks)
		}
	})
	for _, tc := range []struct {
		name       string
		missingRef bool
		text       []string
	}{
		{"both broaden", false, []string{
			"In the window, credential cred_a on this operation read 60 distinct records.",
			"In the window, credential cred_d on this operation read 55 distinct records.",
		}},
		{"D lacks one record list", true, []string{
			"In the window, credential cred_a on this operation read 60 distinct records.",
			"For credential cred_d on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
			"Whether credential cred_d on GET /v1/records read more distinct records than before.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := twoBroadReads(285, tc.missingRef)
			s := newStore(t)
			_, as := assess(t, s, obs, q)
			counted := AssessCounts(countedReads(obs), surgeRule, breadthRule)
			for name, got := range map[string]Assessment{"snapshot": as, "grouped counts": counted} {
				if !slices.Equal(got.Breaks, []Lead{surge}) || !slices.Equal(got.SurgeBreadth[surge], []Lead{a, d}) {
					t.Errorf("%s assessment = %+v, want the route surge holding A and D", name, got)
				}
			}
			c := investigateWith(t, s, obs, feedInfo(obs), q)
			if f := factOf(t, c, c.Headline.Subset, MetricSurgeThreshold, c.span(MetricSurgeThreshold)); c.Headline.Kind != HeadlineVolumeSurge ||
				f.int() != 1240 {
				t.Fatalf("headline = %+v with threshold %d, want the route surge at 1240", c.Headline, f.int())
			}
			if len(c.Headline.Breadth) != 2 {
				t.Fatalf("breadth subsets = %v, want A and D", c.Headline.Breadth)
			}
			for i, l := range []Lead{a, d} {
				ref := c.Headline.Breadth[i]
				if sub, _ := c.subset(ref); sub.Selector != l.selector(surgeWindow) {
					t.Errorf("breadth subset %s = %+v, want %+v", ref, sub.Selector, l)
				}
				threshold := factOf(t, c, ref, MetricBreadthThreshold, c.span(MetricBreadthThreshold))
				if unknown := i == 1 && tc.missingRef; threshold.known() == unknown || (!unknown && threshold.int() != 50) {
					t.Errorf("%s threshold = %s (%s)", ref, valueText(threshold.Value), threshold.Coverage)
				}
			}
			text := caseText(t, c)
			for _, want := range tc.text {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			// Dropping D's subset fails the check.
			changed := clone(c)
			changed.Headline.Breadth = changed.Headline.Breadth[:1]
			if err := s.Verify(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "only a breadth subset records breadth facts") {
				t.Errorf("a case without D's subset: err = %v", err)
			}
		})
	}
}

// A credential that surges and also broadens gets its breadth comparison
// in its own surge case, credited to the breadth rule.
func TestBreadthOfASurgingCredential(t *testing.T) {
	t.Parallel()
	obs := steadyReads(readSpec{n: 900, distinct: 900})
	q := Question{Window: surgeWindow, Period: time.Hour, Surge: surgeRule, Breadth: breadthRule}
	s := newStore(t)
	_, as := assess(t, s, obs, q)
	surge := Lead{Kind: HeadlineVolumeSurge, Operation: recordsOp, Credential: syncCred}
	if !slices.Equal(as.Breaks, []Lead{surge}) || !slices.Equal(as.SurgeBreadth[surge], []Lead{{Operation: recordsOp, Credential: syncCred}}) {
		t.Fatalf("assessment = %+v", as)
	}
	c := investigateWith(t, s, obs, feedInfo(obs), q)
	if c.Headline.Kind != HeadlineVolumeSurge || !slices.Equal(c.Headline.Breadth, []string{c.Headline.Subset}) {
		t.Fatalf("headline = %+v, want the surge subset as its own breadth subset", c.Headline)
	}
	text := caseText(t, c)
	for _, want := range []string{
		"900 successful requests for GET /v1/records come from credential cred_vendor, at or above the surge threshold of 600",
		"Under the breadth rule, 7 prior windows are ordinary for credential cred_vendor on this operation, and their median is 3 distinct records.",
		"In the window, credential cred_vendor on this operation read 900 distinct records.",
		"The surge already covers these requests, so the breadth change opens no case of its own.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// countedReads groups observations into counted windows, as the detector's SQL
// counts would.
func countedReads(obs []observe.Observation) [PriorDays + 1]CountedWindow {
	var out [PriorDays + 1]CountedWindow
	type pair struct{ op, cred string }
	for k := range out {
		w := surgeWindow.Prior(k, time.Hour)
		counts, refs := map[pair]*Count{}, map[pair]map[string]bool{}
		var order []pair
		for _, o := range obs {
			if !w.contains(o.Time) {
				continue
			}
			p := pair{o.Operation, o.CredentialRef}
			if counts[p] == nil {
				counts[p], refs[p] = &Count{Operation: p.op, Credential: p.cred}, map[string]bool{}
				order = append(order, p)
			}
			counts[p].Successful++
			if o.RecordRefs == nil {
				counts[p].WithoutRefs++
			}
			for _, r := range o.RecordRefs {
				refs[p][r] = true
			}
		}
		out[k].Observed = len(order) > 0
		for _, p := range order {
			counts[p].Records = int64(len(refs[p]))
			out[k].Counts = append(out[k].Counts, *counts[p])
		}
	}
	return out
}

// An operation whose logs name no credential compares as a whole.
func TestBreadthWithoutCredentials(t *testing.T) {
	t.Parallel()
	obs := steadyReads(readSpec{n: 60, distinct: 60})
	for i := range obs {
		obs[i].CredentialRef = ""
	}
	c := investigateWith(t, newStore(t), obs, feedInfo(obs), breadthQuestion())
	head, _ := c.subset(c.Headline.Subset)
	if c.Headline.Kind != HeadlineBreadthChange || head.Selector != (Selector{Window: surgeWindow, Operation: recordsOp}) {
		t.Fatalf("headline = %+v, subset %+v", c.Headline, head.Selector)
	}
	if text := caseText(t, c); !strings.Contains(text, "60 successful requests for GET /v1/records read 60 distinct records") {
		t.Errorf("text:\n%s", text)
	}
}

// Verify recomputes every breadth fact from the rows.
func TestVerifyRejectsTamperedBreadth(t *testing.T) {
	t.Parallel()
	obs := steadyReads(readSpec{n: 60, distinct: 60})
	s := newStore(t)
	base := investigateWith(t, s, obs, feedInfo(obs), breadthQuestion())
	head := base.Headline.Subset
	// set changes the headline's fact of m in window k, or over its span
	// when k is negative.
	set := func(m Metric, k int, v int64) func(*Case) {
		return func(c *Case) {
			w := c.span(m)
			if k >= 0 {
				w = c.prior(k)
			}
			for i, f := range c.Facts {
				if f.Subset == head && f.Metric == m && f.Window.equal(w) {
					*c.Facts[i].Value = v
					return
				}
			}
			t.Fatalf("no %s fact", m)
		}
	}
	for _, tc := range []struct {
		name   string
		tamper func(c *Case)
		want   string
	}{
		{"the window's distinct count", set(MetricDistinctRecordsRead, 0, 600), "says 600 (complete), the store gives 60"},
		{"a prior distinct count", set(MetricDistinctRecordsRead, 4, 30), "says 30 (complete), the store gives 3"},
		{"the median", set(MetricPriorMedianRecords, -1, 1), "says 1 (complete), the store gives 3"},
		{"the threshold", set(MetricBreadthThreshold, -1, 5), "says 5 (complete), the store gives 50"},
		{"reads without refs", set(MetricWithoutRecordRefs, -1, 2), "says 2 (complete), the store gives 0"},
		{"the factor", func(c *Case) { c.Breadth.Factor = 2 }, "the breadth rule differs from the store"},
		{"the breadth subset", func(c *Case) { c.Headline.Breadth = []string{"S1"} }, "only a breadth subset records breadth facts"},
		{"the kind", func(c *Case) { c.Headline.Kind = HeadlineCallerChange }, "the evidence gives breadth_change"},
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

// Record refs stay opaque: no rendering of a case prints one.
func TestBreadthCasePrintsNoRef(t *testing.T) {
	t.Parallel()
	for _, specs := range [][]readSpec{
		{{n: 60, distinct: 60}},
		{{n: 60, distinct: 60}, {n: 60, distinct: 3, noRefs: 5}},
	} {
		now := specs[0]
		obs := steadyReads(now)
		if len(specs) > 1 {
			full := []readSpec{now}
			for k := 1; k <= PriorDays; k++ {
				full = append(full, specs[1])
			}
			obs = reads(full...)
		}
		c := investigateWith(t, newStore(t), obs, feedInfo(obs), breadthQuestion())
		text := caseText(t, c)
		md, err := c.Markdown()
		if err != nil {
			t.Fatal(err)
		}
		js, err := c.JSON()
		if err != nil {
			t.Fatal(err)
		}
		brief, err := c.Briefing()
		if err != nil {
			t.Fatal(err)
		}
		for name, out := range map[string]string{"text": text, "markdown": md, "json": string(js), "briefing": brief} {
			if strings.Contains(out, refMarker) {
				t.Errorf("the %s of case %s (%s) prints a record ref", name, c.ID, c.Headline.Kind)
			}
		}
	}
}

func TestBreadthRuleValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		b    BreadthRule
		want string
	}{
		{BreadthRule{Factor: 5}, "breadth floor must be between 1"},
		{BreadthRule{Floor: 50}, "a breadth floor needs a breadth factor"},
		{BreadthRule{Factor: 1001, Floor: 1}, "breadth factor must be between 0 and 1000"},
	} {
		q := Question{Window: surgeWindow, Breadth: tc.b}
		if err := q.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.b, err, tc.want)
		}
	}
}
