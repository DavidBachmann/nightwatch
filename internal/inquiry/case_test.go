package inquiry

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// The expected summaries of the synthetic example, key for key.
var exampleSummaries = map[string]Summary{
	"app":      {i64(859), i64(47), i64(2), true, 7, i64(0), "unknown", nil},
	"fly":      {i64(859), i64(47), i64(2), true, 7, i64(0), "unknown", nil},
	"loki":     {i64(859), i64(47), i64(2), true, 7, i64(0), "unknown", nil},
	"mixed":    {i64(859), i64(47), i64(2), true, 7, i64(0), "unknown", nil},
	"sparse":   {i64(859), i64(47), nil, false, 7, i64(0), "unknown", nil},
	"single":   {i64(859), i64(47), i64(2), true, 0, nil, "unknown", nil},
	"ordinary": {i64(859), i64(0), nil, true, 7, i64(0), "unknown", nil},
	"express":  {i64(859), i64(47), nil, false, 7, i64(0), "unknown", nil},
	"retained": {i64(859), i64(47), i64(2), true, 6, i64(0), "unknown", nil},
	// Without confirmed unique request IDs, the repeated line counts twice.
	"unsure": {i64(860), i64(48), i64(2), true, 7, i64(0), "unknown", nil},
}

func TestExampleSummaries(t *testing.T) {
	for _, name := range variantNames {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, c := exampleCase(t, name, true)
			got := summaryOf(t, c)
			if want := exampleSummaries[name]; !sameSummary(got, want) {
				t.Errorf("summary = %s\nwant      %s", summaryJSON(t, got), summaryJSON(t, want))
			}
		})
	}
}

// The JSON summary has exactly the keys a checker compares, and JSON null
// where the evidence cannot give a value.
func TestJSONSummaryKeys(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "sparse", true)
	out, err := c.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary map[string]json.RawMessage `json:"summary"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"successful_reads": "859", "focus_reads": "47", "distinct_tenants_in_focus": "null",
		"credential_known": "false", "prior_windows_observed": "7", "prior_focus_reads": "0",
		"authorization": `"unknown"`, "distinct_records_in_focus": "null",
	}
	if len(doc.Summary) != len(want) {
		t.Errorf("summary keys = %d, want %d", len(doc.Summary), len(want))
	}
	for k, v := range want {
		if got := string(doc.Summary[k]); got != v {
			t.Errorf("summary.%s = %s, want %s", k, got, v)
		}
	}
}

// Without a focus, the case finds the changed operation on its own, or
// leads with the observed counts when it cannot claim novelty.
func TestAutomaticHeadline(t *testing.T) {
	k := example()
	for _, tc := range []struct {
		variant string
		kind    HeadlineKind
		novel   bool
	}{
		{"app", HeadlineNewOperation, true},
		{"sparse", HeadlineNewOperation, true},
		{"express", HeadlineNewOperation, true},
		{"retained", HeadlineNewOperation, true},
		{"single", HeadlineObservedCounts, false},
		{"ordinary", HeadlineObservedCounts, false},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			t.Parallel()
			_, c := exampleCase(t, tc.variant, false)
			if c.Headline.Kind != tc.kind || c.Headline.Novel != tc.novel {
				t.Fatalf("headline = %+v, want %s novel=%t", c.Headline, tc.kind, tc.novel)
			}
			head, _ := c.subset(c.Headline.Subset)
			sum := summaryOf(t, c)
			if tc.kind == HeadlineNewOperation {
				if head.Selector.Operation != k.changed || !sameValue(sum.FocusReads, i64(47)) || !sameValue(sum.PriorFocusReads, i64(0)) {
					t.Errorf("headline subset = %+v, summary %s", head.Selector, summaryJSON(t, sum))
				}
				return
			}
			// A case that leads with the whole window has no focus subset.
			if head.Ref != windowSubset || sum.FocusReads != nil || sum.PriorFocusReads != nil ||
				sum.DistinctTenantsInFocus != nil || sum.DistinctRecordsInFocus != nil {
				t.Errorf("headline subset = %s, summary %s", head.Ref, summaryJSON(t, sum))
			}
		})
	}
}

// Another app, route, credential, counts, dates and clock time give the
// same kind of answer, so nothing in the product depends on the example.
func TestRenamedExample(t *testing.T) {
	k := renamed()
	for _, focus := range []string{k.changed, ""} {
		t.Run(fmt.Sprintf("focus=%t", focus != ""), func(t *testing.T) {
			t.Parallel()
			_, c := shared(t, "renamed/"+focus, func() ([]observe.Observation, ImportInfo) {
				obs := k.observations()
				return obs, info(obs, true)
			}, Question{Window: k.window(), Focus: focus})
			want := Summary{i64(500), i64(31), i64(3), true, 7, i64(0), "unknown", nil}
			if got := summaryOf(t, c); !sameSummary(got, want) {
				t.Errorf("summary = %s\nwant      %s", summaryJSON(t, got), summaryJSON(t, want))
			}
			head, _ := c.subset(c.Headline.Subset)
			if !c.Headline.Novel || head.Selector.Operation != k.changed || head.Selector.Credential != k.credential {
				t.Errorf("headline = %+v, subset %+v", c.Headline, head.Selector)
			}
			if c.Scope != (Scope{Source: k.source, Environment: k.environment}) {
				t.Errorf("scope = %+v", c.Scope)
			}
			text, err := c.Text()
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"31 successful requests for POST /v2/accounts/:accountId/invoices/bulk-download need review.",
				"The logs show 31 successful requests for POST /v2/accounts/:accountId/invoices/bulk-download from credential key_9b",
				"3 tenant IDs appear in the 31 requests: acct_7, acct_8, acct_9.",
				"2027-03-18 21:56 to 22:26 UTC",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
		})
	}
}

// small builds a short history directly: per night, a number of successful
// requests for each operation.
type night struct {
	day  int
	reqs map[string]int
}

// smallObservations adds one request at midnight before the first night and
// after the last, outside every window, so no window holds an export edge.
func smallObservations(nights []night, cred string) []observe.Observation {
	var out []observe.Observation
	edge := func(day int) observe.Observation {
		return observe.Observation{Source: "app", Environment: "prod", Time: time.Date(2026, 5, day, 0, 0, 0, 0, time.UTC),
			RequestID: fmt.Sprintf("edge-%d", day), Operation: "GET /health", Status: 200, Outcome: observe.OutcomeSuccess}
	}
	if len(nights) == 0 {
		return nil
	}
	out = append(out, edge(nights[0].day-1))
	for _, n := range nights {
		ops := make([]string, 0, len(n.reqs))
		for op := range n.reqs {
			ops = append(ops, op)
		}
		slices.Sort(ops)
		at := time.Date(2026, 5, n.day, 12, 0, 0, 0, time.UTC)
		for _, op := range ops {
			for i := range n.reqs[op] {
				out = append(out, observe.Observation{
					Source: "app", Environment: "prod", Time: at.Add(time.Duration(len(out)) * time.Second),
					RequestID: fmt.Sprintf("r-%d-%d", n.day, len(out)), Operation: op, Status: 200,
					Outcome: observe.OutcomeSuccess, CredentialRef: cred, TenantRef: fmt.Sprintf("t%d", i%4),
				})
			}
		}
	}
	return append(out, edge(nights[len(nights)-1].day+1))
}

var smallWindow = Interval{From: time.Date(2026, 5, 20, 11, 0, 0, 0, time.UTC), To: time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)}

func usual(day int) night { return night{day, map[string]int{"GET /a": 20}} }

// New operations rank by successful requests; the operation name breaks
// a tie.
func TestNoveltyRanking(t *testing.T) {
	t.Parallel()
	history := []night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19)}
	for _, tc := range []struct {
		name  string
		today map[string]int
		want  string
	}{
		{"most requests", map[string]int{"GET /a": 20, "GET /b": 3, "GET /c": 5}, "GET /c"},
		{"tie", map[string]int{"GET /a": 20, "GET /z": 4, "GET /m": 4}, "GET /m"},
		{"new beats familiar", map[string]int{"GET /a": 90, "GET /n": 1}, "GET /n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			c := investigate(t, s, smallObservations(append(slices.Clone(history), night{20, tc.today}), "k1"), Question{Window: smallWindow})
			head, _ := c.subset(c.Headline.Subset)
			if c.Headline.Kind != HeadlineNewOperation || head.Selector.Operation != tc.want {
				t.Errorf("headline = %+v, operation %q, want %q", c.Headline, head.Selector.Operation, tc.want)
			}
		})
	}
}

// With fewer than three observed prior windows a case gives counts only,
// and still reports the prior count it has.
func TestFewPriorWindows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newStore(t)
	obs := smallObservations([]night{usual(18), usual(19), {20, map[string]int{"GET /a": 20, "GET /b": 6}}}, "k1")
	snap, err := s.Import(ctx, obs, info(obs, true))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]*Case{}
	for _, focus := range []string{"", "GET /b"} {
		c, err := s.Investigate(ctx, snap, Question{Window: smallWindow, Focus: focus})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Verify(ctx, c); err != nil {
			t.Fatal(err)
		}
		cases[focus] = c
	}
	auto, focus := cases[""], cases["GET /b"]
	if auto.ID == focus.ID {
		t.Errorf("two cases share ID %s", auto.ID)
	}
	if auto.Headline.Kind != HeadlineObservedCounts || auto.Headline.Novel {
		t.Errorf("automatic headline = %+v", auto.Headline)
	}
	if focus.Headline.Kind != HeadlineFocus || focus.Headline.Novel {
		t.Errorf("focus headline = %+v", focus.Headline)
	}
	sum := summaryOf(t, focus)
	if sum.PriorWindowsObserved != 2 || !sameValue(sum.PriorFocusReads, i64(0)) || !sameValue(sum.FocusReads, i64(6)) {
		t.Errorf("summary = %s", summaryJSON(t, sum))
	}
	text, err := focus.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The window holds 6 successful requests for GET /b.",
		"The 2 observed prior windows show none for this operation from any credential. Only 2 prior windows have observations, so this case makes no novelty claim.",
		"Whether this activity is new. Only 2 prior windows have observations.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	autoText, err := auto.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The window holds 26 successful requests.",
		"Only 2 prior windows have observations, so this case makes no novelty claim.",
		"Export logs for the 7 dates before the window. Then run the investigation again.",
	} {
		if !strings.Contains(autoText, want) {
			t.Errorf("automatic text lacks %q:\n%s", want, autoText)
		}
	}
	for _, c := range []*Case{auto, focus} {
		if !slices.ContainsFunc(c.Unknowns, func(u Unknown) bool { return u.Code == UnknownHistory }) {
			t.Errorf("case %s lacks the history unknown", c.ID)
		}
	}
}

// A prior window without observations stays unknown: no value, no zero.
func TestSkippedWindowIsUnknown(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "retained", true)
	oldest := c.Window.Prior(PriorDays)
	for _, m := range []Metric{MetricObservations, MetricSuccessful} {
		f := factOf(t, c, windowSubset, m, oldest)
		if f.Value != nil || f.Coverage != CoverageNotObserved {
			t.Errorf("%s on %s = %s (%s), want no value", m, dateOf(oldest.From), valueText(f.Value), f.Coverage)
		}
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The 6 observed prior windows show none for this operation from any credential.",
		"These prior windows have no observations: 2026-12-21. The case counts them as unknown, not as zero.",
		"The export starts or ends inside these prior windows, so they are only partly observed: 2026-12-22.",
		"2026-12-21         not observed   not observed   not observed   not observed",
		"2026-12-22         859 partly     859 partly     0 partly       0 partly",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// Subset metrics follow the coverage of their fields: a distinct count
// needs the field on every successful member, and nil record refs differ
// from an empty list.
func TestSubsetCoverage(t *testing.T) {
	t.Parallel()
	at := smallWindow.From.Add(time.Hour)
	base := func(i int) observe.Observation {
		return observe.Observation{Source: "app", Environment: "prod", Time: at.Add(time.Duration(i) * time.Second),
			RequestID: fmt.Sprint("r", i), Operation: "GET /x", Status: 200, Outcome: observe.OutcomeSuccess,
			CredentialRef: "k1", TenantRef: "t1", Rows: new(int), RecordRefs: []string{}}
	}
	for _, tc := range []struct {
		name   string
		change func(i int, o *observe.Observation)
		check  func(t *testing.T, c *Case)
	}{
		{"complete", func(i int, o *observe.Observation) {
			*o.Rows = 2
			if i > 0 {
				o.RecordRefs = []string{"g1", fmt.Sprint("g", i+1)}
				o.TenantRef = "t2"
			}
		}, func(t *testing.T, c *Case) {
			want := map[Metric]*int64{MetricDistinctTenants: i64(2), MetricDistinctRecords: i64(3), MetricRows: i64(6), MetricCredentialKnown: i64(1)}
			checkMetrics(t, c, "S2", want, CoverageComplete)
			if c.Exposure.Status != ExposureDistinctRecords {
				t.Errorf("exposure = %s", c.Exposure.Status)
			}
		}},
		{"one tenant and one credential missing", func(i int, o *observe.Observation) {
			if i == 1 {
				o.TenantRef, o.CredentialRef = "", ""
			}
		}, func(t *testing.T, c *Case) {
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricDistinctTenants: nil, MetricDistinctCredentials: nil}, CoverageIncomplete)
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricCredentialKnown: i64(0)}, CoverageComplete)
		}},
		{"records not recorded", func(i int, o *observe.Observation) {
			o.RecordRefs, o.Rows = nil, nil
		}, func(t *testing.T, c *Case) {
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricDistinctRecords: nil, MetricRows: nil}, CoverageNotRecorded)
			if c.Exposure.Status != ExposureNotRecorded {
				t.Errorf("exposure = %s", c.Exposure.Status)
			}
		}},
		{"one response without refs", func(i int, o *observe.Observation) {
			if i == 2 {
				o.RecordRefs = nil
			}
		}, func(t *testing.T, c *Case) {
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricDistinctRecords: nil}, CoverageIncomplete)
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricRows: i64(0)}, CoverageComplete)
			if c.Exposure.Status != ExposureRows {
				t.Errorf("exposure = %s", c.Exposure.Status)
			}
		}},
		{"empty lists mean none returned", func(i int, o *observe.Observation) {}, func(t *testing.T, c *Case) {
			checkMetrics(t, c, "S2", map[Metric]*int64{MetricDistinctRecords: i64(0)}, CoverageComplete)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var obs []observe.Observation
			for i := range 3 {
				o := base(i)
				tc.change(i, &o)
				obs = append(obs, o)
			}
			// Requests outside the window keep the export's edges out of it.
			for i, at := range []time.Time{smallWindow.From.Add(-time.Hour), smallWindow.To.Add(time.Hour)} {
				obs = append(obs, observe.Observation{Source: "app", Environment: "prod", Time: at,
					RequestID: fmt.Sprint("edge", i), Operation: "GET /health", Status: 200, Outcome: observe.OutcomeSuccess})
			}
			c := investigate(t, newStore(t), obs, Question{Window: smallWindow, Focus: "GET /x"})
			tc.check(t, c)
		})
	}
}

func checkMetrics(t *testing.T, c *Case, subset string, want map[Metric]*int64, cov Coverage) {
	t.Helper()
	for m, v := range want {
		f := factOf(t, c, subset, m, c.Window)
		if !sameValue(f.Value, v) || f.Coverage != cov {
			t.Errorf("%s = %s (%s), want %s (%s)", m, valueText(f.Value), f.Coverage, valueText(v), cov)
		}
	}
}

// A further subset binds to the case window, records its own membership
// and facts, and passes Verify. A stale copy of the case cannot add one.
func TestAddSubset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := example().scaled(60, 7)
	obs := fly(k.observations())
	s := newStore(t)
	c := investigate(t, s, obs, Question{Window: k.window(), Focus: k.changed})
	stale := clone(c)

	var want int64
	for _, o := range obs {
		if k.window().contains(o.Time) && o.Operation == k.changed && o.TenantRef == "hotel_073" && o.Outcome == observe.OutcomeSuccess {
			want++
		}
	}
	sub, err := s.AddSubset(ctx, c, Selector{Window: c.Window, Operation: k.changed, Tenant: "hotel_073", Region: "fra"})
	if err != nil {
		t.Fatal(err)
	}
	if sub.Ref != fmt.Sprintf("S%d", len(stale.Subsets)+1) {
		t.Errorf("ref = %s", sub.Ref)
	}
	checkMetrics(t, c, sub.Ref, map[Metric]*int64{MetricSuccessful: i64(want), MetricDistinctTenants: i64(1)}, CoverageComplete)
	if err := s.Verify(ctx, c); err != nil {
		t.Fatal(err)
	}

	if _, err := s.AddSubset(ctx, stale, Selector{Window: c.Window, Tenant: "hotel_042"}); err == nil {
		t.Error("a stale copy of the case added a subset")
	}
	if len(stale.Subsets) != len(c.Subsets)-1 || len(stale.Facts) != len(c.Facts)-len(headlineMetrics)-PriorDays-1 {
		t.Errorf("a refused subset changed the case: %d subsets, %d facts", len(stale.Subsets), len(stale.Facts))
	}
	if _, err := s.AddSubset(ctx, c, Selector{Window: c.Window.Prior(1), Operation: k.changed}); err == nil {
		t.Error("added a subset with another window")
	}
}

// Without approval evidence every request is unknown, and none counts as
// unapproved.
func TestAuthorizationWithoutReceipts(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "app", true)
	r := newReader(c)
	a := c.Authorization
	m, u, k := r.lookupID(a.Matched), r.lookupID(a.Unmatched), r.lookupID(a.Unknown)
	if a.Conclusion != "unknown" || a.Assessment != "insufficient_evidence" || a.Subset != c.Headline.Subset {
		t.Errorf("authorization = %+v", a)
	}
	if m.int() != 0 || u.int() != 0 || k.int() != 47 || k.Coverage != CoverageNoReceipts {
		t.Errorf("matched %d, unmatched %d, unknown %d (%s)", m.int(), u.int(), k.int(), k.Coverage)
	}
	if got := authorizationText(newReader(c), c); got != "Unknown. No approval records were supplied. 0 matched, 0 unmatched, 47 unknown." {
		t.Errorf("text = %q", got)
	}
}

// The case binds to one service and environment.
func TestScopeChoice(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := smallObservations([]night{{20, map[string]int{"GET /a": 3}}}, "k1")
	staging := smallObservations([]night{{20, map[string]int{"GET /a": 5}}}, "k1")
	for i := range staging {
		staging[i].Environment, staging[i].RequestID = "staging", "s"+staging[i].RequestID
	}
	s := newStore(t)
	all := append(obs, staging...)
	snap, err := s.Import(ctx, all, info(all, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Investigate(ctx, snap, Question{Window: smallWindow}); err == nil || !strings.Contains(err.Error(), "choose one") {
		t.Errorf("err = %v, want a request to choose", err)
	}
	_, err = s.Investigate(ctx, snap, Question{Window: smallWindow, Environment: "test"})
	if err == nil || !strings.Contains(err.Error(), `service "" and environment "prod"; service "" and environment "staging"`) {
		t.Errorf("err = %v, want the scopes the snapshot holds", err)
	}
	c, err := s.Investigate(ctx, snap, Question{Window: smallWindow, Environment: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := summaryOf(t, c); !sameValue(got.SuccessfulReads, i64(5)) {
		t.Errorf("summary = %s", summaryJSON(t, got))
	}
}

func TestQuestionValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newStore(t)
	obs := smallObservations([]night{usual(20)}, "k1")
	snap, err := s.Import(ctx, obs, info(obs, true))
	if err != nil {
		t.Fatal(err)
	}
	from := smallWindow.From
	for _, w := range []Interval{
		{},
		{From: from, To: from},
		{From: from, To: from.Add(-time.Minute)},
		{From: from, To: from.Add(25 * time.Hour)},
	} {
		if _, err := s.Investigate(ctx, snap, Question{Window: w}); err == nil {
			t.Errorf("window %v: no error", w)
		}
	}
	if _, err := s.Investigate(ctx, snap+1, Question{Window: smallWindow}); err == nil {
		t.Error("unknown snapshot: no error")
	}
}

// The query methods answer the same questions the case asks.
func TestQueries(t *testing.T) {
	t.Parallel()
	k := example()
	s, c := exampleCase(t, "app", true)
	ctx := context.Background()
	// The same instants in another zone select the same observations.
	zone := time.FixedZone("UTC-7", -7*3600)
	local := Interval{From: k.window().From.In(zone), To: k.window().To.In(zone)}
	out, err := s.Outcomes(ctx, c.Snapshot, c.Scope, local)
	if err != nil {
		t.Fatal(err)
	}
	if out != (OutcomeCounts{Observations: 861, Success: 859, Denied: 2}) {
		t.Errorf("outcomes = %+v", out)
	}
	ops, err := s.Operations(ctx, c.Snapshot, c.Scope, k.window())
	if err != nil {
		t.Fatal(err)
	}
	want := []OperationCount{{k.usual, 812, k.credential}, {k.changed, 47, k.credential}}
	if !slices.Equal(ops, want) {
		t.Errorf("operations = %+v", ops)
	}
	cmp, err := s.Compare(ctx, c.Snapshot, c.Scope, ops[1].Selector(local))
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.New() || cmp.Current != 47 || cmp.Observed != 7 || cmp.Partial != 1 || !sameValue(cmp.Successful, i64(0)) {
		t.Errorf("comparison = %+v", cmp)
	}
	if _, err := s.Outcomes(ctx, c.Snapshot, Scope{Source: "another"}, k.window()); err == nil {
		t.Error("a scope from another source: no error")
	}
}

// A fresh import of the same observations reproduces the same case.
func TestFreshImportReproducesCase(t *testing.T) {
	t.Parallel()
	k := example().scaled(60, 7)
	var outs []string
	for _, obs := range [][]observe.Observation{k.observations(), reversed(k.observations())} {
		c := investigate(t, newStore(t), obs, Question{Window: k.window()})
		js, err := c.JSON()
		if err != nil {
			t.Fatal(err)
		}
		text, err := c.Text()
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, string(js)+text)
	}
	if outs[0] != outs[1] {
		t.Error("two fresh imports gave different cases")
	}
}

func sameSummary(a, b Summary) bool {
	return sameValue(a.SuccessfulReads, b.SuccessfulReads) && sameValue(a.FocusReads, b.FocusReads) &&
		sameValue(a.DistinctTenantsInFocus, b.DistinctTenantsInFocus) && a.CredentialKnown == b.CredentialKnown &&
		a.PriorWindowsObserved == b.PriorWindowsObserved && sameValue(a.PriorFocusReads, b.PriorFocusReads) &&
		a.Authorization == b.Authorization && sameValue(a.DistinctRecordsInFocus, b.DistinctRecordsInFocus)
}

func summaryJSON(t *testing.T, s Summary) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
