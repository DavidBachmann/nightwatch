package inquiry

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Without confirmed unique request IDs, every count is in completion lines,
// in every view, and the case warns about repeats and withholds the IDs.
func TestCountsFollowTheIdentityRule(t *testing.T) {
	for _, variant := range []string{"unsure", "express"} {
		t.Run(variant, func(t *testing.T) {
			t.Parallel()
			s, c := exampleCase(t, variant, true)
			for _, f := range c.Facts {
				if countMetrics[f.Metric] && f.Unit != UnitCompletionLines {
					t.Errorf("fact %s (%s) is in %s", f.ID, f.Metric, f.Unit)
				}
			}
			text, err := c.Text()
			if err != nil {
				t.Fatal(err)
			}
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
			views := map[string]string{"text": text, "markdown": md, "json": string(js), "watch": c.WatchText(), "briefing": brief}
			for name, out := range views {
				if !strings.Contains(out, "completion lines") {
					t.Errorf("%s does not name completion lines", name)
				}
				for _, word := range []string{"successful requests", "matching requests", "request IDs against"} {
					if strings.Contains(out, word) {
						t.Errorf("%s says %q", name, word)
					}
				}
			}
			want := "Each completion line counts once, because request IDs are not confirmed unique."
			if variant == "unsure" {
				want += " In the whole export, 1 request ID appears on more than one line, so some lines may repeat a request."
			}
			want += " Nightwatch withholds the request ID list."
			if !strings.Contains(text, want) {
				t.Errorf("text lacks %q:\n%s", want, text)
			}
			var doc struct {
				Identity struct {
					Unique bool   `json:"request_ids_unique"`
					Unit   string `json:"unit"`
				} `json:"identity"`
			}
			if err := json.Unmarshal(js, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Identity.Unique || doc.Identity.Unit != "completion_lines" {
				t.Errorf("identity = %+v", doc.Identity)
			}
			rec, err := s.Reconcile(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			if rec.ByID || len(rec.Requests) != 0 || !strings.Contains(rec.Reason, "not confirmed unique") {
				t.Errorf("reconciliation = by ID %t, reason %q", rec.ByID, rec.Reason)
			}
		})
	}
}

// An operation that other credentials used before is not new, however new
// its caller is. The new caller is a finding of its own.
func TestNewCredentialOnKnownOperation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var history []night
	for day := 13; day <= 19; day++ {
		history = append(history, night{day, map[string]int{"GET /x": 20}})
	}
	obs := append(smallObservations(history, "a"), smallObservations([]night{{20, map[string]int{"GET /x": 5}}}, "b")...)
	s := newStore(t)
	snap, err := s.Import(ctx, obs, info(obs, true))
	if err != nil {
		t.Fatal(err)
	}
	auto, err := s.Investigate(ctx, snap, Question{Window: smallWindow})
	if err != nil {
		t.Fatal(err)
	}
	if auto.Headline.Kind != HeadlineObservedCounts {
		t.Errorf("automatic headline = %+v, want no new operation", auto.Headline)
	}
	c, err := s.Investigate(ctx, snap, Question{Window: smallWindow, Focus: "GET /x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cs := range []*Case{auto, c} {
		if err := s.Verify(ctx, cs); err != nil {
			t.Fatal(err)
		}
	}
	head, _ := c.subset(c.Headline.Subset)
	op, _ := c.subset(c.Headline.Operation)
	if c.Headline.Novel || head.Selector.Credential != "b" || op.Selector.Credential != "" || op.Ref == head.Ref {
		t.Errorf("headline = %+v, subsets %+v and %+v", c.Headline, head.Selector, op.Selector)
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The window holds 5 successful requests for GET /x.",
		"The 7 observed prior windows show 140 for this operation from any credential.",
		"Credential b is new to this operation. The 7 observed prior windows show none from it and 140 from other credentials.",
		"S2: GET /x, credential b",
		"S3: GET /x, any credential",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	brief, err := c.Briefing()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(brief, "and 140 at this time on 7 earlier days.") {
		t.Errorf("briefing = %s", brief)
	}
}

// A window that holds the export's first or last observation is only
// partly observed: it is shown so, and it does not support a novelty
// claim. A partly covered case window gets a warning.
func TestPartlyObservedWindows(t *testing.T) {
	t.Parallel()
	_, single := exampleCase(t, "single", true)
	if f := factOf(t, single, windowSubset, MetricObservations, single.Window); f.Coverage != CoveragePartial || f.int() != 861 {
		t.Errorf("case window observations = %s (%s)", valueText(f.Value), f.Coverage)
	}
	text, err := single.Text()
	if err != nil {
		t.Fatal(err)
	}
	if want := "The export starts inside the case window, at 03:41:00 UTC, so earlier activity in the window is not covered."; !strings.Contains(text, want) {
		t.Errorf("text lacks %q:\n%s", want, text)
	}

	// Three observed prior windows, but the oldest holds the export's first
	// observation, so only two are fully observed.
	nights := []night{usual(17), usual(18), usual(19), {20, map[string]int{"GET /a": 20, "GET /new": 4}}}
	obs := smallObservations(nights, "k1")[1:]
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
	if c.Headline.Kind != HeadlineObservedCounts || c.Headline.Novel {
		t.Errorf("headline = %+v, want no novelty claim", c.Headline)
	}
	if got := summaryOf(t, c); got.PriorWindowsObserved != 3 {
		t.Errorf("summary = %s", summaryJSON(t, got))
	}
	text, err = c.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Only 2 of the 3 observed prior windows are fully observed, so this case makes no novelty claim.",
		"The export starts or ends inside these prior windows, so they are only partly observed: 2026-05-17.",
		"2026-05-17         20 partly      20 partly",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// The case lists the headline's tenants, at most ten, in text, Markdown
// and JSON, and never in the briefing.
func TestTenantList(t *testing.T) {
	t.Parallel()
	obs := smallObservations([]night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19),
		{20, map[string]int{"GET /a": 20, "GET /x": 14}}}, "k1")
	n := 0
	for i := range obs {
		if obs[i].Operation == "GET /x" {
			obs[i].TenantRef = fmt.Sprintf("tenant-%02d", n)
			n++
		}
	}
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow, Focus: "GET /x"})
	want := "14 tenant IDs appear in the 14 requests: tenant-00, tenant-01, tenant-02, tenant-03, tenant-04, " +
		"tenant-05, tenant-06, tenant-07, tenant-08, tenant-09, and 4 more."
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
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
	if !strings.Contains(text, want) || !strings.Contains(md, "tenant-09, and 4 more.") {
		t.Errorf("text or markdown lacks the tenant list:\n%s", text)
	}
	var doc struct {
		Tenants struct {
			Listed []string `json:"listed"`
			More   int64    `json:"more"`
		} `json:"tenants"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Tenants.Listed) != MaxTenants || doc.Tenants.More != 4 || !slices.IsSorted(doc.Tenants.Listed) {
		t.Errorf("tenants = %+v", doc.Tenants)
	}
	if strings.Contains(brief, "tenant-") || !strings.Contains(brief, "14 customer accounts") {
		t.Errorf("briefing = %s", brief)
	}
}

// Operations beyond the breakdown are counted, not dropped silently.
func TestUnlistedOperations(t *testing.T) {
	t.Parallel()
	today := map[string]int{"GET /a": 20}
	for i := range 13 {
		today[fmt.Sprintf("GET /o%02d", i)] = 13 - i
	}
	obs := smallObservations([]night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19), {20, today}}, "k1")
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
	head, _ := c.subset(c.Headline.Subset)
	if head.Selector.Operation != "GET /o00" || len(c.Breakdown) != MaxBreakdown {
		t.Fatalf("headline %s, breakdown %d", head.Selector.Operation, len(c.Breakdown))
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "  3 more operations are not listed.\n") {
		t.Errorf("text lacks the unlisted count:\n%s", text)
	}
}

// A focus that appears nowhere in the export may be a typo, so the case
// says so instead of claiming an absence.
func TestFocusNotInExport(t *testing.T) {
	t.Parallel()
	obs := smallObservations([]night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19), usual(20)}, "k1")
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow, Focus: "GET /aa"})
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"No date in this export has requests for GET /aa. Check the operation name.",
		"Next step for the operator: Check the operation name against the export. Then run the investigation again.",
		"No watch proposed. No date in this export has requests for GET /aa.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "show none") {
		t.Errorf("text claims an absence:\n%s", text)
	}

	// An operation seen on other dates is a real absence from the window.
	obs = smallObservations([]night{{13, map[string]int{"GET /a": 20, "GET /b": 2}}, usual(14), usual(15), usual(16),
		usual(17), usual(18), usual(19), usual(20)}, "k1")
	c = investigate(t, newStore(t), obs, Question{Window: smallWindow, Focus: "GET /b"})
	if text, err = c.Text(); err != nil {
		t.Fatal(err)
	}
	if want := "The window holds no successful requests for GET /b."; !strings.HasPrefix(text, want) {
		t.Errorf("text does not start with %q:\n%s", want, text)
	}
}

// A window without observations says so once and claims nothing else.
func TestEmptyWindow(t *testing.T) {
	t.Parallel()
	obs := smallObservations([]night{usual(13), usual(14), usual(15)}, "k1")
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	sentence := "The source has no observations from 2026-05-20 11:00 to 14:00 UTC."
	if !strings.HasPrefix(text, sentence) || strings.Count(text, sentence) != 1 {
		t.Errorf("text does not state the empty window once:\n%s", text)
	}
	if got := summaryOf(t, c); got.SuccessfulReads != nil {
		t.Errorf("summary = %s, want no successful count", summaryJSON(t, got))
	}
	if c.NextAction.Code != ActionCheckExport || c.Watch != nil {
		t.Errorf("next action %s, watch %+v", c.NextAction.Code, c.Watch)
	}
}

func TestWindowText(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		w    Interval
		want string
	}{
		{Interval{day, day.Add(24 * time.Hour)}, "2026-05-20 00:00 to 24:00 UTC"},
		{Interval{day.Add(23 * time.Hour), day.Add(24 * time.Hour)}, "2026-05-20 23:00 to 24:00 UTC"},
		{Interval{day.Add(23 * time.Hour), day.Add(25 * time.Hour)}, "2026-05-20 23:00 to 2026-05-21 01:00 UTC"},
		{Interval{day.Add(3 * time.Hour), day.Add(4 * time.Hour)}, "2026-05-20 03:00 to 04:00 UTC"},
	} {
		if got := windowText(tc.w); got != tc.want {
			t.Errorf("windowText = %q, want %q", got, tc.want)
		}
	}
}
