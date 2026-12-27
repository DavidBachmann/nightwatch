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
					Unique bool   `json:"owner_confirmed_unique"`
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
// its caller is. The automatic path surfaces a caller that the prior
// windows do not show on an operation. It claims a new caller only when
// every earlier success on the operation names a credential.
func TestCallerChangeWithoutAFocus(t *testing.T) {
	const op, usual, newcomer = "GET /v1/fictionalco/guests/export.csv", "fictionalco_sync", "fictionalco_partner"
	var history []night
	for day := 13; day <= 19; day++ {
		history = append(history, night{day, map[string]int{op: 20}})
	}
	split := "The 7 observed prior windows show 0 from credential " + newcomer + ", 139 from other credentials " +
		"and 1 with no credential. So this case does not claim that credential " + newcomer + " is new to this operation."
	claim := "Credential " + newcomer + " is new to this operation. The 7 observed prior windows show none from it " +
		"and 140 from other credentials. Every earlier success names a credential."
	for _, tc := range []struct {
		name     string
		missing  bool
		kind     HeadlineKind
		headline string
		want     []string
		absent   []string
	}{
		{"one earlier credential missing", true, HeadlineCallerChange,
			"5 successful requests for " + op + " come from credential " + newcomer +
				", which the observed prior windows do not show for this operation.",
			[]string{"The logs show 5 successful requests for " + op + " from credential " + newcomer + " between", split},
			[]string{"Credential " + newcomer + " is new", "which is new to this operation"}},
		{"complete identity", false, HeadlineNewCaller,
			"5 successful requests for " + op + " come from credential " + newcomer + ", which is new to this operation.",
			[]string{"The logs show 5 successful requests for " + op + " from credential " + newcomer + " between", claim},
			[]string{"with no credential"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			obs := append(smallObservations(history, usual), smallObservations([]night{{20, map[string]int{op: 5}}}, newcomer)...)
			if tc.missing {
				for i := range obs {
					if obs[i].Operation == op && obs[i].Time.Day() == 16 {
						obs[i].CredentialRef = ""
						break
					}
				}
			}
			s := newStore(t)
			snap, err := s.Import(ctx, obs, info(obs, true))
			if err != nil {
				t.Fatal(err)
			}
			for _, focus := range []string{"", op} {
				c, err := s.Investigate(ctx, snap, Question{Window: smallWindow, Focus: focus})
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Verify(ctx, c); err != nil {
					t.Fatal(err)
				}
				head, _ := c.subset(c.Headline.Subset)
				opSub, _ := c.subset(c.Headline.Operation)
				if c.Headline.Novel || head.Selector.Credential != newcomer || opSub.Selector.Credential != "" || opSub.Ref == head.Ref {
					t.Errorf("focus %q: headline = %+v, subsets %+v and %+v", focus, c.Headline, head.Selector, opSub.Selector)
				}
				text, err := c.Text()
				if err != nil {
					t.Fatal(err)
				}
				if focus == "" {
					if c.Headline.Kind != tc.kind || !strings.HasPrefix(text, tc.headline+"\n") {
						t.Errorf("automatic headline = %s:\n%s", c.Headline.Kind, text)
					}
				}
				answer, _, _ := strings.Cut(text, strings.Repeat("-", 72))
				for _, want := range tc.want {
					if !strings.Contains(answer, want) {
						t.Errorf("focus %q: answer lacks %q:\n%s", focus, want, answer)
					}
				}
				for _, word := range tc.absent {
					if strings.Contains(text, word) {
						t.Errorf("focus %q: text says %q:\n%s", focus, word, text)
					}
				}

				// A case that claims a new caller against the facts fails.
				swapped := clone(c)
				for i, f := range swapped.Findings {
					switch f.Template {
					case TemplateEarlierCallers:
						swapped.Findings[i].Template = TemplateNewCredential
					case TemplateNewCredential:
						swapped.Findings[i].Template = TemplateEarlierCallers
					}
				}
				if err := s.Verify(ctx, swapped); err == nil || !strings.Contains(err.Error(), "do not follow from the facts") {
					t.Errorf("focus %q: err = %v, want the swapped caller finding rejected", focus, err)
				}
				if focus == "" {
					relabeled := clone(c)
					relabeled.Headline.Kind = HeadlineNewCaller
					if tc.kind == HeadlineNewCaller {
						relabeled.Headline.Kind = HeadlineCallerChange
					}
					if err := s.Verify(ctx, relabeled); err == nil || !strings.Contains(err.Error(), "headline kind is") {
						t.Errorf("err = %v, want the relabeled headline rejected", err)
					}
				}
			}
		})
	}

	// With the claim, the briefing says the credential is newly seen. Without
	// it, the briefing says that the logs cannot rule out earlier use. It
	// never compares the credential's count with the operation's.
	for missing, want := range map[bool]string{
		false: "From 12:00 to 12:01 UTC, our logs show 5 successful requests for " + op + " from a newly seen credential.",
		true:  "From 12:00 to 12:01 UTC, our logs show 5 successful requests for " + op + " from a credential that does not appear on this operation on 7 earlier days, but the logs cannot rule out earlier use.",
	} {
		obs := append(smallObservations(history, usual), smallObservations([]night{{20, map[string]int{op: 5}}}, newcomer)...)
		if missing {
			for i := range obs {
				if obs[i].Operation == op && obs[i].Time.Day() == 16 {
					obs[i].CredentialRef = ""
					break
				}
			}
		}
		c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
		brief, err := c.Briefing()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(brief, want) {
			t.Errorf("missing %t: briefing = %s", missing, brief)
		}
	}
}

// With fewer than three fully observed prior windows, the case still shows
// a caller that the prior windows do not show, and makes no claim.
func TestCallerChangeWithShortHistory(t *testing.T) {
	t.Parallel()
	const op = "GET /v1/fictionalco/guests/export.csv"
	obs := append(smallObservations([]night{{18, map[string]int{op: 20}}, {19, map[string]int{op: 20}}}, "fictionalco_sync"),
		smallObservations([]night{{20, map[string]int{op: 5}}}, "fictionalco_partner")...)
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
	if c.Headline.Kind != HeadlineCallerChange {
		t.Fatalf("headline = %+v", c.Headline)
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	if want := "The 2 observed prior windows show 0 from credential fictionalco_partner, 40 from other credentials and 0 with no credential. " +
		"Too few prior windows are fully observed, so this case does not claim that credential fictionalco_partner is new to this operation."; !strings.Contains(text, want) {
		t.Errorf("text lacks %q:\n%s", want, text)
	}
}

// An observation names a unique request only with a request ID and no ID
// scope, whatever the owner confirmed: scoped IDs count as completion lines.
func TestScopedIDsAreCompletionLines(t *testing.T) {
	t.Parallel()
	k := example().scaled(60, 7)
	obs := k.unsure()
	in := info(obs, true)
	in.Duplicates = 0
	in.Completions, in.Lines = in.Accepted, in.Accepted+in.Ignored
	c := investigateWith(t, newStore(t), obs, in, Question{Window: k.window(), Focus: k.changed})
	// An empty scope has no member that fails the rule, so only counts
	// above zero must be in completion lines.
	for _, f := range c.Facts {
		if countMetrics[f.Metric] && f.int() > 0 && f.Unit != UnitCompletionLines {
			t.Errorf("fact %s (%s) is in %s", f.ID, f.Metric, f.Unit)
		}
	}
	if f := factOf(t, c, "", MetricNotUniqueRequests, Interval{}); f.int() != int64(len(obs)) {
		t.Errorf("observations without a unique request ID = %d, want %d", f.int(), len(obs))
	}
}

// With confirmed unique IDs, one completion line without an ID turns only
// the counts that include it into completion lines, through the reader as
// it runs in the product.
func TestOneCompletionWithoutAnID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := example().scaled(60, 7)
	var lines []string
	obs := k.observations()
	missing := ""
	for _, o := range obs {
		method, route, _ := strings.Cut(o.Operation, " ")
		line := map[string]any{"event": "http.completed", "time": o.Time.UnixMilli(), "method": method, "route": route,
			"res": map[string]any{"statusCode": o.Status}}
		if o.RequestID != "" && (missing != "" || o.Operation != k.changed || o.Time.Day() != k.lastDay || o.Outcome != observe.OutcomeSuccess) {
			line["reqId"] = o.RequestID
		} else if missing == "" {
			missing = o.RequestID
		}
		for key, v := range map[string]string{"accountKeyId": o.CredentialRef, "integration": o.IntegrationRef, "hotelId": o.TenantRef} {
			if v != "" {
				line[key] = v
			}
		}
		b, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	lines = append(lines, lines[len(lines)-3]) // the export repeats one line
	m, err := observe.ParseMapping([]byte(`{"version": 1, "source": "fictionalco-api", "environment": "production",
		"completed": {"field": "event", "equals": "http.completed"},
		"fields": {"time": "time", "request_id": "reqId", "method": "method", "route_template": "route",
			"status": "res.statusCode", "credential_ref": "accountKeyId", "integration_ref": "integration", "tenant_ref": "hotelId"},
		"time_unit": "unix_ms", "trusted_fields": ["accountKeyId", "integration", "hotelId"],
		"allowed_routes": ["/api/v1/hotels/:hotelId/guests", "/api/v1/hotels/:hotelId/guests/export.csv"],
		"request_ids_unique": true}`))
	if err != nil {
		t.Fatal(err)
	}
	imp, err := observe.Read(ctx, strings.NewReader(strings.Join(lines, "\n")+"\n"), m, observe.ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if missing == "" || imp.Stats.Duplicates != 1 || imp.Stats.Accepted != len(obs) {
		t.Fatalf("reader stats = %+v, missing %q", imp.Stats, missing)
	}
	s := newStore(t)
	snap, err := s.Import(ctx, imp.Observations, ImportInfo{OwnerConfirmedUnique: m.RequestIDsUnique,
		Lines: imp.Stats.Lines, Completions: imp.Stats.Completions, Accepted: imp.Stats.Accepted,
		Ignored: imp.Stats.Ignored, Rejected: imp.Stats.Rejected, Duplicates: imp.Stats.Duplicates,
		Conflicts: imp.Stats.Conflicts, PossibleOverlaps: imp.Stats.PossibleOverlaps})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Investigate(ctx, snap, Question{Window: k.window(), Focus: k.changed})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(ctx, c); err != nil {
		t.Fatal(err)
	}
	usual := c.Breakdown[0]
	for _, tc := range []struct {
		subset string
		w      Interval
		unit   Unit
		value  int64
	}{
		{windowSubset, c.Window, UnitCompletionLines, 60},
		{c.Headline.Subset, c.Window, UnitCompletionLines, 7},
		{usual, c.Window, UnitRequests, 53},
		{c.Headline.Subset, c.Window.Prior(1), UnitRequests, 0},
		{windowSubset, c.Window.Prior(1), UnitRequests, 60},
	} {
		f := factOf(t, c, tc.subset, MetricSuccessful, tc.w)
		if f.Unit != tc.unit || f.int() != tc.value {
			t.Errorf("%s on %s = %d %s, want %d %s", tc.subset, dateOf(tc.w.From), f.int(), f.Unit, tc.value, tc.unit)
		}
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"7 successful completion lines for GET /api/v1/hotels/:hotelId/guests/export.csv need review.",
		"Request IDs are confirmed unique, but 1 completion line has no unique request ID. " +
			"Counts that include such a line are in completion lines, and no request ID list includes them.",
		"53 successful requests, ",
		"Ask the credential's owner to check its job history from",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	rec, err := s.Reconcile(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ByID || !strings.HasPrefix(rec.Reason, "Some completions in this list have no unique request ID") {
		t.Errorf("reconciliation = by ID %t, reason %q", rec.ByID, rec.Reason)
	}

	// The unit is checked per scope: neither side may claim the other's.
	for _, tc := range []struct {
		subset string
		unit   Unit
	}{{c.Headline.Subset, UnitRequests}, {usual, UnitCompletionLines}} {
		changed := clone(c)
		for i, f := range changed.Facts {
			if f.Subset == tc.subset && f.Metric == MetricSuccessful && f.Window.equal(c.Window) {
				changed.Facts[i].Unit = tc.unit
			}
		}
		if err := s.Verify(ctx, changed); err == nil || !strings.Contains(err.Error(), "but the identity rule gives") {
			t.Errorf("%s in %s: err = %v, want a unit mismatch", tc.subset, tc.unit, err)
		}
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
