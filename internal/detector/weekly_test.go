package detector

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var (
	weeklyFrom = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	weeklyTo   = weeklyFrom.AddDate(0, 0, 7)
	weeklyMade = weeklyTo.Add(3 * time.Minute)
)

func healthyFeed(name string, requests int64) WeeklyFeed {
	return WeeklyFeed{Name: name, App: "fictionalco-" + name, Environment: "production", State: string(feed.StateReceiving),
		StateLabel: feed.StateReceiving.Label(), Reason: feed.ReasonRecent, Since: weeklyFrom, Requests: requests,
		LastMessage: weeklyMade.Add(-time.Second), LastRequest: weeklyMade.Add(-2 * time.Second)}
}

func quietWeek() WeeklyView {
	return WeeklyView{From: weeklyFrom, To: weeklyTo, MadeAt: weeklyMade,
		Feeds: []WeeklyFeed{healthyFeed("api", 1204311), healthyFeed("billing", 80191)},
		Watches: []WeeklyWatch{{WatchID: "W-1", Name: "Guest export", Operation: "GET /v1/guests/export", Status: "enabled",
			AddedAt: weeklyFrom.AddDate(0, -1, 0)}}}
}

func busyWeek() WeeklyView {
	v := quietWeek()
	at := func(day, hour, minute int) time.Time {
		return weeklyFrom.AddDate(0, 0, day).Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
	}
	waiting := WeeklyCase{CaseID: "NW-66", Title: "Possible account takeover after a sign-in surge", State: "needs_human", OpenedAt: at(5, 3, 41)}
	old := WeeklyCase{CaseID: "NW-58", Title: "Watch matched and needs attention", State: "needs_human", OpenedAt: at(-4, 14, 2)}
	v.Waiting, v.WaitingTotal = []WeeklyCase{waiting, old}, 2
	v.Cases = []WeeklyCase{waiting,
		{CaseID: "NW-65", Title: "Activity attributed to an approved job", State: "resolved", OpenedAt: at(3, 2, 10), ResolvedAt: at(3, 2, 12)},
		{CaseID: "NW-64", Title: "Suspected integration credential misuse", State: "resolved", OpenedAt: at(1, 9, 30), ResolvedAt: at(1, 11, 5)},
		{CaseID: "NW-57", Title: "Watch matched use that fits its history", State: "resolved", OpenedAt: at(-5, 8, 0), ResolvedAt: at(0, 7, 45)}}
	v.CasesTotal, v.Opened, v.OpenedWaiting, v.Resolved = 4, 3, 1, 3
	v.Investigations = cases.InvestigationCounts{Verified: 3, Rejected: 1, Failed: 1}
	v.FailedAlerts, v.FailedAlertsTotal = []cases.FailedAlert{{CaseID: "NW-66", At: at(5, 3, 55)}}, 1
	v.Watches[0].Matches = 12
	v.Watches = append(v.Watches,
		WeeklyWatch{WatchID: "W-2", Name: "Refused admin calls", Operation: "POST /v1/admin/users", Status: "observe_only", AddedAt: at(2, 10, 0), Matches: 1},
		WeeklyWatch{WatchID: "W-3", Operation: "GET /v1/customers/:id", Status: "enabled", AddedAt: at(-40, 0, 0), Matches: cases.MaxWeeklyMatches + 1})
	return v
}

// firstHour is the report of an installation that is one hour old.
func firstHour() WeeklyView {
	made := time.Date(2026, 12, 31, 12, 46, 0, 0, time.UTC)
	f := healthyFeed("api", 5120)
	f.Since, f.LastMessage, f.LastRequest = made.Add(-time.Hour), made.Add(-time.Second), made.Add(-time.Second)
	return WeeklyView{From: made.Add(-week), To: made, MadeAt: made, Feeds: []WeeklyFeed{f}}
}

func blindWeek() WeeklyView {
	v := quietWeek()
	lost := int64(212)
	end := weeklyFrom.AddDate(0, 0, 2).Add(4*time.Hour + 20*time.Minute)
	v.Feeds[0].GapsTotal, v.Feeds[0].Excluded = 2, true
	v.Feeds[0].Gaps = []GapReport{{Reason: feed.GapDisconnected, Start: end.Add(-20 * time.Minute), End: &end},
		{Reason: feed.GapQueueFull, Start: end.Add(-26 * time.Hour), End: &end, Lost: &lost}}
	open := weeklyTo.Add(-5 * time.Hour)
	b := &v.Feeds[1]
	b.State, b.StateLabel, b.Reason, b.LastMessage = string(feed.StateImpaired), feed.StateImpaired.Label(), feed.ReasonNotConnected, open
	b.GapsTotal, b.Gaps = 1, []GapReport{{Reason: feed.GapDisconnected, Start: open}}
	v.Watches[0].Blind, v.Watches[0].Missing, v.Watches[0].Window = true, 3, 20
	v.Watches[0].Held = "The recipients of the route changed since the test page. 1 page waits in the outbox. Send a new test page with " +
		"nightwatch watch test W-1, then enable the watch again with nightwatch watch enable W-1."
	return v
}

func longWeek() WeeklyView {
	long := strings.Repeat("a-very-long-name-", 400)
	v := WeeklyView{From: weeklyFrom, To: weeklyTo, MadeAt: weeklyMade}
	for i := range 200 {
		f := healthyFeed(long, 1)
		f.State, f.App, f.Environment, f.StateLabel, f.Reason = string(feed.StateImpaired), fmt.Sprint(i, long), long, long, long
		for range 5 {
			f.Gaps = append(f.Gaps, GapReport{Reason: long, Start: weeklyFrom})
		}
		f.GapsTotal = 700
		v.Feeds = append(v.Feeds, f)
		v.Watches = append(v.Watches, WeeklyWatch{WatchID: fmt.Sprint("W-", i), Name: long, Operation: "GET /" + long, Status: "enabled",
			AddedAt: weeklyMade, Blind: true, Missing: 1, Window: 20, Held: long})
	}
	for i := range maxWeeklyCases {
		v.Cases = append(v.Cases, WeeklyCase{CaseID: fmt.Sprint("NW-", i), Title: long, State: "needs_human", OpenedAt: weeklyFrom})
	}
	v.Waiting, v.WaitingTotal, v.CasesTotal, v.Opened, v.OpenedWaiting = v.Cases, 5000, 5000, 5000, 5000
	return v
}

func weeklyText(t *testing.T, v WeeklyView) string {
	t.Helper()
	file, err := RenderWeeklyPDF(v)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := RenderWeeklyPDF(v); !bytes.Equal(file, again) {
		t.Error("the same view gave another file")
	}
	if len(file) > maxPDFBytes {
		t.Errorf("the file has %d bytes", len(file))
	}
	return fileText(file, weeklyTitle)
}

func TestWeeklyVerdicts(t *testing.T) {
	noFeed := WeeklyView{From: weeklyFrom, To: weeklyTo, MadeAt: weeklyMade}
	one := busyWeek()
	one.Opened, one.WaitingTotal = 1, 1
	calm := busyWeek()
	calm.OpenedWaiting, calm.WaitingTotal = 0, 0
	silent := quietWeek()
	silent.Feeds = silent.Feeds[:1]
	silent.Feeds[0].Requests = 1
	late := quietWeek()
	late.Feeds[1].Since = weeklyFrom.AddDate(0, 0, 4)
	for name, tt := range map[string]struct {
		v    WeeklyView
		want string
	}{
		"late feed": {late, "Nightwatch saw 1,284,502 requests from 2 apps. 1 feed started during the week. It opened no case."},
		"quiet":     {quietWeek(), "Nightwatch watched the whole week. It saw 1,284,502 requests from 2 apps. It opened no case."},
		"busy": {busyWeek(), "Nightwatch watched the whole week. It saw 1,284,502 requests from 2 apps. It opened 3 cases, and 1 still needs you. " +
			"1 other case needs you too."},
		"one case": {one, "Nightwatch watched the whole week. It saw 1,284,502 requests from 2 apps. It opened 1 case, and it still needs you."},
		"calm":     {calm, "Nightwatch watched the whole week. It saw 1,284,502 requests from 2 apps. It opened 3 cases, and none needs you now."},
		"one":      {silent, "Nightwatch watched the whole week. It saw 1 request from 1 app. It opened no case."},
		"first hour": {firstHour(), "Nightwatch saw 5,120 requests from 1 app. The data starts 31 Dec 2026, 11:46 UTC, so this is not a whole week. " +
			"It opened no case."},
		"blind": {blindWeek(), "Nightwatch could not see everything: 2 feeds had gaps, 1 feed does not receive now and 1 watch cannot tell who calls. " +
			"It saw 1,284,502 requests from 2 apps. It opened no case."},
		"no feed": {noFeed, "Nightwatch watches no app, because no feed is paired. It opened no case."},
	} {
		if got := tt.v.verdict(); got != tt.want {
			t.Errorf("%s: verdict = %q\nwant %q", name, got, tt.want)
		}
	}
}

func TestWeeklyPDFOfAQuietWeek(t *testing.T) {
	wantPDF(t, weeklyText(t, quietWeek()), []string{"Weekly report", "Period 21 Dec 2026 to 27 Dec 2026, in UTC",
		"Nightwatch watched the whole week.", "It does not prove that nothing bad happened.",
		"What needs you", "Nothing needs you now.", "What it saw", "api (fictionalco-api, production)", "Requests 1,204,311", "Last message 28 Dec 2026, 00:02 UTC", "Gaps none recorded",
		"What it did", "0 opened, 0 resolved", "none ended", "Watches", "W-1 (Guest export): GET /v1/guests/export. Mode: enabled, 0 matches.",
		"This version was made on 28 Dec 2026, 00:03:00 UTC. A new version replaces it every Monday."},
		[]string{"NEEDS YOU", "since", "$", "cost"})
}

func TestWeeklyPDFOfABusyWeek(t *testing.T) {
	wantPDF(t, weeklyText(t, busyWeek()), []string{"NEEDS YOU", "and 1 still needs you.",
		"What needs you", "NW-66", "Possible account takeover", "NW-58", "The alert for NW-66 failed. No person got it.",
		"What it did", "3 opened, 3 resolved", "4 finished. The detector verified 3 and rejected 1. 1 failed.",
		"NW-66", "(opened 26 Dec 2026, 03:41 UTC, human review)", "NW-57", "resolved 21 Dec 2026, 07:45 UTC",
		"W-2 (Refused admin calls)", "observe only, 1 match. Added 23 Dec 2026, 10:00 UTC.", "more than 10,000 matches"}, []string{"does not prove"})
}

func TestWeeklyPDFOfTheFirstHour(t *testing.T) {
	wantPDF(t, weeklyText(t, firstHour()), []string{"Period 31 Dec 2026, 11:46 to 12:46 UTC", "this is not a whole week",
		"Requests 5,120, since 31 Dec 2026, 11:46 UTC", "No watch is connected."}, []string{"watched the whole week", "24 Dec"})
}

func TestWeeklyPDFOfABlindWeek(t *testing.T) {
	wantPDF(t, weeklyText(t, blindWeek()), []string{"NEEDS YOU", "Nightwatch could not see everything",
		"What needs you", "Feed billing", "Open gap since 27 Dec 2026, 19:00 UTC: disconnected.",
		"Watch W-1 (Guest export)", "It cannot tell who calls: 3 of the last 20 requests to GET /v1/guests/export name no caller.",
		"Alerts of W-1 (Guest export)", "1 page waits in the outbox.",
		"What it saw", "Gaps 2", "Disconnected, 23 Dec 2026, 04:00 to 04:20 UTC. Lines lost not known.", "Queue full,", "212 lines lost.",
		"keeps no count of them for one week", "Coverage impaired", "still open."}, []string{"Nothing needs you"})

	closed := blindWeek()
	closed.Feeds, closed.Watches = closed.Feeds[:1], nil
	wantPDF(t, weeklyText(t, closed), []string{"COULD NOT FULLY SEE", "1 feed had a gap.", "Nothing needs you now."}, nil)
}

func TestWeeklyPDFIsBounded(t *testing.T) {
	wantPDF(t, weeklyText(t, longWeek()), []string{"And 4,980 more cases.", "And 180 more feeds.", "And 180 more watches.", "And 695 more gaps.",
		"Some texts were too long for this file."}, nil)
	if _, err := RenderWeeklyPDF(WeeklyView{From: weeklyFrom, To: weeklyFrom}); err == nil {
		t.Error("an empty period gave a file")
	}
}

func TestLastWeek(t *testing.T) {
	for _, now := range []time.Time{weeklyTo, weeklyMade, weeklyTo.AddDate(0, 0, 3), weeklyTo.AddDate(0, 0, 7).Add(-time.Second),
		weeklyMade.In(time.FixedZone("west", -8*3600))} {
		if from, to := lastWeek(now); !from.Equal(weeklyFrom) || !to.Equal(weeklyTo) {
			t.Errorf("lastWeek(%s) = %s to %s", now, from, to)
		}
	}
}

// The view comes from the store alone: the requests, the gap, the case, the
// watch without callers and the period of the pairing.
func TestWeeklyView(t *testing.T) {
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		web := feedConfig(t, feed.DefaultServer)
		web.Name, web.FlyApp = "web", "fictionalco-web"
		c.Feeds = []config.Feed{feedConfig(t, feed.DefaultServer), web}
	})
	f := h.cfg.Feeds[0]
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		t.Fatal(err)
	}
	paired := weeklyFrom.AddDate(0, 0, 2)
	st, err := h.store.StartFeed(ctx, f.Name, f.FlyApp, f.Environment, binding, paired)
	if err != nil {
		t.Fatal(err)
	}
	st.Connected, st.LastCheckAt, st.LastMessageAt, st.FirstVerifiedAt, st.Excluded = true, weeklyMade, weeklyMade, paired, 9
	if err := h.store.SaveFeedStatus(ctx, st); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SaveFeedGap(ctx, cases.FeedGap{Feed: f.Name, Reason: feed.GapDisconnected, Start: paired.Add(time.Hour),
		End: paired.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	record := func(prefix string, n int, cred string, at time.Time) {
		t.Helper()
		h.clock.Set(at)
		if _, err := h.store.RecordObservations(ctx, f.Name, runObservations(prefix, n, exportOp, cred, at), at); err != nil {
			t.Fatal(err)
		}
		h.w.evaluateWatches(ctx)
		h.w.monitorWatches(ctx)
	}
	h.clock.Set(paired)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	record("known", 3, vendorKey, paired.Add(3*time.Hour))
	record("nameless", 2, "", paired.Add(4*time.Hour))
	record("later", 5, vendorKey, weeklyTo.Add(time.Minute))
	h.clock.Set(weeklyMade)
	_, signals := h.evidence.registered()

	from, to := lastWeek(h.clock.Now())
	v, err := h.w.weeklyView(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if !v.From.Equal(weeklyFrom) || !v.To.Equal(weeklyTo) || !v.MadeAt.Equal(weeklyMade) || len(v.Feeds) != 2 {
		t.Fatalf("view = %+v", v)
	}
	api, web := v.Feeds[0], v.Feeds[1]
	if api.Requests != 5 || !api.Since.Equal(paired) || api.GapsTotal != 1 || len(api.Gaps) != 1 || !api.Excluded ||
		api.State != string(feed.StateReceiving) || !api.LastMessage.Equal(weeklyMade) {
		t.Errorf("api = %+v", api)
	}
	if !web.Since.IsZero() || web.Requests != 0 || !web.needsPerson(v.MadeAt) {
		t.Errorf("a feed that never started = %+v", web)
	}
	if v.Opened != 1 || v.OpenedWaiting != 1 || v.WaitingTotal != 1 || v.Cases[0].CaseID != "NW-42" || v.Cases[0].Title != "Watch matched" {
		t.Errorf("cases = %+v, waiting %+v", v.Cases, v.Waiting)
	}
	if len(v.Watches) != 1 || v.Watches[0].Matches != 3 || !v.Watches[0].Blind || v.Watches[0].Missing != 2 {
		t.Errorf("watches = %+v", v.Watches)
	}
	if v.whole() || !v.start().Equal(paired) {
		t.Errorf("a pairing in the middle of the week reads as a whole week from %s", v.start())
	}
	if _, after := h.evidence.registered(); !slices.Equal(signals, after) || len(h.investigator.received()) != 0 {
		t.Error("the report called another service")
	}
	wantPDF(t, weeklyText(t, v), []string{"1 feed had a gap, 1 feed does not receive now and 1 watch cannot tell who calls.", "It saw 5 requests from 1 app.",
		"The data starts 23 Dec 2026, 00:00 UTC", "Feed web", "The report has no data of this feed."}, nil)

	// The first report ends now, not at the end of a week that still runs.
	if v, err = h.w.weeklyView(ctx, weeklyMade.Add(-week), weeklyMade.Add(time.Hour)); err != nil || !v.To.Equal(weeklyMade) || v.Feeds[0].Requests != 10 {
		t.Errorf("a period that is not over = %s, %d requests, %v", v.To, v.Feeds[0].Requests, err)
	}
}

// An idle app is no broken feed until a day has passed.
func TestWeeklyFeedNeedsPerson(t *testing.T) {
	idle := healthyFeed("api", 0)
	idle.State = string(feed.StateUnverified)
	idle.LastRequest = weeklyMade.Add(-23 * time.Hour)
	if idle.needsPerson(weeklyMade) {
		t.Error("a feed with a request 23 hours ago needs a person")
	}
	idle.LastRequest = weeklyMade.Add(-25 * time.Hour)
	if !idle.needsPerson(weeklyMade) {
		t.Error("a feed without a request for 25 hours needs nobody")
	}
}
