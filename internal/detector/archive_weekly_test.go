package detector

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
)

const (
	placeA = "aaaaaaaaaaaaaaaa"
	placeB = "bbbbbbbbbbbbbbbb"
)

// weeklyHarness has an archive with the weekly report on. Its evidence is
// nil, so any call to the evidence service panics.
func weeklyHarness(t *testing.T) (*harness, *archiveStub) {
	t.Helper()
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.Archive, c.Notifier.WeeklyReport = "Box", placeA })
	h.w.evidence = nil
	a := &archiveStub{}
	h.notifier.archive = a
	return h, a
}

// restartWith starts another process on the same database.
func (h *harness) restartWith(place string) {
	h.t.Helper()
	h.store.Close()
	h.cfg.Notifier.WeeklyReport = place
	store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: 42, Destination: "primary", CaseLinkBase: h.cfg.Notifier.CaseLinkBase,
		Archive: h.cfg.Notifier.Archive, WeeklyReport: place})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { store.Close() })
	h.store = store
	h.w = New(h.cfg, Deps{Store: store, Notifier: h.w.notifier, Investigator: h.w.investigator, Clock: h.clock, Log: h.w.log})
}

// tick runs the archive loop every step until the time comes.
func (h *harness) tick(until time.Time, step time.Duration) {
	for h.clock.Now().Before(until) {
		h.w.archiveDue(ctx)
		h.clock.Advance(min(step, until.Sub(h.clock.Now())))
	}
	h.w.archiveDue(ctx)
}

func requireReports(t *testing.T, a *archiveStub, want int, why string) []archiveCall {
	t.Helper()
	calls := a.received()
	if len(calls) != want {
		t.Fatalf("%s: %d uploads, want %d: %+v", why, len(calls), want, calls)
	}
	return calls
}

// The clock starts on Sunday, 27 December 2026.
var (
	monday     = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	nextMonday = monday.Add(week)
)

// One report goes out at once and one after each Monday. Three weeks of
// ticks wake the notifier four times, send no message and never call the
// evidence service.
func TestWeeklyReportSchedule(t *testing.T) {
	h, a := weeklyHarness(t)
	h.w.archiveDue(ctx)
	first := requireReports(t, a, 1, "the archive is new")[0]
	installation := strings.Split(first.Key, "/")[0][:8]
	if first.Subject != "weekly-report" || first.Name != "Nightwatch weekly report "+installation+".pdf" ||
		first.File != "weekly-report-"+installation+".pdf" || first.Handle != "" {
		t.Errorf("first report = %+v", first)
	}
	h.tick(monday.Add(weeklyDelay-time.Second), time.Minute)
	requireReports(t, a, 1, "before Monday")
	h.tick(monday.Add(weeklyDelay+time.Minute), time.Minute)
	calls := requireReports(t, a, 2, "after Monday")
	if calls[1].Handle != "77" || calls[1].Name != first.Name || calls[1].Key == first.Key {
		t.Errorf("second report = %+v, want the same file under a new key", calls[1])
	}
	h.tick(monday.Add(2*week+time.Hour), 10*time.Minute)
	requireReports(t, a, 4, "two more Mondays")
	if keys, _ := h.notifier.calls(); len(keys) != 0 || len(h.deliveries()) != 0 {
		t.Errorf("messages = %v and %v, want none", keys, h.deliveries())
	}
}

// A clock that jumps ten weeks ahead and comes back must not stop the
// reports until that date.
func TestWeeklyReportAfterAClockJump(t *testing.T) {
	h, a := weeklyHarness(t)
	h.w.archiveDue(ctx)
	h.clock.Advance(10 * week)
	h.w.archiveDue(ctx)
	h.clock.Advance(-10 * week)
	h.w.archiveDue(ctx)
	before := len(a.received())
	h.tick(monday.Add(week+time.Hour), 10*time.Minute)
	requireReports(t, a, before+2, "two Mondays after the clock came back")
}

func TestWeeklyReportPeriod(t *testing.T) {
	h, _ := weeklyHarness(t)
	h.w.archiveDue(ctx)
	due, err := h.store.WeeklyReportDue(ctx)
	if err != nil || !due.First {
		t.Fatalf("due = %+v, %v; want the first one, up to now", due, err)
	}
	h.tick(monday.Add(time.Hour), 10*time.Minute)
	if due, err = h.store.WeeklyReportDue(ctx); err != nil || due.First || !due.Monday.Equal(monday) {
		t.Errorf("due = %+v, %v; want the week before %s", due, err, monday)
	}
}

// Downtime over Monday, and a restart after the report, each leave exactly
// one report for the week.
func TestWeeklyReportAfterARestart(t *testing.T) {
	h, a := weeklyHarness(t)
	h.w.archiveDue(ctx)
	h.clock.Set(monday.Add(50 * time.Hour))
	h.restartWith(placeA)
	h.w.archiveDue(ctx)
	requireReports(t, a, 2, "the first start after Monday")
	for range 3 {
		h.clock.Advance(time.Hour)
		h.restartWith(placeA)
		h.w.archiveDue(ctx)
	}
	requireReports(t, a, 2, "restarts in the same week")
}

// A new folder or storage gets a report at once, and none is repeated for
// the week.
func TestWeeklyReportInANewPlace(t *testing.T) {
	h, a := weeklyHarness(t)
	h.w.archiveDue(ctx)
	h.clock.Set(monday.Add(50 * time.Hour))
	h.w.archiveDue(ctx)
	h.clock.Advance(time.Second)
	h.restartWith(placeB)
	h.w.archiveDue(ctx)
	requireReports(t, a, 3, "a new place")
	h.tick(nextMonday, time.Hour)
	requireReports(t, a, 3, "the rest of the week")
	h.tick(nextMonday.Add(time.Hour), time.Minute)
	requireReports(t, a, 4, "the next Monday")
}

// A failure retries, and one line on the coverage page names it.
func TestWeeklyReportFails(t *testing.T) {
	h, a := weeklyHarness(t)
	_, cookie := h.signIn("")
	const line = `<strong>Weekly report.</strong> Copy in Box: failed: http_503`
	a.answer(http.StatusBadGateway, `{"error_code": "http_503", "retryable": true}`)
	h.w.archiveDue(ctx)
	if _, page := h.sessionPage("/coverage", cookie); !strings.Contains(page, line) {
		t.Error("the coverage page does not name the failure")
	}
	if !strings.Contains(h.logs.String(), "subject=weekly-report") {
		t.Error("the log does not name the report")
	}
	a.answer(0, "")
	h.clock.Advance(archiveRetryCap)
	h.w.archiveDue(ctx)
	calls := requireReports(t, a, 2, "after the outage")
	if calls[0].Key != calls[1].Key {
		t.Errorf("keys = %s and %s, want one", calls[0].Key, calls[1].Key)
	}
	if _, page := h.sessionPage("/coverage", cookie); strings.Contains(page, "weekly-report") {
		t.Error("the coverage page names a failure that is over")
	}
	a.answer(http.StatusBadGateway, `{"error_code": "connect_again"}`)
	h.tick(monday.Add(weeklyDelay+20*time.Minute), time.Minute)
	requireReports(t, a, 3, "a refusal that a person must fix retries slowly")
}

// Turned off, a report that waits goes away. Turned on again, one goes out
// at once.
func TestWeeklyReportOff(t *testing.T) {
	h, a := weeklyHarness(t)
	a.answer(http.StatusBadGateway, `{"error_code": "http_503", "retryable": true}`)
	h.w.archiveDue(ctx)
	h.restartWith("")
	a.answer(0, "")
	h.tick(monday.Add(26*time.Hour), time.Hour)
	requireReports(t, a, 1, "off")
	if c, err := h.w.coverage(ctx); err != nil || c.WeeklyReport != "" {
		t.Errorf("coverage = %q, %v; want no word of a report that is off", c.WeeklyReport, err)
	}
	h.restartWith(placeA)
	h.w.archiveDue(ctx)
	requireReports(t, a, 2, "on again")
}
