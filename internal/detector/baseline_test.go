package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// These tests send the demo's traffic through the fake NATS server to a
// collector, and let the detector's baseline loop compare each five-minute
// window with the same window in the seven hours before it.

const (
	vendorCred   = "cred_vendor"
	recordsRoute = "/v1/records"
	exportRoute  = "/v1/records/export"
)

// vendorMapping is the demo API's mapping with its credential field
// trusted and its server's request IDs confirmed unique.
const vendorMapping = `{
  "version": 1,
  "source": "local-demo",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_id", "method": "method", "route_template": "route", "status": "status",
    "credential_ref": "credential"},
  "time_unit": "rfc3339",
  "trusted_fields": ["credential"],
  "allowed_routes": [],
  "request_ids_unique": true
}`

// baselineBase is where the first steady hour starts. It is days away from
// the wall clock, so no gap that the collector opens on the wall clock
// overlaps a window.
var baselineBase = time.Date(2026, 12, 20, 0, 10, 0, 0, time.UTC)

// hourAt is the start of the window h hours after baselineBase, at ten
// past the hour.
func hourAt(h int) time.Time { return baselineBase.Add(time.Duration(h) * time.Hour) }

type baselineHarness struct {
	*harness
	paired config.Feed
	srv    *natstest.Server
	feed   *liveFeed
	sent   int64
	// before counts the completions sent before the current pairing, whose
	// feed record starts its counts at zero.
	before int64
	// recorded counts the completions that record stored without the
	// stream.
	recorded int64
}

// newBaselineHarness pairs the demo app with the given approved routes and
// runs its collector, with five-minute windows one hour apart.
func newBaselineHarness(t *testing.T, routes ...string) *baselineHarness {
	t.Helper()
	return newBaselineHarnessWith(t, routes, nil)
}

// newBaselineHarnessWith is newBaselineHarness with a last change to the
// config, which may change the paired feed too.
func newBaselineHarnessWith(t *testing.T, routes []string, adjust func(*config.Config)) *baselineHarness {
	t.Helper()
	m, err := observe.ParseMapping([]byte(vendorMapping))
	if err != nil {
		t.Fatal(err)
	}
	srv := natstest.NewServer(t, flyOrg, feedPassword)
	h := newHarness(t, alwaysAccept, withFeed(pairedFeed(demoApp, srv.URL(), m, routes)), func(c *config.Config) {
		c.Baseline = config.FeedBaseline{Window: config.Duration(5 * time.Minute), Period: config.Duration(time.Hour),
			Allowance: config.Duration(time.Minute), SurgeFactor: 10, SurgeFloor: 500}
		if adjust != nil {
			adjust(c)
		}
	})
	paired := h.cfg.Feeds[0]
	return &baselineHarness{harness: h, paired: paired, srv: srv, feed: startLiveFeed(t, srv, h.store, paired)}
}

// repair pairs the feed again with routes.
func (b *baselineHarness) repair(routes ...string) {
	b.t.Helper()
	b.repairWith(func(f *config.Feed) { f.AllowedRoutes = routes })
}

// vendorLine is one completion of the demo API. An empty cred leaves the
// credential out, as when the app does not log it.
func vendorLine(route, cred, id string, at time.Time) []byte {
	if cred == "" {
		return fmt.Appendf(nil, `{"time":%q,"level":"INFO","msg":"request.completed","method":"GET","route":%q,"status":200,"request_id":%q}`,
			at.Format(time.RFC3339Nano), route, id)
	}
	return fmt.Appendf(nil, `{"time":%q,"level":"INFO","msg":"request.completed","method":"GET","route":%q,"status":200,"request_id":%q,"credential":%q}`,
		at.Format(time.RFC3339Nano), route, id, cred)
}

// send sends n completions of route by cred through the live feed, spread
// evenly over span from at, and waits until the store holds them.
func (b *baselineHarness) send(route, cred string, n int, at time.Time, span time.Duration) {
	b.t.Helper()
	for i := range n {
		b.sent++
		b.feed.send(b.t, vendorLine(route, cred, fmt.Sprintf("srv-%d", b.sent), at.Add(time.Duration(i)*span/time.Duration(n))))
	}
	eventuallyTrue(b.t, fmt.Sprintf("the feed stored %d observations", b.sent-b.before), func() bool {
		return liveStatus(b.t, b.store, demoApp).Stored == b.sent-b.before
	})
}

// steady sends the demo sync's traffic, 12 completions a minute, for the
// given minutes from at.
func (b *baselineHarness) steady(at time.Time, minutes int) {
	b.t.Helper()
	b.send(recordsRoute, vendorCred, 12*minutes, at, time.Duration(minutes)*time.Minute)
}

// evaluateAt sets the clock and runs one tick of the baseline loop.
func (b *baselineHarness) evaluateAt(at time.Time) {
	b.t.Helper()
	b.clock.Set(at)
	b.w.evaluateBaselines(ctx)
}

// afterWindow is the first time at which the window that starts at at is
// due: its end plus the allowance.
func afterWindow(at time.Time) time.Time { return at.Add(6 * time.Minute) }

func (b *baselineHarness) baselineCases() []cases.Incident {
	b.t.Helper()
	var out []cases.Incident
	for _, inc := range b.incidents() {
		if inc.Baseline() {
			out = append(out, inc)
		}
	}
	return out
}

// outboxFollowsSeverity checks the job and the first page of each baseline
// case: a critical case with a credential is investigated and holds its
// page for triage, a moderate case gets a triage and no page yet, and a
// case without a credential needs a person and pages at once. A notice
// belongs to no case.
func (b *baselineHarness) outboxFollowsSeverity() {
	b.t.Helper()
	for _, inc := range b.baselineCases() {
		rec := b.harness.record(inc.ID)
		var pages []cases.Delivery
		for _, d := range rec.Deliveries {
			if d.Kind == cases.KindPage {
				pages = append(pages, d)
			}
		}
		var ok bool
		switch {
		case inc.Fingerprint.Key.CredentialRef == "":
			ok = len(rec.Jobs) == 0 && len(pages) == 1 && pages[0].TriageHold == "" && inc.State == cases.StateNeedsHuman
		case inc.Severity == detect.Critical:
			ok = len(rec.Jobs) == 1 && rec.Jobs[0].Step == cases.StepInvestigate && len(pages) == 1 &&
				pages[0].TriageHold == cases.TriageHeld && pages[0].Status == cases.DeliveryPending
		default:
			ok = len(rec.Jobs) == 1 && rec.Jobs[0].Step == cases.StepTriage && len(pages) == 0
		}
		if !ok {
			b.t.Errorf("%s %s %s: jobs %+v, pages %+v", inc.CaseID(), inc.Severity, inc.Fingerprint.Signal, rec.Jobs, pages)
		}
	}
	for _, d := range b.deliveries() {
		if d.Kind == cases.KindNotice && d.IncidentID != 0 {
			b.t.Errorf("notice %+v belongs to a case", d)
		}
	}
}

// caseFact is one fact of the checked case of a baseline case's latest
// window.
type caseFact struct {
	Subset string `json:"subset"`
	Metric string `json:"metric"`
	Window *struct {
		From time.Time `json:"from"`
	} `json:"window"`
	Value *int64 `json:"value"`
}

type checkedCase struct {
	Headline struct {
		Kind   string `json:"kind"`
		Subset string `json:"subset"`
	} `json:"headline"`
	PeriodSeconds int64           `json:"period_seconds"`
	Unapproved    bool            `json:"unapproved_route"`
	Watch         json.RawMessage `json:"watch"`
	Facts         []caseFact      `json:"facts"`
}

func (c checkedCase) fact(t *testing.T, m string, from time.Time) int64 {
	t.Helper()
	for _, f := range c.Facts {
		if f.Subset == c.Headline.Subset && f.Metric == m && f.Window != nil && f.Window.From.Equal(from) && f.Value != nil {
			return *f.Value
		}
	}
	t.Fatalf("the case has no %s fact from %s", m, from)
	return 0
}

func (b *baselineHarness) checked(caseID string) (CaseView, checkedCase) {
	b.t.Helper()
	v := b.caseJSON("/v1/incidents/" + caseID)
	if v.Baseline == nil {
		b.t.Fatalf("case %s has no baseline view: %+v", caseID, v)
	}
	var c checkedCase
	if err := json.Unmarshal(v.Baseline.Case, &c); err != nil {
		b.t.Fatal(err)
	}
	return v, c
}

// spanFrom is where a fact over the seven prior windows of the window at
// at starts.
func spanFrom(at time.Time) time.Time { return at.Add(-7 * time.Hour) }

// Seven hours of the steady sync, then a crawl of 859 requests in one
// minute with the sync's own credential. The crawl opens one critical
// baseline case with the surge facts and its 859 members. Its job freezes
// the window and the counts of the checked case, and its first page waits
// for triage. The detector restarts, the crawl goes on in the next window, and
// that window adds to the same case. No window is evaluated twice or
// skipped.
func TestBaselineSurgeOpensOneCaseAcrossARestart(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	for h := range 7 {
		b.steady(hourAt(h), 10)
	}
	// The detector first sees the feed during the window of the crawl.
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)).Add(-time.Second))
	if incs := b.baselineCases(); len(incs) != 0 {
		t.Fatalf("cases before the allowance passed = %+v", incs)
	}
	b.evaluateAt(afterWindow(hourAt(7)))

	incs := b.baselineCases()
	if len(incs) != 1 {
		t.Fatalf("baseline cases = %+v, want one", incs)
	}
	inc := incs[0]
	if inc.Severity != detect.Critical || inc.State != cases.StateInvestigating || inc.Fingerprint.Signal != detect.BaselineVolumeSurge ||
		inc.BaselineMembers != 859 || inc.Fingerprint.Operation != "GET "+recordsRoute || inc.Fingerprint.Key.CredentialRef != vendorCred {
		t.Errorf("case = %+v", inc)
	}
	rec, err := b.store.CaseRecord(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Jobs) != 1 || rec.Jobs[0].Signal == nil {
		t.Fatalf("jobs = %+v, want one investigation", rec.Jobs)
	}
	sig := *rec.Jobs[0].Signal
	if !sig.WindowStart.Equal(hourAt(7)) || sig.Window != 5*time.Minute || sig.Reads != 859 || sig.ExpectedRequests != 60 ||
		sig.Operation != "GET "+recordsRoute || sig.Key.IntegrationRef != demoApp || sig.Key.CredentialRef != vendorCred {
		t.Errorf("job signal = %+v, want the window and the counts of the checked case", sig)
	}
	b.outboxFollowsSeverity()

	v, c := b.checked(inc.CaseID())
	if c.Headline.Kind != "volume_surge" || c.PeriodSeconds != 3600 {
		t.Errorf("checked case = %+v", c.Headline)
	}
	for m, want := range map[string]int64{"surge_threshold": 600, "prior_median_successful": 60, "prior_windows_ordinary": 7} {
		if got := c.fact(t, m, spanFrom(hourAt(7))); got != want {
			t.Errorf("%s = %d, want %d", m, got, want)
		}
	}
	for k := 1; k <= 7; k++ {
		if got := c.fact(t, "successful", hourAt(7-k)); got != 60 {
			t.Errorf("prior window %d holds %d, want the raw 60", k, got)
		}
	}
	if !strings.Contains(v.Baseline.Text, "859 successful requests for GET /v1/records come from credential cred_vendor, at or above the surge threshold of 600") {
		t.Errorf("case text:\n%s", v.Baseline.Text)
	}
	if v.Title != "Surge of requests with one key" || v.NextStep != baselineNextStep || len(v.Baseline.Windows) != 1 {
		t.Errorf("view = %q, %q, windows %+v", v.Title, v.NextStep, v.Baseline.Windows)
	}

	// A new process with its own store connection.
	store, err := cases.Open(ctx, b.dbPath, cases.Options{CaseIDStart: int64(b.cfg.CaseIDStart), Destination: "primary",
		CaseLinkBase: b.cfg.Notifier.CaseLinkBase})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	restarted := New(b.cfg, Deps{Store: store, Notifier: b.w.notifier, Investigator: b.w.investigator,
		Evidence: b.w.evidence, Clock: b.clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	second := hourAt(7).Add(5 * time.Minute)
	b.send(recordsRoute, vendorCred, 859, second, time.Minute)
	b.clock.Set(afterWindow(second))
	restarted.evaluateBaselines(ctx)
	restarted.evaluateBaselines(ctx)

	incs = b.baselineCases()
	if len(incs) != 1 || incs[0].BaselineMembers != 1718 {
		t.Fatalf("cases after the second window = %+v, want one case with 1718 members", incs)
	}
	rec, err = store.CaseRecord(ctx, incs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Findings) != 2 || !rec.Findings[0].WindowStart.Equal(hourAt(7)) || !rec.Findings[1].WindowStart.Equal(second) {
		t.Fatalf("windows of the case = %+v", rec.Findings)
	}
	cursors, err := store.BaselineCursors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cursors) != 1 || !cursors[0].Next.Equal(second.Add(5*time.Minute)) || !cursors[0].LastStart.Equal(second) ||
		cursors[0].LastFull != 7 {
		t.Errorf("cursor = %+v; each window is evaluated once, in order", cursors)
	}
	b.outboxFollowsSeverity()
}

// A backfill and a crawl of the same size with the same credential, one
// hour apart, each open their own surge case in either order. The first
// spike's window holds members of a baseline case, so it is an exception
// for the second: it stays visible and does not set the threshold. The
// baseline reads no signature, so both orders give the same facts.
func TestBaselineBothSpikesOpenASurgeCase(t *testing.T) {
	for _, order := range [][2]string{{"backfill", "crawl"}, {"crawl", "backfill"}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			b := newBaselineHarness(t, recordsRoute)
			for h := range 9 {
				b.steady(hourAt(h), 5)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))
			b.send(recordsRoute, vendorCred, 859, hourAt(8), time.Minute)
			b.evaluateAt(afterWindow(hourAt(8)))

			incs := b.baselineCases()
			if len(incs) != 2 {
				t.Fatalf("baseline cases = %+v, want one for each spike", incs)
			}
			for _, inc := range incs {
				if inc.Fingerprint.Signal != detect.BaselineVolumeSurge || inc.Severity != detect.Critical || inc.BaselineMembers != 919 {
					t.Errorf("case = %+v", inc)
				}
			}
			v, c := b.checked(incs[1].CaseID())
			if got := c.fact(t, "prior_exceptions", hourAt(7)); got != 919 {
				t.Errorf("exceptions in the first spike's window = %d, want 919", got)
			}
			if got := c.fact(t, "successful", hourAt(7)); got != 919 {
				t.Errorf("the first spike's raw count = %d, want 919", got)
			}
			for m, want := range map[string]int64{"surge_threshold": 600, "prior_median_successful": 60, "prior_windows_ordinary": 6} {
				if got := c.fact(t, m, spanFrom(hourAt(8))); got != want {
					t.Errorf("%s = %d, want %d", m, got, want)
				}
			}
			for _, want := range []string{"1 prior window is an exception", "919 exception"} {
				if !strings.Contains(v.Baseline.Text, want) {
					t.Errorf("case text lacks %q:\n%s", want, v.Baseline.Text)
				}
			}
			b.outboxFollowsSeverity()
		})
	}
}

// Two spikes among the seven prior windows leave the median, so they do
// not raise the threshold.
func TestBaselineSpikesInThePriorsKeepTheThreshold(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	for h := range 7 {
		b.steady(hourAt(h), 5)
		if h == 2 || h == 4 {
			b.send(recordsRoute, vendorCred, 859, hourAt(h).Add(time.Minute), time.Minute)
		}
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge {
		t.Fatalf("baseline cases = %+v, want one surge", incs)
	}
	_, c := b.checked(incs[0].CaseID())
	if got := c.fact(t, "surge_threshold", spanFrom(hourAt(7))); got != 600 {
		t.Errorf("threshold = %d, want 600", got)
	}
}

// A second credential on the familiar route opens a moderate case.
func TestBaselineNewCredentialOpensAModerateCase(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	for h := range 8 {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, "cred_other", 20, hourAt(7).Add(time.Minute), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	if len(incs) != 1 {
		t.Fatalf("baseline cases = %+v", incs)
	}
	inc := incs[0]
	if inc.Fingerprint.Signal != detect.BaselineNewCaller || inc.Severity != detect.Moderate ||
		inc.Fingerprint.Key.CredentialRef != "cred_other" || inc.BaselineMembers != 20 {
		t.Errorf("case = %+v", inc)
	}
	b.outboxFollowsSeverity()
}

// A route that no prior window shows opens a critical new-operation case.
// A watch can match an approved route. Another route reaches the store only
// with the owner's opt-in, marked as unapproved and with {unknown} for each
// word that no approved route holds: the detector refuses a watch on it, and
// its case proposes none.
func TestBaselineNewRouteOpensANewOperationCase(t *testing.T) {
	for _, tc := range []struct {
		name, route, stored string
		approved            bool
	}{
		{"approved", exportRoute, exportRoute, true},
		{"unapproved", "/v1/admin/dump", "/v1/{unknown}/{unknown}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBaselineHarnessWith(t, []string{recordsRoute, exportRoute}, func(c *config.Config) {
				c.Feeds[0].DetectNewRoutes = true
			})
			body := routeWatchBody(demoApp, "GET "+tc.route)
			if tc.approved {
				b.enableWatch(body)
			} else {
				for _, path := range []string{"/v1/watches/preview", "/v1/watches"} {
					status, _, resp := b.operatorCall(http.MethodPost, path, "bearer "+operatorToken, body)
					if status != http.StatusUnprocessableEntity || !strings.Contains(resp, "did not approve the route /v1/admin/dump") {
						t.Errorf("POST %s on an unapproved route = %d %s", path, status, resp)
					}
				}
			}
			for h := range 8 {
				b.steady(hourAt(h), 5)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.send(tc.route, vendorCred, 5, hourAt(7).Add(2*time.Minute), time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))

			incs := b.baselineCases()
			if len(incs) != 1 {
				t.Fatalf("baseline cases = %+v", incs)
			}
			inc := incs[0]
			if inc.Fingerprint.Signal != detect.BaselineNewOperation || inc.Severity != detect.Critical ||
				inc.Fingerprint.Operation != "GET "+tc.stored || inc.Fingerprint.Key.CredentialRef != "" || inc.BaselineMembers != 5 {
				t.Errorf("case = %+v", inc)
			}
			if _, c := b.checked(inc.CaseID()); c.Unapproved == tc.approved || (!tc.approved && string(c.Watch) != "null") {
				t.Errorf("checked case: unapproved %v, watch %s", c.Unapproved, c.Watch)
			}
			marked := 0
			for _, o := range storedObservations(t, b.store) {
				if o.Operation == "GET "+tc.stored && o.UnapprovedRoute {
					marked++
				}
			}
			if want := map[bool]int{true: 0, false: 5}[tc.approved]; marked != want {
				t.Errorf("%d observations are marked as unapproved, want %d", marked, want)
			}

			b.w.evaluateWatches(ctx)
			b.w.deliverDue(ctx)
			watchCases := 0
			for _, inc := range b.incidents() {
				if inc.Fingerprint.WatchID != 0 {
					watchCases++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.approved]; watchCases != want {
				t.Errorf("watch cases = %d, want %d", watchCases, want)
			}
			if !tc.approved {
				b.outboxFollowsSeverity()
			}
		})
	}
}

// historyExport is an export of the app's log stream, in Fly's envelope:
// the steady sync in each given hour, with one line just before and one
// just after its window so that the export covers the window, and n more
// lines from at in its first second.
func historyExport(t *testing.T, hours []int, n int, at time.Time) []byte {
	t.Helper()
	var out bytes.Buffer
	add := func(id string, when time.Time) {
		out.Write(flyLine(t, demoApp, vendorLine(recordsRoute, vendorCred, id, when)))
		out.WriteByte('\n')
	}
	for _, h := range hours {
		add(fmt.Sprintf("hist-%d-before", h), hourAt(h).Add(-30*time.Second))
		for i := range 60 {
			add(fmt.Sprintf("hist-%d-%d", h, i), hourAt(h).Add(time.Duration(i)*5*time.Second))
		}
		add(fmt.Sprintf("hist-%d-after", h), hourAt(h).Add(5*time.Minute+30*time.Second))
	}
	for i := range n {
		add(fmt.Sprintf("hist-spike-%d", i), at.Add(time.Duration(i)*time.Second/time.Duration(n)))
	}
	return out.Bytes()
}

// historyUpload reads export on the operator's side, as nightwatch history
// import does: with the feed's mapping, bound to the pairing.
func (b *baselineHarness) historyUpload(export []byte) HistoryUpload {
	b.t.Helper()
	f := b.paired
	binding := observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes}
	bound, err := observe.Bind(f.Mapping, binding)
	if err != nil {
		b.t.Fatal(err)
	}
	imp, err := observe.Read(ctx, bytes.NewReader(export), bound, observe.ReadOptions{KeepUnapprovedRoutes: f.DetectNewRoutes})
	if err != nil {
		b.t.Fatal(err)
	}
	up := HistoryUpload{Lines: imp.Stats.Lines, Observations: []HistoryObservation{}}
	if up.Binding, err = feed.BindingDigest(f.Mapping, binding); err != nil {
		b.t.Fatal(err)
	}
	for _, o := range imp.Observations {
		up.Observations = append(up.Observations, NewHistoryObservation(o))
	}
	return up
}

func (b *baselineHarness) postHistory(up HistoryUpload) (int, string) {
	b.t.Helper()
	body, err := json.Marshal(up)
	if err != nil {
		b.t.Fatal(err)
	}
	status, _, resp := b.operatorCall(http.MethodPost, "/v1/feeds/"+demoApp+"/history?actor=jon", "bearer "+operatorToken, string(body))
	return status, resp
}

// History counts for the baseline only. It never opens a case, never
// matches an enabled watch and never verifies the feed, also when a live
// line repeats a history line. An import that overlaps it is refused, and
// a fresh live match still pages.
func TestHistoryCountsForTheBaselineOnly(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	b.enableWatch(routeWatchBody(demoApp, "GET "+recordsRoute))
	// A spike inside the first window that the baseline evaluates.
	up := b.historyUpload(historyExport(t, []int{0, 1, 2, 3, 4, 5, 6}, 859, hourAt(7)))
	// A line that the live feed delivers again later.
	repeat := vendorLine(recordsRoute, vendorCred, "hist-6-0", hourAt(6))

	b.clock.Set(hourAt(7).Add(30 * time.Second))
	status, body := b.postHistory(up)
	if status != http.StatusCreated {
		t.Fatalf("history import = %d %s", status, body)
	}
	var res HistoryResponse
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	if res.Stored != 7*62+859 || res.Skipped != 0 || res.Duplicates != 0 || res.Spans != 8 || res.First == nil ||
		!res.First.Equal(hourAt(0).Add(-30*time.Second)) {
		t.Fatalf("history import = %+v", res)
	}
	if status, body := b.postHistory(up); status != http.StatusConflict || !strings.Contains(body, "overlaps history that this feed already holds") {
		t.Errorf("the same import again = %d %s", status, body)
	}

	b.w.evaluateWatches(ctx)
	b.w.deliverDue(ctx)
	for _, inc := range b.incidents() {
		t.Errorf("case %+v; history never opens a case or matches a watch", inc)
	}
	b.feed.send(t, repeat)
	eventuallyTrue(t, "the repeated line is a duplicate", func() bool { return liveStatus(t, b.store, demoApp).Duplicates == 1 })
	if st := liveStatus(t, b.store, demoApp); !st.FirstVerifiedAt.IsZero() || !st.LastObservationAt.IsZero() {
		t.Errorf("feed = verified %v, last observation %v; history never verifies a feed", st.FirstVerifiedAt, st.LastObservationAt)
	}

	// The history's spike sits in the first evaluated window, which reads
	// live observations only.
	b.w.evaluateBaselines(ctx)
	b.evaluateAt(afterWindow(hourAt(7)))
	if incs := b.incidents(); len(incs) != 0 {
		t.Errorf("cases = %+v; a history spike never opens a case", incs)
	}

	// A live crawl an hour later compares with the history.
	b.send(recordsRoute, vendorCred, 859, hourAt(8), time.Minute)
	b.evaluateAt(afterWindow(hourAt(8)))
	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge || incs[0].BaselineMembers != 859 {
		t.Fatalf("baseline cases = %+v, want the live crawl", incs)
	}
	_, c := b.checked(incs[0].CaseID())
	if got := c.fact(t, "prior_windows_ordinary", spanFrom(hourAt(8))); got != 6 {
		t.Errorf("ordinary prior windows = %d, want 6 from the history", got)
	}
	if got := c.fact(t, "successful", hourAt(2)); got != 60 {
		t.Errorf("a history window holds %d, want 60", got)
	}
	b.outboxFollowsSeverity()

	b.w.evaluateWatches(ctx)
	b.w.deliverDue(ctx)
	if pages := b.pages(); len(pages) != 1 {
		t.Errorf("pages = %v; the live crawl matches the enabled watch and pages once", pages)
	}
}

// A history in several imports counts as the same history in one: a cut in
// the middle of each earlier window leaves no gap, and the new caller opens
// the same case.
func TestHistoryInPartsCountsAsOneImport(t *testing.T) {
	hours := []int{4, 5, 6}
	run := func(parts bool) (string, BaselineReport) {
		b := newBaselineHarness(t, recordsRoute)
		up := b.historyUpload(historyExport(t, hours, 0, time.Time{}))
		cuts := []int{len(up.Observations)}
		if parts {
			cuts = []int{30, 92, 154, len(up.Observations)}
		}
		b.clock.Set(hourAt(7).Add(30 * time.Second))
		start := 0
		for _, cut := range cuts {
			part := up
			part.Observations = up.Observations[start:cut]
			if status, body := b.postHistory(part); status != http.StatusCreated {
				t.Fatalf("history import = %d %s", status, body)
			}
			start = cut
		}
		b.w.evaluateBaselines(ctx)
		b.send(recordsRoute, "cred_other", 20, hourAt(7).Add(time.Minute), time.Minute)
		b.evaluateAt(afterWindow(hourAt(7)))
		incs := b.baselineCases()
		if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineNewCaller {
			t.Fatalf("parts %v: cases = %+v, want the new caller", parts, incs)
		}
		v, _ := b.checked(incs[0].CaseID())
		return v.Baseline.Text, b.coverageJSON().Feeds[0].Baseline
	}
	whole, wantReport := run(false)
	parts, report := run(true)
	if parts != whole {
		t.Errorf("the case from parts:\n%s\nfrom one import:\n%s", parts, whole)
	}
	if report.FullyObservedPriors != 3 || report.FullyObservedPriors != wantReport.FullyObservedPriors || report.OrdinaryPriors != wantReport.OrdinaryPriors {
		t.Errorf("coverage from parts = %+v, from one import %+v", report, wantReport)
	}
}

// Only the edges of two imports meet. A hole inside an import, a longer time
// between two imports and the start of the live feed stay gaps.
func TestFeedCoverageJoinsImportsThatMeet(t *testing.T) {
	at := func(m int) time.Time { return baselineBase.Add(time.Duration(m) * time.Minute) }
	span := func(from, to int, opens, closes bool) cases.Span {
		return cases.Span{From: at(from), To: at(to), Opens: opens, Closes: closes}
	}
	for name, tc := range map[string]struct {
		history []cases.Span
		gaps    int
	}{
		"they meet":                 {[]cases.Span{span(0, 100, true, true), span(110, 200, true, true)}, 1},
		"more than a window apart":  {[]cases.Span{span(0, 100, true, true), span(111, 200, true, true)}, 2},
		"a hole inside one import":  {[]cases.Span{span(0, 100, true, false), span(101, 200, false, true)}, 2},
		"an import ends with other": {[]cases.Span{span(0, 100, true, false), span(101, 200, true, true)}, 2},
	} {
		// The live feed starts one minute after the history.
		got := feedCoverage(cases.BaselineCoverage{History: tc.history, FirstLive: at(201)}, time.Time{}, at(300), 10*time.Minute)
		if len(got.Gaps) != tc.gaps || !got.Gaps[len(got.Gaps)-1].From.Equal(at(200)) || !got.Gaps[len(got.Gaps)-1].To.Equal(at(201)) {
			t.Errorf("%s: gaps = %+v, want %d with the one before the live feed", name, got.Gaps, tc.gaps)
		}
	}
}

// While a pair has fewer than three ordinary prior windows, a surge needs
// only the floor. So spikes that repeat each hour, each an exception for
// the next, never hide behind a learning baseline. A new operation still
// waits, and coverage lists the learning pairs.
func TestBaselineSurgeWhileLearningUsesTheFloor(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute, exportRoute)
	for h := 5; h < 7; h++ {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	if got := b.coverageJSON().Feeds[0].Baseline; got.State != BaselineLearning || got.LastWindowStart != nil {
		t.Errorf("baseline before the first window = %+v", got)
	}
	b.send(exportRoute, vendorCred, 5, hourAt(7).Add(2*time.Minute), time.Minute)
	for h := 7; h <= 9; h++ {
		b.send(recordsRoute, vendorCred, 859, hourAt(h), time.Minute)
		b.evaluateAt(afterWindow(hourAt(h)))
	}
	incs := b.baselineCases()
	if len(incs) != 3 {
		t.Fatalf("baseline cases = %+v, want a surge for each spike", incs)
	}
	for _, inc := range incs {
		if inc.Fingerprint.Signal != detect.BaselineVolumeSurge || inc.BaselineMembers != 859 {
			t.Errorf("case = %+v; only the surges open a case", inc)
		}
	}
	v, c := b.checked(incs[2].CaseID())
	if got := c.fact(t, "surge_threshold", spanFrom(hourAt(9))); got != 500 {
		t.Errorf("threshold = %d, want the floor", got)
	}
	if got := c.fact(t, "prior_windows_ordinary", spanFrom(hourAt(9))); got != 2 {
		t.Errorf("ordinary prior windows = %d, want 2", got)
	}
	if !strings.Contains(v.Baseline.Text, "baseline is still learning") {
		t.Errorf("case text:\n%s", v.Baseline.Text)
	}
	got := b.coverageJSON().Feeds[0].Baseline
	if got.State != BaselineLearning || got.OrdinaryPriors != 2 || got.FullyObservedPriors != 4 || got.NeededPriors != 3 ||
		!got.LastWindowStart.Equal(hourAt(9)) || got.Window != "5m0s" || got.Period != "1h0m0s" {
		t.Errorf("baseline coverage = %+v", got)
	}
	pair := slices.IndexFunc(got.Learning, func(l cases.BaselineLearning) bool {
		return l.Operation == "GET "+recordsRoute && l.Credential == vendorCred && l.Ordinary == 2
	})
	if pair < 0 {
		t.Errorf("learning = %+v, want the vendor's pair", got.Learning)
	}
	b.outboxFollowsSeverity()
}

// A crawl of 859 requests over a small max_rows still opens a surge case:
// The detector counts the window in SQL, and the store selects the members.
// The case says that no checked case stands behind its counts. The cursor
// moves on, coverage shows the baseline as impaired with the reason, the
// hook hears of it, and the next window is evaluated as usual.
func TestBaselineWindowOverTheRowCap(t *testing.T) {
	b := newBaselineHarnessWith(t, []string{recordsRoute}, func(c *config.Config) { c.Baseline.MaxRows = 400 })
	var heard []BaselineUncertainty
	b.w.uncertain = func(_ context.Context, u BaselineUncertainty) { heard = append(heard, u) }
	for h := range 7 {
		b.send(recordsRoute, vendorCred, 30, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge || incs[0].BaselineMembers != 859 ||
		incs[0].Fingerprint.Key.CredentialRef != vendorCred || !incs[0].FirstSeen.Equal(hourAt(7)) {
		t.Fatalf("cases = %+v, want one counted surge", incs)
	}
	v := b.caseJSON("/v1/incidents/" + incs[0].CaseID())
	for _, want := range []string{
		"The detector counted this window in SQL: it and its seven prior windows hold 1,069 rows, more than baseline.max_rows (400).",
		"859 successful requests for GET /v1/records from credential cred_vendor, at or above the surge threshold of 500.",
		"7 prior windows are ordinary, and their median is 30.",
	} {
		if v.Baseline == nil || !v.Baseline.Counted || !strings.Contains(v.Baseline.Text, want) {
			t.Errorf("case view lacks %q: %+v", want, v.Baseline)
		}
	}
	b.outboxFollowsSeverity()
	got := b.coverageJSON().Feeds[0].Baseline
	if got.State != BaselineImpaired || got.Reason != cases.BaselineTooManyRows || got.SkippedWindows != 1 || got.LastSkippedAt == nil ||
		!got.LastWindowStart.Equal(hourAt(7)) || !got.NextWindowStart.Equal(hourAt(7).Add(5*time.Minute)) {
		t.Errorf("baseline coverage = %+v", got)
	}
	if len(heard) != 1 || heard[0].Feed != demoApp || heard[0].Reason != cases.BaselineTooManyRows || !heard[0].Start.Equal(hourAt(7)) {
		t.Errorf("the hook heard %+v", heard)
	}
	b.evaluateAt(afterWindow(hourAt(7).Add(5 * time.Minute)))
	got = b.coverageJSON().Feeds[0].Baseline
	if got.State == BaselineImpaired || got.SkippedWindows != 1 || !got.LastWindowStart.Equal(hourAt(7).Add(5*time.Minute)) {
		t.Errorf("baseline coverage after the next window = %+v", got)
	}
}

// A busy window costs the detector little memory: the counts run in SQL, a
// window over the cap copies no row, and the store selects the members of
// its case.
func TestBaselineCopiesNoRowOverTheCap(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	const rows = 30_000
	batch := make([]observe.Observation, 0, 5000)
	for i := range rows {
		batch = append(batch, observe.Observation{Source: demoApp, Service: demoApp, Environment: "production",
			Time: hourAt(7).Add(time.Duration(i) * 5 * time.Minute / rows), RequestID: fmt.Sprintf("busy-%d", i),
			Operation: "GET " + recordsRoute, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: vendorCred})
		if len(batch) == cap(batch) {
			if _, err := b.store.RecordObservations(ctx, demoApp, batch, time.Now()); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.clock.Set(afterWindow(hourAt(7)))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b.w.evaluateBaselines(ctx)
	runtime.ReadMemStats(&after)
	if got := b.coverageJSON().Feeds[0].Baseline; got.Reason != cases.BaselineTooManyRows {
		t.Fatalf("baseline coverage = %+v", got)
	}
	// A copy of the rows would allocate more than 150 MB.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 16<<20 {
		t.Errorf("the evaluation allocated %d MB", alloc>>20)
	}
	// No prior window is observed, so the surge needs the floor alone.
	if incs := b.baselineCases(); len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge ||
		incs[0].BaselineMembers != rows {
		t.Errorf("cases = %+v, want one counted surge with every row as a member", incs)
	}
}

// noMarkers checks that no file of the database and no detector log holds
// any of the markers.
func (b *baselineHarness) noMarkers(markers ...string) {
	b.t.Helper()
	for _, path := range []string{b.dbPath, b.dbPath + "-wal"} {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			b.t.Fatal(err)
		}
		for _, m := range markers {
			if bytes.Contains(data, []byte(m)) {
				b.t.Errorf("%s holds the marker %s", filepath.Base(path), m)
			}
		}
	}
	for _, m := range markers {
		if strings.Contains(b.logs.String(), m) {
			b.t.Errorf("the detector log holds the marker %s", m)
		}
	}
}

// The owner paired the guest list only. An export template with
// synthetic identity markers, through live intake and through a history
// import, shows only as an excluded count: no observation, identity, case
// or payload holds it in the database. Once the owner approves the export
// route, a fresh export completion is stored. The new route reports no
// time before its approval as observed, and opens no new-operation case.
func TestRouteBoundaryKeepsAnUnapprovedTemplateOut(t *testing.T) {
	const credMarker, idMarker = "cred_boundary_marker_7f3a", "req-boundary-marker-7f3a"
	b := newBaselineHarness(t, recordsRoute)
	for h := range 8 {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	for i := range 3 {
		b.feed.send(t, vendorLine(exportRoute, credMarker, fmt.Sprintf("%s-live-%d", idMarker, i), hourAt(7).Add(time.Minute)))
	}
	eventuallyTrue(t, "the export lines are excluded", func() bool { return liveStatus(t, b.store, demoApp).Excluded == 3 })

	var export bytes.Buffer
	for i := range 2 {
		export.Write(flyLine(t, demoApp, vendorLine(exportRoute, credMarker, fmt.Sprintf("%s-hist-%d", idMarker, i), hourAt(6))))
		export.WriteByte('\n')
	}
	up := b.historyUpload(export.Bytes())
	if len(up.Observations) != 0 {
		t.Fatalf("the local reader kept %+v", up.Observations)
	}
	forged := up
	forged.Observations = []HistoryObservation{{Time: hourAt(6), RequestID: idMarker + "-forged", Operation: "GET " + exportRoute,
		Status: 200, CredentialRef: credMarker}}
	if status, body := b.postHistory(forged); status != http.StatusUnprocessableEntity || !strings.Contains(body, "not one that the owner approved") {
		t.Errorf("a forged export observation = %d %s", status, body)
	}
	forged.Observations[0].UnapprovedRoute = true
	if status, body := b.postHistory(forged); status != http.StatusUnprocessableEntity || !strings.Contains(body, "stores no completion on this route") {
		t.Errorf("a forged unapproved observation = %d %s", status, body)
	}
	forged.Binding = strings.Repeat("0", 64)
	if status, _ := b.postHistory(forged); status != http.StatusConflict {
		t.Errorf("an upload of another binding = %d, want 409", status)
	}

	b.evaluateAt(afterWindow(hourAt(7)))
	if incs := b.incidents(); len(incs) != 0 {
		t.Errorf("cases = %+v", incs)
	}
	if got := b.coverageJSON().Feeds[0].Counts.Excluded; got != 3 {
		t.Errorf("coverage shows %d excluded completions, want 3", got)
	}
	for _, o := range storedObservations(t, b.store) {
		if o.Operation != "GET "+recordsRoute || o.CredentialRef != vendorCred {
			t.Errorf("stored %+v", o)
		}
	}
	b.noMarkers(credMarker, idMarker)

	b.repair(recordsRoute, exportRoute)
	b.send(exportRoute, "cred_partner", 1, hourAt(8).Add(time.Minute), time.Minute)
	var fresh []cases.StoredObservation
	for _, o := range storedObservations(t, b.store) {
		if o.Operation == "GET "+exportRoute {
			fresh = append(fresh, o)
		}
	}
	if len(fresh) != 1 || fresh[0].UnapprovedRoute || fresh[0].CredentialRef != "cred_partner" {
		t.Fatalf("export observations after the approval = %+v", fresh)
	}
	b.evaluateAt(afterWindow(hourAt(8)))
	if incs := b.incidents(); len(incs) != 0 {
		t.Errorf("cases = %+v; the new pairing has observed no earlier window yet", incs)
	}
	// The approved route keeps its earlier windows; the new route starts
	// learning at the new pairing.
	got := b.coverageJSON().Feeds[0].Baseline
	learning := slices.IndexFunc(got.Learning, func(l cases.BaselineLearning) bool {
		return l.Operation == "GET "+exportRoute && l.Ordinary == 0
	})
	if got.State != BaselineComparing || got.OrdinaryPriors < inquiry.MinPriorWindows || learning < 0 || !got.LastWindowStart.Equal(hourAt(8)) {
		t.Errorf("baseline coverage of the new pairing = %+v", got)
	}
	b.noMarkers(credMarker, idMarker)
}

// A surge stays visible when caller logging breaks. After seven windows of
// 12 requests by one credential, the operation surges as a whole when the
// other requests name no credential or come from ten new credentials. The
// case never puts them on the familiar credential.
func TestBaselineSurgeOfTheWholeOperation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		send    func(b *baselineHarness, at time.Time)
		members int
		text    string
	}{
		{"no credential", func(b *baselineHarness, at time.Time) {
			b.send(recordsRoute, "", 847, at, time.Minute)
		}, 859, "847 of the 859 name no credential"},
		{"ten new credentials", func(b *baselineHarness, at time.Time) {
			for i := range 10 {
				b.send(recordsRoute, fmt.Sprintf("cred_new_%d", i), 86, at, time.Minute)
			}
		}, 872, "872 successful requests for GET /v1/records"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBaselineHarness(t, recordsRoute)
			for h := range 7 {
				b.send(recordsRoute, vendorCred, 12, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.send(recordsRoute, vendorCred, 12, hourAt(7), 5*time.Minute)
			tc.send(b, hourAt(7))
			b.evaluateAt(afterWindow(hourAt(7)))
			var surges []cases.Incident
			for _, inc := range b.baselineCases() {
				if inc.Fingerprint.Signal == detect.BaselineVolumeSurge {
					surges = append(surges, inc)
				}
			}
			if len(surges) != 1 || surges[0].Fingerprint.Key.CredentialRef != "" || surges[0].Fingerprint.Operation != "GET "+recordsRoute ||
				surges[0].BaselineMembers != tc.members || surges[0].Severity != detect.Critical {
				t.Fatalf("surge cases = %+v, want one of the whole operation", surges)
			}
			v, _ := b.checked(surges[0].CaseID())
			if !strings.Contains(v.Baseline.Text, tc.text) || strings.Contains(v.Baseline.Text, "come from credential "+vendorCred) {
				t.Errorf("case text:\n%s", v.Baseline.Text)
			}
			b.outboxFollowsSeverity()
		})
	}
}

// One window holds two breaks: 859 reads on the familiar route and one
// read on a new approved route in the same minute. Each opens its own case
// with its own members, and both survive a restart.
func TestEveryBreakOpensItsOwnCase(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute, exportRoute)
	for h := range 7 {
		b.send(recordsRoute, vendorCred, 12, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.send(exportRoute, vendorCred, 1, hourAt(7).Add(30*time.Second), time.Second)
	b.evaluateAt(afterWindow(hourAt(7)))

	store, err := cases.Open(ctx, b.dbPath, cases.Options{CaseIDStart: int64(b.cfg.CaseIDStart), Destination: "primary",
		CaseLinkBase: b.cfg.Notifier.CaseLinkBase})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	incs, err := store.Incidents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[detect.Signal]cases.Incident{}
	for _, inc := range incs {
		got[inc.Fingerprint.Signal] = inc
	}
	surge, novel := got[detect.BaselineVolumeSurge], got[detect.BaselineNewOperation]
	if len(incs) != 2 || surge.BaselineMembers != 859 || surge.Fingerprint.Key.CredentialRef != vendorCred ||
		novel.BaselineMembers != 1 || novel.Fingerprint.Operation != "GET "+exportRoute {
		t.Fatalf("cases after a restart = %+v", incs)
	}
	for _, inc := range []cases.Incident{surge, novel} {
		rec, err := store.CaseRecord(ctx, inc.ID)
		if err != nil || len(rec.Findings) != 1 || rec.Findings[0].Members != inc.BaselineMembers {
			t.Errorf("case %s = %+v, %v", inc.CaseID(), rec.Findings, err)
		}
	}
	b.outboxFollowsSeverity()
}

// A case that fails its check opens no case, but the failure stays
// visible: the cursor counts the window, coverage shows the baseline as
// impaired with the reason, and the hook hears of it.
func TestBaselineVerifyFailureStaysVisible(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	verify := verifyBaselineCase
	t.Cleanup(func() { verifyBaselineCase = verify })
	verifyBaselineCase = func(context.Context, *inquiry.Store, *inquiry.Case) error { return errors.New("a fact differs") }
	var heard []BaselineUncertainty
	b.w.uncertain = func(_ context.Context, u BaselineUncertainty) { heard = append(heard, u) }
	for h := range 7 {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	if incs := b.incidents(); len(incs) != 0 {
		t.Errorf("cases = %+v", incs)
	}
	got := b.coverageJSON().Feeds[0].Baseline
	if got.State != BaselineImpaired || got.Reason != cases.BaselineVerifyFailed || got.FailedWindows != 1 || got.LastFailedAt == nil {
		t.Errorf("baseline coverage = %+v", got)
	}
	if len(heard) != 1 || heard[0].Reason != cases.BaselineVerifyFailed {
		t.Errorf("the hook heard %+v", heard)
	}
	verifyBaselineCase = verify
	b.evaluateAt(afterWindow(hourAt(7).Add(5 * time.Minute)))
	if got := b.coverageJSON().Feeds[0].Baseline; got.State == BaselineImpaired || got.FailedWindows != 1 {
		t.Errorf("baseline coverage after a checked window = %+v", got)
	}
}

// Time that neither the history nor the live feed covers is a gap: a hole
// between history stretches, the time before the first live observation,
// a feed gap and the time since a stale subscription check.
func TestFeedCoverageCountsMissingTimeAsAGap(t *testing.T) {
	at := func(m int) time.Time { return baselineBase.Add(time.Duration(m) * time.Minute) }
	now := at(600)
	cov := cases.BaselineCoverage{
		History:   []cases.Span{{From: at(0), To: at(100)}, {From: at(130), To: at(200)}},
		FirstLive: at(300),
		Gaps:      []cases.FeedGap{{Start: at(400), End: at(410)}},
	}
	got := feedCoverage(cov, at(500), now, 10*time.Minute)
	want := []inquiry.Interval{{From: at(100), To: at(130)}, {From: at(200), To: at(300)}, {From: at(400), To: at(410)}, {From: at(500), To: now}}
	same := func(a, b inquiry.Interval) bool { return a.From.Equal(b.From) && a.To.Equal(b.To) }
	if !got.Span.From.Equal(at(0)) || !got.Span.To.Equal(now) || !slices.EqualFunc(got.Gaps, want, same) {
		t.Errorf("coverage = %+v, gaps want %+v", got, want)
	}
	if empty := feedCoverage(cases.BaselineCoverage{}, time.Time{}, now, 10*time.Minute); !empty.Span.To.Equal(now) || !empty.Span.From.After(at(599)) {
		t.Errorf("coverage of nothing = %+v; every window is partly observed", empty)
	}

	for _, tc := range []struct {
		paired time.Time
		st     cases.FeedStatus
		want   time.Time
	}{
		{at(0), cases.FeedStatus{LastCheckAt: now.Add(-feed.StaleAfter)}, time.Time{}},
		{at(0), cases.FeedStatus{LastCheckAt: now.Add(-feed.StaleAfter - time.Second)}, now.Add(-feed.StaleAfter - time.Second)},
		{at(0), cases.FeedStatus{}, at(0)},
		{time.Time{}, cases.FeedStatus{}, time.Time{}},
	} {
		if got := staleSince(tc.paired, tc.st, now); !got.Equal(tc.want) {
			t.Errorf("stale since %v, %+v = %v, want %v", tc.paired, tc.st, got, tc.want)
		}
	}
}

// A cursor ahead of the clock, as after the clock jumped back, shows as a
// warning in coverage.
func TestBaselineReportWarnsOfAFutureCursor(t *testing.T) {
	w := &Detector{baseline: newBaselineSettings(config.FeedBaseline{Window: config.Duration(5 * time.Minute)})}
	now := hourAt(7)
	if r := w.baselineReport(cases.BaselineCursor{Next: now.Add(6 * time.Minute)}, true, now); r.Warning == "" {
		t.Errorf("report = %+v, want a warning", r)
	}
	if r := w.baselineReport(cases.BaselineCursor{Next: now.Add(-5 * time.Minute)}, true, now); r.Warning != "" {
		t.Errorf("report = %+v, want no warning", r)
	}
}

// repairWith pairs the feed again after change, as pair-feed and a deploy
// do: a new detector on the same store, with a new collector.
func (b *baselineHarness) repairWith(change func(*config.Feed)) {
	b.t.Helper()
	b.feed.stop()
	change(&b.paired)
	b.cfg.Feeds = []config.Feed{b.paired}
	b.w = New(b.cfg, Deps{Store: b.store, Notifier: b.w.notifier, Investigator: b.w.investigator, Evidence: b.w.evidence,
		Clock: b.clock, Log: slog.New(slog.DiscardHandler)})
	b.operator = httptest.NewServer(b.w.OperatorHandler())
	b.t.Cleanup(b.operator.Close)
	b.before = b.sent
	b.feed = startLiveFeed(b.t, b.srv, b.store, b.paired)
}

// record stores n completions of route by cred as live observations, spread
// evenly over span from at, without the stream: a test that needs many
// rows takes this faster path.
func (b *baselineHarness) record(route, cred string, n int, at time.Time, span time.Duration) {
	b.t.Helper()
	batch := make([]observe.Observation, 0, n)
	for i := range n {
		b.recorded++
		batch = append(batch, observe.Observation{Source: demoApp, Service: demoApp, Environment: "production",
			Time: at.Add(time.Duration(i) * span / time.Duration(n)), RequestID: fmt.Sprintf("rec-%d", b.recorded),
			Operation: "GET " + route, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: cred})
	}
	if _, err := b.store.RecordObservations(ctx, demoApp, batch, time.Now()); err != nil {
		b.t.Fatal(err)
	}
}

// A pairing that keeps the mapping and only adds a route keeps the
// baseline of the routes that were approved already. Seven windows of 550
// reads, a pairing that adds the export route, and 550 reads again: the
// baseline still compares, and the reads open no surge. A changed mapping
// or a removed route starts the baseline over: the same 550 reads then
// meet only the floor and open a surge case.
func TestRepairKeepsTheBaselineOnlyWhenRoutesGrow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		routes []string
		change func(*config.Feed)
		keeps  bool
	}{
		{"an added route", []string{recordsRoute}, func(f *config.Feed) {
			f.AllowedRoutes = []string{recordsRoute, exportRoute}
		}, true},
		{"a changed mapping", []string{recordsRoute}, func(f *config.Feed) {
			f.Mapping.Fields.Rows = "rows"
		}, false},
		{"a removed route", []string{recordsRoute, exportRoute}, func(f *config.Feed) {
			f.AllowedRoutes = []string{recordsRoute}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBaselineHarness(t, tc.routes...)
			for h := range 7 {
				b.record(recordsRoute, vendorCred, 550, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.repairWith(tc.change)
			b.record(recordsRoute, vendorCred, 550, hourAt(7), 5*time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))
			got := b.coverageJSON().Feeds[0].Baseline
			incs := b.baselineCases()
			if tc.keeps {
				if got.State != BaselineComparing || got.OrdinaryPriors < inquiry.MinPriorWindows || len(incs) != 0 {
					t.Errorf("baseline %+v, cases %+v; the approved route keeps its windows", got, incs)
				}
				return
			}
			if got.State != BaselineLearning || got.OrdinaryPriors != 0 || len(incs) != 1 ||
				incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge {
				t.Errorf("baseline %+v, cases %+v; the new pairing starts over", got, incs)
			}
		})
	}
}

// Completions that name no credential surge against their own prior
// windows, so a large named baseline never hides them, and the case never
// puts them on the named credential. The same 900 under a new credential
// open a surge case of that credential.
func TestBaselineUnnamedReadsSurgeOnTheirOwn(t *testing.T) {
	for _, tc := range []struct {
		name, cred string
	}{
		{"no credential", ""},
		{"a new credential", "cred_new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBaselineHarness(t, recordsRoute)
			for h := range 7 {
				b.record(recordsRoute, vendorCred, 1000, hourAt(h), 5*time.Minute)
				b.record(recordsRoute, "", 10, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.record(recordsRoute, vendorCred, 1000, hourAt(7), 5*time.Minute)
			b.record(recordsRoute, tc.cred, 900, hourAt(7), time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))
			var surges []cases.Incident
			for _, inc := range b.baselineCases() {
				if inc.Fingerprint.Signal == detect.BaselineVolumeSurge {
					surges = append(surges, inc)
				}
			}
			if len(surges) != 1 || surges[0].Fingerprint.Key.CredentialRef != tc.cred ||
				surges[0].Fingerprint.NoCredential != (tc.cred == "") || surges[0].BaselineMembers != 900 {
				t.Fatalf("surge cases = %+v", surges)
			}
			v, _ := b.checked(surges[0].CaseID())
			if strings.Contains(strings.SplitN(v.Baseline.Text, "\n", 2)[0], vendorCred) {
				t.Errorf("the headline names the familiar credential:\n%s", v.Baseline.Text)
			}
			if tc.cred == "" && (!v.Baseline.NoCredential || !strings.Contains(baselineBreakText(v.Baseline), "completions without a credential")) {
				t.Errorf("break = %s", baselineBreakText(v.Baseline))
			}
		})
	}
}

// A window with more breaks than it opens cases for keeps its surges
// first: ten single reads on rarely used routes and a crawl of 859 give
// the crawl a case, and the window is impaired with the count of the
// dropped breaks.
func TestBaselineKeepsTheSurgeWhenBreaksOverflow(t *testing.T) {
	routes := []string{recordsRoute}
	for i := range 10 {
		routes = append(routes, fmt.Sprintf("/v1/rare%d", i))
	}
	b := newBaselineHarness(t, routes...)
	var heard []BaselineUncertainty
	b.w.uncertain = func(_ context.Context, u BaselineUncertainty) { heard = append(heard, u) }
	for h := range 7 {
		b.record(recordsRoute, vendorCred, 60, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	for _, r := range routes[1:] {
		b.record(r, vendorCred, 1, hourAt(7).Add(time.Minute), time.Second)
	}
	b.record(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	surges := slices.IndexFunc(incs, func(inc cases.Incident) bool { return inc.Fingerprint.Signal == detect.BaselineVolumeSurge })
	if len(incs) != maxBreaksPerWindow || surges < 0 {
		t.Fatalf("cases = %+v, want the surge and nine new operations", incs)
	}
	got := b.coverageJSON().Feeds[0].Baseline
	if got.State != BaselineImpaired || got.Reason != cases.BaselineTooManyBreaks || got.DroppedBreaks != 1 || got.TruncatedWindows != 1 {
		t.Errorf("baseline coverage = %+v", got)
	}
	if len(heard) != 1 || heard[0].Reason != cases.BaselineTooManyBreaks {
		t.Errorf("the hook heard %+v", heard)
	}
}

// A stale subscription check is kept as a gap, which a later check does
// not undo, so the windows of the stall stay partly observed.
func TestStaleCheckStaysAGap(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	check := hourAt(7)
	b.record(recordsRoute, vendorCred, 60, check.Add(-30*time.Minute), 30*time.Minute)
	p := baselinePairing{pairedAt: check.Add(-time.Hour), status: cases.FeedStatus{LastCheckAt: check}}
	for _, at := range []time.Time{check.Add(5 * time.Minute), check.Add(7 * time.Minute)} {
		b.clock.Set(at)
		b.w.recordStaleCheck(ctx, b.paired, p)
	}
	p.status.LastCheckAt = check.Add(8 * time.Minute)
	b.clock.Set(check.Add(8*time.Minute + 10*time.Second))
	b.w.recordStaleCheck(ctx, b.paired, p)
	gaps, err := b.store.FeedGaps(ctx, demoApp, 10)
	if err != nil {
		t.Fatal(err)
	}
	var stale []cases.FeedGap
	for _, g := range gaps {
		if g.Reason == cases.GapStaleCheck {
			stale = append(stale, g)
		}
	}
	if len(stale) != 1 || !stale[0].Start.Equal(check) || !stale[0].End.Equal(check.Add(7*time.Minute)) {
		t.Fatalf("stale gaps = %+v", stale)
	}
	sc := cases.BaselineScope{Feed: demoApp, Source: demoApp, Environment: "production", PairedAt: p.pairedAt}
	cov, err := b.store.BaselineCoverage(ctx, sc, check.Add(-time.Hour), check.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	fc := feedCoverage(cov, time.Time{}, check.Add(time.Hour), 5*time.Minute)
	if !fc.Partial(inquiry.Interval{From: check.Add(5 * time.Minute), To: check.Add(10 * time.Minute)}) ||
		fc.Partial(inquiry.Interval{From: check.Add(-20 * time.Minute), To: check.Add(-15 * time.Minute)}) {
		t.Errorf("coverage = %+v; only the window of the stall is partly observed", fc)
	}
}
