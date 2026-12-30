package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// These tests send Fly log lines through the fake NATS server to a feed
// collector, and let the detector's watch loop and outbox act on what it stores.

const (
	demoApp       = "nw-demo"
	demoRecordsOp = "GET /v1/records"
	// demoClientID is a client request ID that the demo accepts once in two
	// minutes.
	demoClientID = "sync-request-0001"

	uniqueApp      = "fictionalco-api"
	uniqueReadOp   = "GET /v1/records"
	uniqueExportOp = "GET /v1/records/export"

	// flyOrg is the Fly organization, the stream's user.
	flyOrg = "personal"
)

// demoCapture is the demo API's untouched log output from its first run.
const demoCapture = "../demo/testdata/first-run.jsonl"

// uniqueMapping is the mapping of an app whose server assigns each request
// a unique ID, and whose owner confirmed it.
const uniqueMapping = `{
  "version": 1,
  "source": "local-fictionalco",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_id", "method": "method", "route_template": "route", "status": "status"},
  "time_unit": "rfc3339",
  "trusted_fields": [],
  "allowed_routes": [],
  "request_ids_unique": true
}`

// demoMapping is the mapping that a first run proposes from the demo's
// output, with every identity field left untrusted.
func demoMapping(t *testing.T) (observe.Mapping, [][]byte) {
	t.Helper()
	data, err := os.ReadFile(demoCapture)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	m, _ := observe.Propose(lines)
	m.Source = "local-first-run"
	if err := m.Validate(); err != nil || m.RequestIDsUnique || len(m.TrustedFields) != 0 {
		t.Fatalf("the proposed demo mapping = %+v, %v", m, err)
	}
	return m, lines
}

// demoSuccess returns the capture's successful read with the client ID.
func demoSuccess(t *testing.T, lines [][]byte) []byte {
	t.Helper()
	for _, l := range lines {
		if bytes.Contains(l, []byte(`"request_ref":"`+demoClientID+`"`)) && bytes.Contains(l, []byte(`"status":200`)) {
			return l
		}
	}
	t.Fatal("the capture holds no successful read with the client ID")
	return nil
}

var timeField = regexp.MustCompile(`"time":"[^"]*"`)

// atTime returns line with its completion time set to at.
func atTime(line []byte, at time.Time) []byte {
	return timeField.ReplaceAll(line, []byte(`"time":"`+at.Format(time.RFC3339Nano)+`"`))
}

func uniqueLine(op, id string, at time.Time) []byte {
	_, route, _ := strings.Cut(op, " ")
	return fmt.Appendf(nil, `{"time":%q,"level":"INFO","msg":"request.completed","method":"GET","route":%q,"status":200,"request_id":%q}`,
		at.Format(time.RFC3339Nano), route, id)
}

// flyLine wraps an app line as Fly's log stream does.
func flyLine(t *testing.T, app string, line []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"event": map[string]any{"provider": "app"}, "log": map[string]any{"level": "info"},
		"fly":     map[string]any{"app": map[string]any{"name": app, "instance": "148e2c9b"}, "region": "fra"},
		"message": string(line),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pairedFeed is the paired feed of app in production, as the detector's config
// holds it after pair-feed.
func pairedFeed(app, server string, m observe.Mapping, routes []string) config.Feed {
	return config.Feed{Name: app, FlyApp: app, Environment: "production", OrgSlug: flyOrg, Token: feedPassword,
		ServerURL: server, Mapping: m, AllowedRoutes: routes}
}

// withFeed adds a paired feed to the harness config.
func withFeed(f config.Feed) func(*config.Config) {
	return func(c *config.Config) { c.Feeds = []config.Feed{f} }
}

// liveFeed is a running collector for one paired feed.
type liveFeed struct {
	srv  *natstest.Server
	app  string
	stop func()
}

// startLiveFeed runs a collector for f on store, as the detector runs one for
// each paired feed, with a short flush for the test. A shorter ping makes the
// collector reconnect on a busy machine, and a line sent then reaches nobody.
func startLiveFeed(t *testing.T, srv *natstest.Server, store *cases.Store, f config.Feed) *liveFeed {
	t.Helper()
	c, err := feed.New(feed.Config{
		Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes, Mapping: f.Mapping,
		NewRoutes: f.DetectNewRoutes,
		NATS: feed.NATSOptions{Server: f.ServerURL, User: f.OrgSlug, Password: f.Token,
			PingInterval: 500 * time.Millisecond, MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond},
		FlushInterval: 10 * time.Millisecond,
	}, store, clock.System{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		c.Run(runCtx)
		close(done)
	}()
	var once sync.Once
	lf := &liveFeed{srv: srv, app: f.FlyApp, stop: func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}}
	t.Cleanup(lf.stop)
	eventuallyTrue(t, "the feed connects", func() bool { return liveStatus(t, store, f.Name).Connected })
	return lf
}

func (f *liveFeed) send(t *testing.T, line []byte) {
	t.Helper()
	if n := f.srv.Publish("logs."+f.app+".fra.148e2c9b", flyLine(t, f.app, line)); n != 1 {
		t.Fatalf("%d subscribers got the line, want the collector", n)
	}
}

func liveStatus(t *testing.T, store *cases.Store, name string) cases.FeedStatus {
	t.Helper()
	list, err := store.FeedStatuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range list {
		if st.Name == name {
			return st
		}
	}
	return cases.FeedStatus{}
}

func storedObservations(t *testing.T, store *cases.Store) []cases.StoredObservation {
	t.Helper()
	obs, err := store.ObservationsSince(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

// routeWatchBody is a route-only watch on op, as watch add sends the
// rule that investigate saved.
func routeWatchBody(app, op string) string {
	return string(rawJSON(map[string]any{
		"actor": "jon", "source": app, "service": app, "environment": "production",
		"operation": op, "credential_ref": "", "route_only": true, "outcome": "success", "mapping_version": 1,
	}))
}

// enableWatch adds the watch, sends its test page through the outbox to the
// notifier stand-in and enables it.
func (h *harness) enableWatch(body string) {
	h.t.Helper()
	h.mustOperator(http.MethodPost, "/v1/watches", body, http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusOK)
}

// pages returns the case IDs of the incident pages that the notifier
// stand-in received. Test pages do not count.
func (h *harness) pages() []string {
	_, msgs := h.notifier.calls()
	var out []string
	for _, m := range msgs {
		if m.Kind == "" {
			out = append(out, m.CaseID)
		}
	}
	return out
}

func (h *harness) pageDeliveries() []cases.Delivery {
	h.t.Helper()
	var out []cases.Delivery
	for _, d := range h.deliveries() {
		if d.Kind == cases.KindPage {
			out = append(out, d)
		}
	}
	return out
}

// The demo accepts a client request ID again after two minutes. Two
// successful reads with the same client ID, three minutes apart, are two
// completions in one case with one page, and the client ID is no trusted
// request ID anywhere.
func TestDemoReusedClientIDPagesOnce(t *testing.T) {
	m, lines := demoMapping(t)
	srv := natstest.NewServer(t, flyOrg, feedPassword)
	paired := pairedFeed(demoApp, srv.URL(), m, []string{"/v1/records"})
	h := newHarness(t, alwaysAccept, withFeed(paired))
	f := startLiveFeed(t, srv, h.store, paired)
	h.enableWatch(routeWatchBody(demoApp, demoRecordsOp))

	read := demoSuccess(t, lines)
	first := minute.Add(-10 * time.Second)
	for i, at := range []time.Time{first, first.Add(3 * time.Minute)} {
		f.send(t, atTime(read, at))
		eventuallyTrue(t, fmt.Sprintf("read %d is stored", i+1), func() bool { return len(storedObservations(t, h.store)) == i+1 })
		h.w.evaluateWatches(ctx)
		h.w.deliverDue(ctx)
	}

	obs := storedObservations(t, h.store)
	if len(obs) != 2 || obs[0].Key() == obs[1].Key() {
		t.Fatalf("stored observations = %+v, want two completions with their own keys", obs)
	}
	for _, o := range obs {
		if o.RequestID != "" || !strings.HasPrefix(o.IDScope, "live:") || o.Operation != demoRecordsOp {
			t.Errorf("observation = %+v; the client ID must not become a request ID", o)
		}
	}
	if st := liveStatus(t, h.store, demoApp); st.Stored != 2 || st.Duplicates != 0 || st.Conflicts != 0 {
		t.Errorf("feed status = stored %d, duplicates %d, conflicts %d; want 2, 0, 0", st.Stored, st.Duplicates, st.Conflicts)
	}
	incs := h.incidents()
	if len(incs) != 1 || incs[0].WatchMatches != 2 || incs[0].WatchConflicted != 0 {
		t.Fatalf("cases = %+v, want one case with 2 matches", incs)
	}
	if got := h.pages(); len(got) != 1 || got[0] != incs[0].CaseID() {
		t.Errorf("pages = %v, want one for %s", got, incs[0].CaseID())
	}
	if ds := h.pageDeliveries(); len(ds) != 1 || ds[0].Status != cases.DeliveryAccepted {
		t.Errorf("page deliveries = %+v, want one accepted", ds)
	}
	_, msgs := h.notifier.calls()
	body := h.mustOperator(http.MethodGet, "/v1/incidents/"+incs[0].CaseID(), "", http.StatusOK)
	if strings.Contains(fmt.Sprintf("%s %+v", body, msgs), demoClientID) {
		t.Errorf("the case or a page names the client request ID")
	}
}

// uniqueFeed is the paired feed of the app with unique server IDs.
func uniqueFeed(t *testing.T, server string) config.Feed {
	t.Helper()
	m, err := observe.ParseMapping([]byte(uniqueMapping))
	if err != nil {
		t.Fatal(err)
	}
	return pairedFeed(uniqueApp, server, m, []string{"/v1/records", "/v1/records/export"})
}

// uniqueHarness is a harness whose config pairs the app with unique server
// IDs, with its collector running.
func uniqueHarness(t *testing.T) (*harness, *natstest.Server, *liveFeed) {
	t.Helper()
	srv := natstest.NewServer(t, flyOrg, feedPassword)
	paired := uniqueFeed(t, srv.URL())
	h := newHarness(t, alwaysAccept, withFeed(paired))
	return h, srv, startLiveFeed(t, srv, h.store, paired)
}

// An ordinary read and an export that share one trusted ID conflict in
// either order. Neither counts: the watch never matches, the feed's latest
// valid observation stays empty, and the conflict shows in the watch list
// and the coverage view.
func TestUniqueIDReadAndExportConflictInEitherOrder(t *testing.T) {
	at := minute.Add(-10 * time.Second)
	read, export := uniqueLine(uniqueReadOp, "srv-7a1c", at), uniqueLine(uniqueExportOp, "srv-7a1c", at)
	for name, order := range map[string][][]byte{"read first": {read, export}, "export first": {export, read}} {
		t.Run(name, func(t *testing.T) {
			h, _, f := uniqueHarness(t)
			h.enableWatch(routeWatchBody(uniqueApp, uniqueExportOp))

			f.send(t, order[0])
			eventuallyTrue(t, "the first copy is stored", func() bool { return len(storedObservations(t, h.store)) == 1 })
			f.send(t, order[1])
			eventuallyTrue(t, "the second copy conflicts", func() bool { return liveStatus(t, h.store, uniqueApp).Conflicts == 1 })
			h.w.evaluateWatches(ctx)
			h.w.deliverDue(ctx)

			obs := storedObservations(t, h.store)
			if len(obs) != 1 || !obs[0].Conflict {
				t.Fatalf("stored observations = %+v, want the first copy marked as a conflict", obs)
			}
			st := liveStatus(t, h.store, uniqueApp)
			if st.Stored != 1 || !st.LastObservationAt.IsZero() || !st.LatestCompletedAt.IsZero() {
				t.Errorf("feed status = stored %d, last valid observation %v, latest completion %v; a conflict is no valid observation",
					st.Stored, st.LastObservationAt, st.LatestCompletedAt)
			}
			if incs := h.incidents(); len(incs) != 0 {
				t.Errorf("cases = %+v, want none: a conflict never matches", incs)
			}
			if got := h.pages(); len(got) != 0 {
				t.Errorf("pages = %v, want none", got)
			}
			var list WatchList
			if err := json.Unmarshal([]byte(h.mustOperator(http.MethodGet, "/v1/watches", "", http.StatusOK)), &list); err != nil {
				t.Fatal(err)
			}
			if len(list.Watches) != 1 || list.Watches[0].Conflicts != 1 || list.Watches[0].OpenCase != nil {
				t.Errorf("watch list = %+v, want the conflict and no case", list.Watches)
			}
			if cov := h.coverageJSON(); len(cov.Feeds) != 1 || cov.Feeds[0].Counts.Conflicts != 1 {
				t.Errorf("coverage = %+v, want the feed with 1 conflict", cov.Feeds)
			}
		})
	}
}

// A conflict that arrives after the page leaves the page's receipt, and
// the case count drops the conflicted match.
func TestConflictAfterPageKeepsReceiptAndCorrectsCase(t *testing.T) {
	h, _, f := uniqueHarness(t)
	h.enableWatch(routeWatchBody(uniqueApp, uniqueExportOp))

	at := minute.Add(-10 * time.Second)
	f.send(t, uniqueLine(uniqueExportOp, "srv-7a1c", at))
	eventuallyTrue(t, "the export is stored", func() bool { return len(storedObservations(t, h.store)) == 1 })
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if ds := h.pageDeliveries(); len(ds) != 1 || ds[0].Status != cases.DeliveryAccepted {
		t.Fatalf("page deliveries = %+v, want one accepted page", ds)
	}
	f.send(t, uniqueLine(uniqueExportOp, "srv-8b2d", at.Add(time.Second)))
	eventuallyTrue(t, "the second export is stored", func() bool { return len(storedObservations(t, h.store)) == 2 })
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if incs := h.incidents(); len(incs) != 1 || incs[0].WatchMatches != 2 {
		t.Fatalf("cases = %+v, want one case with 2 matches", incs)
	}

	f.send(t, uniqueLine(uniqueReadOp, "srv-7a1c", at))
	eventuallyTrue(t, "the read conflicts with the first export", func() bool { return liveStatus(t, h.store, uniqueApp).Conflicts == 1 })
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	incs := h.incidents()
	if len(incs) != 1 || incs[0].WatchMatches != 1 || incs[0].WatchConflicted != 1 {
		t.Fatalf("cases = %+v, want 1 match and 1 later conflicted", incs)
	}
	v := h.caseJSON("/v1/incidents/" + incs[0].CaseID())
	if v.Watch == nil || v.Watch.Matches != 1 || v.Watch.LaterConflicted != 1 {
		t.Errorf("case view watch = %+v, want 1 match and 1 later conflicted", v.Watch)
	}
	if len(v.Deliveries) != 1 || v.Deliveries[0].Status != "accepted" {
		t.Errorf("case deliveries = %+v; the accepted page stays", v.Deliveries)
	}
	ds := h.pageDeliveries()
	if len(ds) != 1 || ds[0].Status != cases.DeliveryAccepted || ds[0].ProviderRef == "" {
		t.Errorf("page deliveries = %+v; the receipt stays", ds)
	}
	if got := h.pages(); len(got) != 1 {
		t.Errorf("pages = %v, want the first one only", got)
	}
}

// An identical export replayed after the detector restarts is the same request:
// one stored observation and one page.
func TestIdenticalReplayAcrossRestartPagesOnce(t *testing.T) {
	h, srv, f := uniqueHarness(t)
	h.enableWatch(routeWatchBody(uniqueApp, uniqueExportOp))

	export := uniqueLine(uniqueExportOp, "srv-7a1c", minute.Add(-10*time.Second))
	f.send(t, export)
	eventuallyTrue(t, "the export is stored", func() bool { return len(storedObservations(t, h.store)) == 1 })
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	f.stop()

	// A new process: its own store connection, the detector and collector.
	store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: int64(h.cfg.CaseIDStart), Destination: "primary",
		CaseLinkBase: h.cfg.Notifier.CaseLinkBase})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	restarted := New(h.cfg, Deps{Store: store, Notifier: h.w.notifier, Investigator: h.w.investigator,
		Evidence: h.w.evidence, Clock: h.clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	again := startLiveFeed(t, srv, store, uniqueFeed(t, srv.URL()))
	again.send(t, export)
	eventuallyTrue(t, "the replay is a duplicate", func() bool { return liveStatus(t, store, uniqueApp).Duplicates == 1 })
	restarted.evaluateWatches(ctx)
	restarted.deliverDue(ctx)

	if obs := storedObservations(t, store); len(obs) != 1 {
		t.Errorf("stored observations = %d, want 1", len(obs))
	}
	incs := h.incidents()
	if len(incs) != 1 || incs[0].WatchMatches != 1 {
		t.Fatalf("cases = %+v, want one case with 1 match", incs)
	}
	if got := h.pages(); len(got) != 1 || got[0] != incs[0].CaseID() {
		t.Errorf("pages = %v, want one for %s", got, incs[0].CaseID())
	}
	if ds := h.pageDeliveries(); len(ds) != 1 {
		t.Errorf("page deliveries = %+v, want one", ds)
	}
}
