package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	testApp     = "fictionalco-api"
	exportRoute = "/api/v1/hotels/:hotelId/guests/export.csv"
	usualRoute  = "/api/v1/hotels/:hotelId/guests"
	marker      = "NW_PRIVATE_SENTINEL"
	privateIP   = "192.0.2.71"
	privatePath = "/api/v1/hotels/private-hotel-042/guests"
)

// testMapping is the mapping of the app's completion event as
// investigate -save-mapping writes it for an app it does not know: a
// temporary source label, no environment and no route list. The tests bind
// it without an edit.
const testMapping = `{
  "version": 1,
  "source": "local-app",
  "completed": {"field": "event", "equals": "http.completed"},
  "fields": {
    "time": "time", "request_id": "reqId", "method": "method", "route_template": "route",
    "status": "res.statusCode", "credential_ref": "accountKeyId", "integration_ref": "integration",
    "tenant_ref": "hotelId"
  },
  "time_unit": "unix_ms",
  "trusted_fields": ["accountKeyId", "integration", "hotelId"],
  "allowed_routes": [],
  "request_ids_unique": true
}`

var incidentTime = time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)

// completion is one line of the app's completion event, with private
// values in fields that the mapping never names.
func completion(i int, route string, status int) map[string]any {
	return map[string]any{
		"level": 30, "time": incidentTime.UnixMilli() + int64(i)*65, "reqId": fmt.Sprintf("sl-28-%d", i),
		"event": "http.completed", "method": "GET", "route": route, "res": map[string]any{"statusCode": status},
		"accountKeyId": "int_7f3a", "integration": "analytics-vendor", "hotelId": "hotel_042",
		"debug":   marker,
		"headers": map[string]any{"authorization": "Bearer " + marker, "x-forwarded-for": privateIP},
		"req":     map[string]any{"url": privatePath + "?email=" + marker},
	}
}

// envelope wraps an app line as Fly's NATS message does.
func envelope(app string, inner map[string]any) []byte {
	msg, err := json.Marshal(inner)
	if err != nil {
		panic(err)
	}
	b, err := json.Marshal(map[string]any{
		"event": map[string]any{"provider": "app"}, "host": "demo01", "log": map[string]any{"level": "info"},
		"fly":       map[string]any{"app": map[string]any{"name": app, "instance": "demo01"}, "region": "fra"},
		"timestamp": time.UnixMilli(inner["time"].(int64) + 1000).UTC().Format("2006-01-02T15:04:05.000Z"),
		"message":   string(msg),
	})
	if err != nil {
		panic(err)
	}
	return b
}

func parseMapping(t *testing.T, unique bool) observe.Mapping {
	t.Helper()
	m, err := observe.ParseMapping([]byte(testMapping))
	if err != nil {
		t.Fatal(err)
	}
	m.RequestIDsUnique = unique
	return m
}

func openTestStore(t *testing.T, path string) *cases.Store {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "nightwatch.db")
	}
	s, err := cases.Open(context.Background(), path, cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://x"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type collectorRun struct {
	c      *Collector
	logs   *syncBuffer
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// stop ends the run and waits for Run to return.
func (r *collectorRun) stop(t *testing.T) {
	t.Helper()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if r.err != nil {
		t.Fatalf("Run: %v", r.err)
	}
}

type runOptions struct {
	unique    bool
	queueSize int
	batchSize int
	attempts  int
	clock     Clock
	password  string
	// routes defaults to both test routes.
	routes []string
	// flush defaults to 10 ms.
	flush time.Duration
	// ping defaults to one minute. The client drops a connection that
	// stays silent for two ping intervals, and a short interval turns a
	// scheduler stall on a loaded machine into a disconnect that loses
	// lines. Only a test that needs subscription checks sets it shorter.
	ping time.Duration
}

// droppedSoFar reads the collector's dropped count before it is saved.
func droppedSoFar(c *Collector) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.Dropped
}

func startCollector(t *testing.T, srv *natstest.Server, store Store, o runOptions) *collectorRun {
	t.Helper()
	if o.clock == nil {
		o.clock = clock.System{}
	}
	if o.password == "" {
		o.password = testPassword
	}
	if o.routes == nil {
		o.routes = []string{usualRoute, exportRoute}
	}
	if o.flush == 0 {
		o.flush = 10 * time.Millisecond
	}
	if o.ping == 0 {
		o.ping = time.Minute
	}
	logs := &syncBuffer{}
	c, err := New(Config{
		Name: "api", FlyApp: testApp, Environment: "production", Routes: o.routes,
		Mapping: parseMapping(t, o.unique),
		NATS: NATSOptions{
			Server: srv.URL(), User: testUser, Password: o.password,
			PingInterval: o.ping, DialTimeout: 2 * time.Second,
			MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond,
		},
		QueueSize: o.queueSize, BatchSize: o.batchSize, FlushInterval: o.flush,
		WriteAttempts: o.attempts, WriteRetry: time.Millisecond,
	}, store, o.clock, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &collectorRun{c: c, logs: logs, cancel: cancel, done: make(chan struct{})}
	go func() {
		r.err = c.Run(ctx)
		close(r.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-r.done
	})
	return r
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func status(t *testing.T, s *cases.Store) cases.FeedStatus {
	t.Helper()
	list, err := s.FeedStatuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range list {
		if st.Name == "api" {
			return st
		}
	}
	return cases.FeedStatus{}
}

func gaps(t *testing.T, s *cases.Store) []cases.FeedGap {
	t.Helper()
	g, err := s.FeedGaps(context.Background(), "api", 100)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func openCount(gs []cases.FeedGap) int {
	n := 0
	for _, g := range gs {
		if g.Open() {
			n++
		}
	}
	return n
}

func observations(t *testing.T, s *cases.Store) []cases.StoredObservation {
	t.Helper()
	obs, err := s.ObservationsSince(context.Background(), 0, 100000)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

// waitServerSubscribed waits until the server delivers to the collector.
// A collector with a long flush saves no record before its first batch,
// so the record cannot tell. The probe line is no completion, so it never
// enters a batch.
func waitServerSubscribed(t *testing.T, srv *natstest.Server) {
	t.Helper()
	probe := envelope(testApp, map[string]any{"time": incidentTime.UnixMilli(), "msg": "probe"})
	eventually(t, "the server holds the subscription", func() bool {
		return srv.Publish("logs."+testApp+".fra.demo01", probe) > 0
	})
}

// waitSubscribed waits until the record says connected. The client
// reports the subscription only after the server answered a PING sent
// after the SUB, so the server holds the subscription by then.
func waitSubscribed(t *testing.T, s *cases.Store) {
	t.Helper()
	eventually(t, "the feed is connected", func() bool { return status(t, s).Connected })
}

func TestCollectorStoresOneCompletionEndToEnd(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	r := startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)

	start := map[string]any{"time": incidentTime.UnixMilli(), "msg": "incoming request", "req": map[string]any{"url": "/" + marker}}
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, start))
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(822, exportRoute, 200)))
	eventually(t, "the completion is stored", func() bool { return len(observations(t, store)) == 1 })

	o := observations(t, store)[0]
	if o.Feed != "api" || o.Source != testApp || o.Service != testApp || o.Environment != "production" ||
		o.Operation != "GET "+exportRoute || o.Status != 200 || o.Outcome != observe.OutcomeSuccess ||
		o.RequestID != "sl-28-822" || o.IDScope != "" || o.CredentialRef != "int_7f3a" ||
		o.IntegrationRef != "analytics-vendor" || o.TenantRef != "hotel_042" || o.Region != "fra" ||
		o.Instance != "demo01" || !o.Time.Equal(incidentTime.Add(822*65*time.Millisecond)) || o.Arrived.IsZero() {
		t.Errorf("stored observation = %+v", o)
	}
	eventually(t, "the record counts the lines", func() bool {
		st := status(t, store)
		return st.Stored == 1 && st.Ignored == 1 && st.Messages == 2 && !st.FirstVerifiedAt.IsZero()
	})
	st := status(t, store)
	if !st.LatestCompletedAt.Equal(o.Time) || st.LastMessageAt.IsZero() || st.LastCheckAt.IsZero() || !st.LastEvidenceAckAt.IsZero() {
		t.Errorf("record = %+v", st)
	}
	if c := Assess(st, openCount(gaps(t, store)), time.Now()); c.State != StateReceiving {
		t.Errorf("coverage = %+v, want receiving", c)
	}
	r.stop(t)
	assertNoPrivateValues(t, store, r.logs.String())
}

// assertNoPrivateValues reads every stored observation, feed record and gap
// as text and checks for the private values of the test lines.
func assertNoPrivateValues(t *testing.T, store *cases.Store, logs string) {
	t.Helper()
	var text strings.Builder
	fmt.Fprintf(&text, "%+v %+v %+v", observations(t, store), status(t, store), gaps(t, store))
	for _, label := range []struct{ name, text string }{{"store", text.String()}, {"logs", logs}} {
		for _, v := range []string{marker, privateIP, "private-hotel", "Bearer", "fm2_", testPassword} {
			if strings.Contains(label.text, v) {
				t.Errorf("%s holds the private value %q", label.name, v)
			}
		}
	}
}

// TestStagingNeverVerifiesTheFeed sends matching completions from the
// staging app in every way a broken server or app could. None may count,
// and the feed keeps waiting for its first verified request.
func TestStagingNeverVerifiesTheFeed(t *testing.T) {
	const staging = testApp + "-staging"
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)

	// The server keeps the staging subject apart.
	if n := srv.Publish("logs."+staging+".fra.m1", envelope(staging, completion(1, exportRoute, 200))); n != 0 {
		t.Fatalf("the staging subject reached %d subscriptions", n)
	}
	// A staging payload on the paired subject.
	srv.Publish("logs."+testApp+".fra.demo01", envelope(staging, completion(2, exportRoute, 200)))
	// A staging subject that a broken server delivers anyway.
	line := envelope(staging, completion(3, exportRoute, 200))
	srv.SendRaw(fmt.Sprintf("MSG logs.%s.fra.m1 1 %d\r\n%s\r\n", staging, len(line), line))
	// The paired app's payload on the staging subject.
	line = envelope(testApp, completion(4, exportRoute, 200))
	srv.SendRaw(fmt.Sprintf("MSG logs.%s.fra.m1 1 %d\r\n%s\r\n", staging, len(line), line))

	eventually(t, "the refused lines are counted", func() bool { return status(t, store).OtherApps == 3 })
	st := status(t, store)
	if n := len(observations(t, store)); n != 0 || st.Stored != 0 || !st.FirstVerifiedAt.IsZero() {
		t.Errorf("staging lines stored %d observations; record = %+v", n, st)
	}
	if c := Assess(st, openCount(gaps(t, store)), time.Now()); c.State != StateWaiting {
		t.Errorf("coverage after staging lines = %+v, want waiting", c)
	}
}

func TestCollectorCountsConflicts(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)
	// An ordinary read and an export with the same trusted ID.
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, usualRoute, 200)))
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, exportRoute, 200)))
	eventually(t, "the conflict is counted", func() bool { return status(t, store).Conflicts == 1 })
	obs := observations(t, store)
	if len(obs) != 1 || !obs[0].Conflict || status(t, store).Stored != 1 {
		t.Errorf("observations = %+v", obs)
	}
}

func TestCollectorGapStaysAfterReconnect(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(1, usualRoute, 200)))
	eventually(t, "the first line is stored", func() bool { return len(observations(t, store)) == 1 })

	// The server refuses the next connections, so the gap stays open.
	srv.SetPassword("rotated")
	srv.Drop()
	eventually(t, "the disconnect opens a gap", func() bool {
		g := gaps(t, store)
		return !status(t, store).Connected && len(g) == 1 && g[0].Open()
	})
	st := status(t, store)
	if c := Assess(st, 1, time.Now()); c.State != StateImpaired {
		t.Errorf("coverage while disconnected = %+v", c)
	}
	eventually(t, "the refusal is recorded", func() bool { return status(t, store).LastError == CodeAuthFailed })
	g := gaps(t, store)[0]
	if g.Reason != GapDisconnected || g.Lost != nil || g.Start.After(time.Now()) {
		t.Errorf("gap = %+v", g)
	}

	srv.SetPassword(testPassword)
	eventually(t, "the feed reconnects and closes the gap", func() bool {
		g := gaps(t, store)
		return status(t, store).Connected && len(g) == 1 && !g[0].Open()
	})
	closed := gaps(t, store)[0]
	if closed.ID != g.ID || !closed.Start.Equal(g.Start) || closed.End.Before(closed.Start) {
		t.Errorf("closed gap = %+v, want the same gap %+v with an end", closed, g)
	}
	if c := Assess(status(t, store), 0, time.Now()); c.State == StateImpaired {
		t.Errorf("coverage after reconnect = %+v", c)
	}
}

func TestCollectorReplayAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		unique bool
		want   int
	}{
		{"confirmed unique IDs count once", true, 5},
		{"unconfirmed IDs count every delivery", false, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := natstest.NewServer(t, testUser, testPassword)
			path := filepath.Join(t.TempDir(), "nightwatch.db")
			store := openTestStore(t, path)
			var lines [][]byte
			for i := range 5 {
				lines = append(lines, envelope(testApp, completion(i, usualRoute, 200)))
			}

			first := startCollector(t, srv, store, runOptions{unique: tc.unique})
			waitSubscribed(t, store)
			for _, l := range lines {
				srv.Publish("logs."+testApp+".fra.demo01", l)
			}
			eventually(t, "the first run stores every line", func() bool { return len(observations(t, store)) == 5 })
			first.stop(t)
			if g := gaps(t, store); len(g) != 1 || g[0].Reason != GapCollectorStopped || !g[0].Open() {
				t.Fatalf("gaps after the stop = %+v", g)
			}

			startCollector(t, srv, store, runOptions{unique: tc.unique})
			waitSubscribed(t, store)
			if g := gaps(t, store); len(g) != 1 || g[0].Open() {
				t.Errorf("gaps after the restart = %+v, want the stop gap closed", g)
			}
			for _, l := range lines {
				srv.Publish("logs."+testApp+".fra.demo01", l)
			}
			eventually(t, "the replay is handled", func() bool {
				st := status(t, store)
				return st.Stored+st.Duplicates == 10
			})
			if n := len(observations(t, store)); n != tc.want {
				t.Errorf("observations after the replay = %d, want %d", n, tc.want)
			}
		})
	}
}

func TestCollectorCountsIdenticalLinesWithoutConfirmedIDs(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, store, runOptions{unique: false})
	waitSubscribed(t, store)
	line := envelope(testApp, completion(7, exportRoute, 200))
	srv.Publish("logs."+testApp+".fra.demo01", line)
	srv.Publish("logs."+testApp+".fra.demo01", line)
	eventually(t, "both lines are stored", func() bool { return len(observations(t, store)) == 2 })
}

// commitThenFail stores the first batch and then reports a failure, as a
// lost commit acknowledgement would, so the collector retries it. It counts
// the read-backs that passed.
type commitThenFail struct {
	*cases.Store
	failed atomic.Bool
	checks atomic.Int64
}

func (s *commitThenFail) CheckObservation(ctx context.Context, feed string, since time.Time, o observe.Observation) (bool, error) {
	ok, err := s.Store.CheckObservation(ctx, feed, since, o)
	if ok {
		s.checks.Add(1)
	}
	return ok, err
}

func (s *commitThenFail) RecordDelivery(ctx context.Context, feed string, obs []observe.Observation, at time.Time) (cases.RecordResult, []int, error) {
	res, fresh, err := s.Store.RecordDelivery(ctx, feed, obs, at)
	if err == nil && s.failed.CompareAndSwap(false, true) {
		return cases.RecordResult{}, nil, errors.New("commit acknowledgement lost")
	}
	return res, fresh, err
}

// TestCollectorRetriedWriteCountsOnce loses the acknowledgement of the
// first write, which did commit. The retry finds a duplicate. The feed must
// count the line once and still verify it from the stored row, without
// another line from the stream.
func TestCollectorRetriedWriteCountsOnce(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	flaky := &commitThenFail{Store: store}
	first := startCollector(t, srv, flaky, runOptions{unique: false, batchSize: 1})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(3, exportRoute, 200)))
	eventually(t, "the retry is recorded", func() bool { return status(t, store).Duplicates == 1 })
	if n := len(observations(t, store)); n != 1 || !flaky.failed.Load() {
		t.Errorf("observations = %d after a retried write, want 1", n)
	}
	if g := gaps(t, store); len(g) != 0 {
		t.Errorf("a retry that succeeded opened gaps: %+v", g)
	}
	eventually(t, "the stored row verifies the feed", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	st := status(t, store)
	if flaky.checks.Load() != 1 || st.Messages != 1 || st.Stored != 0 {
		t.Errorf("read-backs %d, record %+v; want one read-back of the one line", flaky.checks.Load(), st)
	}
	before := Assess(st, openCount(gaps(t, store)), time.Now())
	if before.State != StateReceiving {
		t.Errorf("coverage after the retry = %+v, want receiving", before)
	}
	first.stop(t)

	startCollector(t, srv, store, runOptions{unique: false, batchSize: 1})
	waitSubscribed(t, store)
	after := status(t, store)
	if !after.FirstVerifiedAt.Equal(st.FirstVerifiedAt) {
		t.Errorf("first verified after a restart = %v, want %v", after.FirstVerifiedAt, st.FirstVerifiedAt)
	}
	if c := Assess(after, openCount(gaps(t, store)), time.Now()); c != before {
		t.Errorf("coverage after a restart = %+v, want %+v", c, before)
	}
}

// TestCollectorReplayFromAnEarlierPairingDoesNotVerify stores a line, pairs
// the feed again with other routes and delivers the same line. The store
// holds it as a duplicate from the earlier pairing, so it must not verify
// the new one.
// replayAfterPairingAgain stores eight lines in a first pairing, pairs the
// feed again with other routes, and starts a collector whose writer waits
// for batch lines. It returns the eight old lines and the new collector.
func replayAfterPairingAgain(t *testing.T, srv *natstest.Server, store *cases.Store, batch int) ([][]byte, *collectorRun) {
	t.Helper()
	var old [][]byte
	for i := range 8 {
		old = append(old, envelope(testApp, completion(i, exportRoute, 200)))
	}
	first := startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
	waitSubscribed(t, store)
	for _, l := range old {
		srv.Publish("logs."+testApp+".fra.demo01", l)
	}
	eventually(t, "the first pairing stores eight lines", func() bool { return status(t, store).Stored == 8 })
	first.stop(t)

	second := startCollector(t, srv, store, runOptions{unique: true, batchSize: batch, flush: time.Hour, routes: []string{exportRoute}})
	waitServerSubscribed(t, srv)
	return old, second
}

// TestCollectorVerifiesAFreshLineAfterReplays delivers, after a new pairing,
// eight replays from the earlier pairing and then one fresh completion, all
// in one batch. The replays can never verify, and they must not use up the
// read-backs: the feed verifies from the ninth row without another request.
func TestCollectorVerifiesAFreshLineAfterReplays(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	old, run := replayAfterPairingAgain(t, srv, store, 9)
	for _, l := range old {
		srv.Publish("logs."+testApp+".fra.demo01", l)
	}
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(99, exportRoute, 200)))
	eventually(t, "the fresh line verifies the feed", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	st := status(t, store)
	if st.Duplicates != 8 || st.Stored != 1 {
		t.Errorf("record = %+v, want 8 duplicates and 1 stored line", st)
	}
	before := Assess(st, openCount(gaps(t, store)), time.Now())
	if before.State != StateReceiving {
		t.Errorf("coverage = %+v, want receiving", before)
	}

	run.stop(t)
	restartSamePairing(t, srv, store)
	after := status(t, store)
	if !after.FirstVerifiedAt.Equal(st.FirstVerifiedAt) {
		t.Errorf("first verified after a restart = %v, want %v", after.FirstVerifiedAt, st.FirstVerifiedAt)
	}
	if c := Assess(after, openCount(gaps(t, store)), time.Now()); c != before {
		t.Errorf("coverage after a restart = %+v, want %+v", c, before)
	}
}

// TestCollectorReplaysAloneKeepWaiting delivers only the eight replays.
// They hold no fresh row, so the feed must keep waiting, also after a
// restart.
func TestCollectorReplaysAloneKeepWaiting(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	old, run := replayAfterPairingAgain(t, srv, store, 8)
	for _, l := range old {
		srv.Publish("logs."+testApp+".fra.demo01", l)
	}
	eventually(t, "the replays are counted", func() bool { return status(t, store).Duplicates == 8 })
	if st := status(t, store); !st.FirstVerifiedAt.IsZero() || Assess(st, openCount(gaps(t, store)), time.Now()).State != StateWaiting {
		t.Errorf("record after replays alone = %+v; they must not verify the feed", st)
	}

	run.stop(t)
	restartSamePairing(t, srv, store)
	if st := status(t, store); !st.FirstVerifiedAt.IsZero() || Assess(st, openCount(gaps(t, store)), time.Now()).State != StateWaiting {
		t.Errorf("record after a restart = %+v; the feed must keep waiting", st)
	}
}

// restartSamePairing starts a collector with the second pairing again and
// waits until it subscribes. The caller stops the earlier one first.
func restartSamePairing(t *testing.T, srv *natstest.Server, store *cases.Store) {
	t.Helper()
	startCollector(t, srv, store, runOptions{unique: true, batchSize: 1, routes: []string{exportRoute}})
	waitSubscribed(t, store)
}

func TestCollectorReplayFromAnEarlierPairingDoesNotVerify(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	line := envelope(testApp, completion(1, exportRoute, 200))
	first := startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", line)
	eventually(t, "the first pairing verifies", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	old := status(t, store)
	first.stop(t)

	startCollector(t, srv, store, runOptions{unique: true, batchSize: 1, routes: []string{exportRoute}})
	waitSubscribed(t, store)
	if st := status(t, store); st.Binding == old.Binding || !st.FirstVerifiedAt.IsZero() {
		t.Fatalf("record after pairing again = %+v", st)
	}
	srv.Publish("logs."+testApp+".fra.demo01", line)
	eventually(t, "the replay is counted", func() bool { return status(t, store).Duplicates == 1 })
	st := status(t, store)
	if !st.FirstVerifiedAt.IsZero() || Assess(st, openCount(gaps(t, store)), time.Now()).State != StateWaiting {
		t.Errorf("record after a replay from the earlier pairing = %+v; it must keep waiting", st)
	}
	if n := len(observations(t, store)); n != 1 {
		t.Errorf("observations = %d, want 1", n)
	}
}

// slowStore takes a while for every write, or fails while fail is set.
type slowStore struct {
	*cases.Store
	delay time.Duration
	fail  atomic.Bool
}

func (s *slowStore) RecordDelivery(ctx context.Context, feed string, obs []observe.Observation, at time.Time) (cases.RecordResult, []int, error) {
	if s.fail.Load() {
		return cases.RecordResult{}, nil, errors.New("disk full")
	}
	time.Sleep(s.delay)
	return s.Store.RecordDelivery(ctx, feed, obs, at)
}

// lostTotal adds up the lost counts of every queue_full and write_failed
// gap of the feed.
func lostTotal(t *testing.T, s *cases.Store) (total int64, gapCount int) {
	t.Helper()
	all, err := s.FeedGaps(context.Background(), "api", 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range all {
		if g.Reason == GapQueueFull || g.Reason == GapWriteFailed {
			if g.Lost == nil {
				t.Fatalf("gap %+v has no lost count", g)
			}
			total += *g.Lost
			gapCount++
		}
	}
	return total, gapCount
}

// TestCollectorFullQueueCountsEveryLostLine floods a small queue in front of
// a slow store. Every line must end stored or counted lost, the lost
// counts of the gaps must add up to the dropped total, and a queue at its
// limit must not open a gap per freed slot.
func TestCollectorFullQueueCountsEveryLostLine(t *testing.T) {
	const lines = 20000
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	slow := &slowStore{Store: store, delay: 200 * time.Microsecond}
	startCollector(t, srv, slow, runOptions{unique: true, queueSize: 4, batchSize: 1})
	waitSubscribed(t, store)
	for i := range lines {
		srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(i, usualRoute, 200)))
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		st := status(t, store)
		if st.Messages == lines && st.Stored+st.Dropped == lines && openCount(gaps(t, store)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("record after the flood = %+v, gaps %+v", st, gaps(t, store))
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := status(t, store)
	lost, gapCount := lostTotal(t, store)
	if st.Dropped == 0 || lost != st.Dropped {
		t.Errorf("dropped %d, lost counts add up to %d", st.Dropped, lost)
	}
	if n := int64(len(observations(t, store))); n != st.Stored {
		t.Errorf("stored %d, observations %d", st.Stored, n)
	}
	if gapCount > 50 {
		t.Errorf("%d queue gaps for one flood; a queue at its limit must hold one gap open", gapCount)
	}
	t.Logf("%d stored, %d dropped in %d gaps", st.Stored, st.Dropped, gapCount)
}

// TestCollectorStopKeepsDowntimeApart stops the collector while its queue
// gap is open. The queue gap must close with its exact loss, and the
// downtime must get a collector_stopped gap of its own.
func TestCollectorStopKeepsDowntimeApart(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	slow := &slowStore{Store: store, delay: 300 * time.Millisecond}
	r := startCollector(t, srv, slow, runOptions{unique: true, queueSize: 1, batchSize: 1})
	waitSubscribed(t, store)
	for i := range 10 {
		srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(i, usualRoute, 200)))
	}
	eventually(t, "the queue drops lines", func() bool { return droppedSoFar(r.c) > 0 })
	r.stop(t)

	all := gaps(t, store)
	var queue, stopped *cases.FeedGap
	for i := range all {
		switch all[i].Reason {
		case GapQueueFull:
			queue = &all[i]
		case GapCollectorStopped:
			stopped = &all[i]
		}
	}
	st := status(t, store)
	if queue == nil || queue.Open() || queue.Lost == nil || *queue.Lost != st.Dropped {
		t.Errorf("queue gap after the stop = %+v, dropped %d", queue, st.Dropped)
	}
	if stopped == nil || !stopped.Open() || stopped.Lost != nil {
		t.Errorf("stop gap = %+v; the downtime needs its own gap with an unknown loss", stopped)
	}
	// Lines still in flight at the stop belong to the stop gap.
	if st.Stored+st.Dropped != st.Messages {
		t.Errorf("received %d, stored %d, dropped %d; every received line must be stored or counted lost",
			st.Messages, st.Stored, st.Dropped)
	}
}

func TestCollectorPairedAgainStartsVerificationAgain(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	first := startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(1, exportRoute, 200)))
	eventually(t, "the feed verifies", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	first.stop(t)

	second := startCollector(t, srv, store, runOptions{unique: true, routes: []string{exportRoute}})
	waitSubscribed(t, store)
	st := status(t, store)
	if !st.FirstVerifiedAt.IsZero() || st.Stored != 0 {
		t.Errorf("record after pairing other routes = %+v; the new pairing needs its own verified request", st)
	}
	if g := gaps(t, store); len(g) != 1 || g[0].Reason != GapCollectorStopped {
		t.Errorf("gaps after pairing again = %+v; history must stay", g)
	}
	second.stop(t)

	// The same pairing again keeps its record.
	third := startCollector(t, srv, store, runOptions{unique: true, routes: []string{exportRoute}})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(2, exportRoute, 200)))
	eventually(t, "the new pairing verifies", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	verified := status(t, store).FirstVerifiedAt
	third.stop(t)
	startCollector(t, srv, store, runOptions{unique: true, routes: []string{exportRoute}})
	waitSubscribed(t, store)
	if got := status(t, store).FirstVerifiedAt; !got.Equal(verified) {
		t.Errorf("first verified after a plain restart = %v, want %v", got, verified)
	}
}

func TestCollectorConflictInTheFirstBatchKeepsWaiting(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	// The writer waits for two lines, so both land in one batch. A short
	// flush could write the first line alone; see
	// TestCollectorConflictInALaterBatchTakesCoverageBack.
	startCollector(t, srv, store, runOptions{unique: true, batchSize: 2, flush: time.Hour})
	waitServerSubscribed(t, srv)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, usualRoute, 200)))
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, exportRoute, 200)))
	eventually(t, "the conflict is counted", func() bool { return status(t, store).Conflicts == 1 })
	st := status(t, store)
	if !st.FirstVerifiedAt.IsZero() || Assess(st, 0, time.Now()).State != StateWaiting {
		t.Errorf("record after a conflicting first batch = %+v; a conflict never verifies a feed", st)
	}
}

// TestCollectorConflictInALaterBatchTakesCoverageBack writes a valid line
// alone, so it verifies the feed, and then a conflicting copy. The check
// held when it ran, so the first verified time stays. The conflicted row is
// no evidence any more, so the last valid observation and completion go,
// and the feed no longer shows "Receiving requests".
func TestCollectorConflictInALaterBatchTakesCoverageBack(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, usualRoute, 200)))
	eventually(t, "the line verifies the feed", func() bool { return !status(t, store).FirstVerifiedAt.IsZero() })
	verified := status(t, store).FirstVerifiedAt
	if c := Assess(status(t, store), 0, time.Now()); c.State != StateReceiving {
		t.Fatalf("coverage after the valid line = %+v", c)
	}

	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(5, exportRoute, 200)))
	eventually(t, "the conflict is counted", func() bool { return status(t, store).Conflicts == 1 })
	st := status(t, store)
	if !st.FirstVerifiedAt.Equal(verified) || !st.LastObservationAt.IsZero() || !st.LatestCompletedAt.IsZero() {
		t.Errorf("record after a later conflict = %+v", st)
	}
	if c := Assess(st, 0, time.Now()); c.State != StateUnverified {
		t.Errorf("coverage after a later conflict = %+v, want connected and unverified", c)
	}
}

func TestCollectorReplayDoesNotMoveTheLastObservation(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	clk := clock.NewFake(incidentTime)
	startCollector(t, srv, store, runOptions{unique: true, clock: clk})
	waitSubscribed(t, store)
	line := envelope(testApp, completion(1, exportRoute, 200))
	srv.Publish("logs."+testApp+".fra.demo01", line)
	eventually(t, "the line is stored", func() bool { return status(t, store).Stored == 1 })
	last := status(t, store).LastObservationAt

	clk.Advance(time.Hour)
	srv.Publish("logs."+testApp+".fra.demo01", line)
	eventually(t, "the replay is counted", func() bool { return status(t, store).Duplicates == 1 })
	if got := status(t, store).LastObservationAt; !got.Equal(last) {
		t.Errorf("last observation after a replay = %v, want %v", got, last)
	}
}

// lineAt is one completion with its own request ID and completion time.
func lineAt(id string, at time.Time, route string) []byte {
	r := completion(0, route, 200)
	r["reqId"], r["time"] = id, at.UnixMilli()
	return envelope(testApp, r)
}

var (
	at0320 = time.Date(2026, 12, 28, 3, 20, 0, 0, time.UTC)
	at0331 = time.Date(2026, 12, 28, 3, 31, 0, 0, time.UTC)
	at0359 = time.Date(2026, 12, 28, 3, 59, 0, 0, time.UTC)
)

// TestConflictedCompletionsDoNotAdvanceCoverage checks that only rows that
// are no conflict give the last valid completion: (a) a new read and a
// conflicting export in one batch, (b) the same lines in two batches, and
// (c) a stored export that a later delivery turns into a conflict.
func TestConflictedCompletionsDoNotAdvanceCoverage(t *testing.T) {
	publish := func(srv *natstest.Server, line []byte) { srv.Publish("logs."+testApp+".fra.demo01", line) }
	// seed stores the read at 03:20 under the ID that the export repeats.
	seed := func(t *testing.T, srv *natstest.Server, store *cases.Store) {
		t.Helper()
		first := startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
		waitSubscribed(t, store)
		publish(srv, lineAt("sl-28-1", at0320, usualRoute))
		eventually(t, "the read at 03:20 is stored", func() bool { return status(t, store).Stored == 1 })
		first.stop(t)
	}
	check := func(t *testing.T, store *cases.Store) {
		t.Helper()
		eventually(t, "the conflict shows", func() bool { return status(t, store).Conflicts == 1 })
		st := status(t, store)
		if !st.LatestCompletedAt.Equal(at0331) {
			t.Errorf("last valid completion = %v, want 03:31; a conflicted row is no evidence", st.LatestCompletedAt)
		}
		obs := observations(t, store)
		if len(obs) != 2 || !obs[0].Conflict || obs[1].Conflict {
			t.Errorf("observations = %+v", obs)
		}
	}

	t.Run("one batch", func(t *testing.T) {
		srv := natstest.NewServer(t, testUser, testPassword)
		store := openTestStore(t, "")
		seed(t, srv, store)
		// The writer waits for two lines, so both land in one batch.
		startCollector(t, srv, store, runOptions{unique: true, batchSize: 2, flush: time.Hour})
		waitServerSubscribed(t, srv)
		publish(srv, lineAt("sl-28-2", at0331, usualRoute))
		publish(srv, lineAt("sl-28-1", at0359, exportRoute))
		check(t, store)
	})

	t.Run("two batches", func(t *testing.T) {
		srv := natstest.NewServer(t, testUser, testPassword)
		store := openTestStore(t, "")
		seed(t, srv, store)
		startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
		waitSubscribed(t, store)
		publish(srv, lineAt("sl-28-2", at0331, usualRoute))
		eventually(t, "the read at 03:31 is stored", func() bool { return status(t, store).Stored == 2 })
		publish(srv, lineAt("sl-28-1", at0359, exportRoute))
		check(t, store)
	})

	t.Run("a later conflict takes the time back", func(t *testing.T) {
		srv := natstest.NewServer(t, testUser, testPassword)
		store := openTestStore(t, "")
		startCollector(t, srv, store, runOptions{unique: true, batchSize: 1})
		waitSubscribed(t, store)
		publish(srv, lineAt("sl-28-2", at0331, usualRoute))
		publish(srv, lineAt("sl-28-1", at0359, exportRoute))
		eventually(t, "both lines are stored", func() bool { return status(t, store).Stored == 2 })
		if got := status(t, store).LatestCompletedAt; !got.Equal(at0359) {
			t.Fatalf("last valid completion before the conflict = %v, want 03:59", got)
		}
		publish(srv, lineAt("sl-28-1", at0320, usualRoute))
		eventually(t, "the conflict shows", func() bool { return status(t, store).Conflicts == 1 })
		if got := status(t, store).LatestCompletedAt; !got.Equal(at0331) {
			t.Errorf("last valid completion after the conflict = %v, want 03:31", got)
		}
	})
}

func TestCollectorFailedWriteOpensAGap(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	failing := &slowStore{Store: store}
	failing.fail.Store(true)
	r := startCollector(t, srv, failing, runOptions{unique: true, attempts: 2})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(1, usualRoute, 200)))
	eventually(t, "the failed write opens a gap", func() bool {
		g := gaps(t, store)
		return len(g) == 1 && g[0].Reason == GapWriteFailed && g[0].Open() && g[0].Lost != nil && *g[0].Lost == 1
	})
	if st := status(t, store); st.Dropped != 1 || st.Stored != 0 || !st.FirstVerifiedAt.IsZero() {
		t.Errorf("record after a failed write = %+v", st)
	}

	failing.fail.Store(false)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(2, usualRoute, 200)))
	eventually(t, "a good write closes the gap", func() bool {
		g := gaps(t, store)
		return len(g) == 1 && !g[0].Open() && len(observations(t, store)) == 1
	})
	if !strings.Contains(r.logs.String(), `"msg":"store observations"`) {
		t.Errorf("the failed write was not logged:\n%s", r.logs.String())
	}
}

func TestCollectorCoverageStates(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	clk := clock.NewFake(incidentTime)
	// Subscription checks carry the fake time forward, so this test pings
	// often.
	r := startCollector(t, srv, store, runOptions{unique: true, clock: clk, ping: 200 * time.Millisecond})
	coverage := func() Coverage { return Assess(status(t, store), openCount(gaps(t, store)), clk.Now()) }
	expect := func(what string, want State) {
		t.Helper()
		eventually(t, what, func() bool { return coverage().State == want })
	}

	expect("connected with no traffic", StateWaiting)

	// A schema change: the status field is gone.
	broken := completion(1, exportRoute, 200)
	delete(broken, "res")
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, broken))
	expect("lines lack a mapped field", StateMissingFields)

	clk.Advance(time.Second)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(2, exportRoute, 200)))
	expect("a valid request arrives", StateReceiving)

	// Checks keep the connection fresh while no request arrives.
	clk.Advance(IdleAfter + time.Minute)
	expect("the feed goes quiet", StateUnverified)

	srv.SetPassword("rotated")
	srv.Drop()
	expect("the feed disconnects", StateImpaired)
	if c := coverage(); c.Reason != ReasonNotConnected {
		t.Errorf("reason = %s", c.Reason)
	}

	srv.SetPassword(testPassword)
	expect("the feed reconnects", StateUnverified)
	// A stall on a loaded machine can add a short disconnect, so the test
	// asks only that the drop left a closed gap and that none is open.
	g := gaps(t, store)
	closed := slices.ContainsFunc(g, func(gap cases.FeedGap) bool { return gap.Reason == GapDisconnected && !gap.Open() })
	if openCount(g) != 0 || !closed {
		t.Errorf("gaps after reconnect = %+v", g)
	}

	r.stop(t)
	if c := coverage(); c.State != StateImpaired {
		t.Errorf("coverage after the collector stopped = %+v", c)
	}
}

func TestCollectorNeverLogsThePassword(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	r := startCollector(t, srv, store, runOptions{unique: true, password: testPassword + "-wrong"})
	eventually(t, "the refusal is recorded", func() bool { return status(t, store).LastError == CodeAuthFailed })
	r.stop(t)

	good := startCollector(t, srv, store, runOptions{unique: true})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(1, exportRoute, 200)))
	eventually(t, "the line is stored", func() bool { return len(observations(t, store)) == 1 })
	good.stop(t)

	logs := r.logs.String() + good.logs.String()
	if !strings.Contains(logs, CodeAuthFailed) {
		t.Errorf("the logs lack the refusal code:\n%s", logs)
	}
	assertNoPrivateValues(t, store, logs)
}

// uncheckedStore stores observations, but its read-back never matches.
type uncheckedStore struct{ *cases.Store }

func (uncheckedStore) CheckObservation(context.Context, string, time.Time, observe.Observation) (bool, error) {
	return false, nil
}

func TestAWriteAloneDoesNotVerifyTheFeed(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	store := openTestStore(t, "")
	startCollector(t, srv, uncheckedStore{store}, runOptions{unique: true})
	waitSubscribed(t, store)
	srv.Publish("logs."+testApp+".fra.demo01", envelope(testApp, completion(1, exportRoute, 200)))
	eventually(t, "the line is stored", func() bool { return status(t, store).Stored == 1 })
	st := status(t, store)
	if c := Assess(st, 0, time.Now()); c.State != StateWaiting || !st.FirstVerifiedAt.IsZero() {
		t.Errorf("coverage without a checked read = %+v, record %+v", c, st)
	}
}

func TestNewRefusesABadBinding(t *testing.T) {
	cfg := func(change func(*Config)) Config {
		c := Config{Name: "api", FlyApp: testApp, Environment: "production", Routes: []string{exportRoute},
			Mapping: parseMapping(t, true), NATS: NATSOptions{Server: DefaultServer}}
		change(&c)
		return c
	}
	for name, c := range map[string]Config{
		"mapping for another app": cfg(func(c *Config) { c.Mapping.FlyApp = "other-api" }),
		"no routes":               cfg(func(c *Config) { c.Routes = nil }),
		"no environment":          cfg(func(c *Config) { c.Environment = "" }),
		"app name with a dot":     cfg(func(c *Config) { c.FlyApp = "a.b" }),
		"no name":                 cfg(func(c *Config) { c.Name = "" }),
	} {
		if _, err := New(c, nil, clock.System{}, slog.Default()); err == nil {
			t.Errorf("New accepted %s", name)
		}
	}
	if _, err := New(cfg(func(*Config) {}), nil, clock.System{}, slog.Default()); err != nil {
		t.Errorf("New refused a good binding: %v", err)
	}
}
