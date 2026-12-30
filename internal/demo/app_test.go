package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var appNow = time.Date(2026, 12, 27, 3, 41, 7, 0, time.UTC)

const (
	integrationToken = "integration-secret"
	detectorToken    = "detector-source-secret"
	evidenceToken    = "evidence-source-secret"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// collector stands in for the detector and the evidence service. It decodes
// what the app sends as strictly as the real services do.
type collector struct {
	t        *testing.T
	mu       sync.Mutex
	events   []ingest.Event
	receipts []receiptJSON
	sessions sessionBatchJSON
	// batches holds every session batch in order of arrival.
	batches []sessionBatchJSON
	// hang makes both stand-ins wait until the client gives up.
	hang bool
	// sessionStatus, when set, sees each well-formed session batch first.
	// A status other than 0 refuses the batch with that status.
	sessionStatus func(sessionBatchJSON) int
	// serverNow is the stand-in's clock for timestamp checks. Tests that run
	// the app on the system clock must set it, or events drift out of range.
	serverNow func() time.Time
}

func (c *collector) now() time.Time {
	if c.serverNow != nil {
		return c.serverNow()
	}
	return appNow.Add(time.Minute)
}

func (c *collector) detector() *httptest.Server {
	auth := ingest.NewAuthenticator([]ingest.Source{{Name: "access-audit", Token: detectorToken, Kinds: []string{ingest.KindReadCompleted}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.hang {
			c.waitForHangUp(r)
			return
		}
		src, ok := auth.Authenticate(r.Header.Get("Authorization"))
		if r.URL.Path != "/v1/events" || !ok {
			c.t.Errorf("detector stand-in: %s %s, authenticated %v", r.Method, r.URL.Path, ok)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		events, err := ingest.Decode(r.Body, c.now())
		if err == nil {
			err = ingest.Authorize(src, events)
		}
		if err != nil {
			c.t.Errorf("detector stand-in rejected the batch: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		c.mu.Lock()
		c.events = append(c.events, events...)
		c.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	c.t.Cleanup(srv.Close)
	return srv
}

func (c *collector) evidence() *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.hang {
			c.waitForHangUp(r)
			return
		}
		if (r.URL.Path != "/v1/receipts" && r.URL.Path != "/v1/sessions") || r.Header.Get("Authorization") != "Bearer "+evidenceToken {
			c.t.Errorf("evidence stand-in: %s %s with the wrong token", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/sessions" {
			c.storeSessions(w, r)
			return
		}
		var batch struct {
			Receipts []receiptJSON `json:"receipts"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&batch); err != nil || len(batch.Receipts) == 0 {
			c.t.Errorf("evidence stand-in: bad batch: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		c.mu.Lock()
		c.receipts = append(c.receipts, batch.Receipts...)
		c.mu.Unlock()
		w.Write([]byte(`{"accepted":1,"duplicates":0}`))
	}))
	c.t.Cleanup(srv.Close)
	return srv
}

// storeSessions keeps a batch of session records. It decodes the batch as
// strictly as the evidence service does: every batch carries a delivery
// mark, and only a heartbeat has no records.
func (c *collector) storeSessions(w http.ResponseWriter, r *http.Request) {
	var batch sessionBatchJSON
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil || batch.DeliveredFrom == nil || batch.DeliveredThrough == nil ||
		batch.DeliveredThrough.Before(*batch.DeliveredFrom) {
		c.t.Errorf("evidence stand-in: bad session batch: %v", err)
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	if c.sessionStatus != nil {
		if status := c.sessionStatus(batch); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	c.mu.Lock()
	c.sessions.Sessions = append(c.sessions.Sessions, batch.Sessions...)
	c.sessions.Requests = append(c.sessions.Requests, batch.Requests...)
	c.batches = append(c.batches, batch)
	c.mu.Unlock()
	w.Write([]byte(`{"accepted":1,"duplicates":0}`))
}

// waitForHangUp blocks until the client gives up. The server notices a
// closed connection only after the handler has read the body.
func (c *collector) waitForHangUp(r *http.Request) {
	io.Copy(io.Discard, r.Body)
	<-r.Context().Done()
}

func (c *collector) counts() (events, receipts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events), len(c.receipts)
}

func testAppConfig(detectorURL, evidenceURL string) AppConfig {
	return AppConfig{
		ListenAddr:  "127.0.0.1:0",
		Service:     "analytics",
		Environment: "demo",
		Source:      "access-audit",
		Credentials: []AppCredential{{
			TokenEnv: "TEST_INTEGRATION_TOKEN", CredentialRef: "cred-17", IntegrationRef: "analytics-sync", Token: integrationToken,
		}},
		Detector: &Endpoint{URL: detectorURL, TokenEnv: "TEST_DETECTOR", Token: detectorToken},
		Evidence: Endpoint{URL: evidenceURL, TokenEnv: "TEST_EVIDENCE", Token: evidenceToken},
	}
}

// testAppOptions sends only on shutdown, so a test sees every item in the
// final flush.
func testAppOptions() appOptions {
	o := defaultAppOptions()
	o.Emitter.FlushInterval = time.Hour
	o.Emitter.FlushTimeout = 2 * time.Second
	o.Emitter.Backoff = backoff{Base: 5 * time.Millisecond, Cap: 20 * time.Millisecond}
	o.PostTimeout = 2 * time.Second
	o.ShutdownTimeout = 2 * time.Second
	return o
}

// startApp serves a on a loopback port. The returned stop function ends
// the app and waits for its final flush.
func startApp(t *testing.T, a *app) (baseURL string, stop func() error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startAppOn(t, a, ln)
}

// startAppOn is startApp on the listener ln.
func startAppOn(t *testing.T, a *app, ln net.Listener) (baseURL string, stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.serve(ctx, ln, nil) }()
	var once sync.Once
	var serveErr error
	stop = func() error {
		once.Do(func() {
			cancel()
			serveErr = <-done
		})
		return serveErr
	}
	t.Cleanup(func() { stop() })
	return "http://" + ln.Addr().String(), stop
}

func get(t *testing.T, url string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAppRecordsEveryRequest(t *testing.T) {
	c := &collector{t: t}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), testAppOptions(), clock.NewFake(appNow), logger)
	base, stop := startApp(t, a)

	bearer := "Bearer " + integrationToken
	tests := []struct {
		name        string
		query       string
		headers     map[string]string
		wantStatus  int
		wantRef     string // "" means a new random ID
		wantRegion  string
		wantOutcome string
		wantCred    string
		wantRecords []string // first and last ref, or nil for none
		wantCount   int
	}{
		{"sync page", "?page=2&limit=20", map[string]string{"Authorization": bearer, "X-Request-Id": "sync-request-0001", "Fly-Region": "iad"},
			200, "sync-request-0001", "fly-iad", "success", "cred-17", []string{"rec-000021", "rec-000040"}, 20},
		{"defaults and no headers", "", map[string]string{"Authorization": bearer},
			200, "", "fly-local", "success", "cred-17", []string{"rec-000001", "rec-000100"}, 100},
		{"last page", "?page=843&limit=100", map[string]string{"Authorization": bearer, "X-Request-Id": "crawl-last-page", "Fly-Region": "SIN"},
			200, "crawl-last-page", "fly-sin", "success", "cred-17", []string{"rec-084201", "rec-084291"}, 91},
		{"page after the end", "?page=900", map[string]string{"Authorization": bearer, "X-Request-Id": "after-the-end"},
			200, "after-the-end", "fly-local", "success", "cred-17", nil, 0},
		{"bad token", "?page=1", map[string]string{"Authorization": "Bearer wrong-token", "X-Request-Id": "attacker-guess-1", "Fly-Region": "ams"},
			401, "attacker-guess-1", "fly-ams", "denied", "unknown", nil, 0},
		{"no token", "", map[string]string{"Fly-Region": "gru"},
			401, "", "fly-gru", "denied", "unknown", nil, 0},
		{"limit too large", "?limit=101", map[string]string{"Authorization": bearer, "X-Request-Id": "limit-too-large"},
			400, "limit-too-large", "fly-local", "invalid", "cred-17", nil, 0},
		{"request ID too short", "", map[string]string{"Authorization": bearer, "X-Request-Id": "short"},
			200, "", "fly-local", "success", "cred-17", []string{"rec-000001", "rec-000100"}, 100},
		{"request ID with a bad character", "", map[string]string{"Authorization": bearer, "X-Request-Id": "has_underscore_1"},
			200, "", "fly-local", "success", "cred-17", []string{"rec-000001", "rec-000100"}, 100},
		{"request ID too long", "", map[string]string{"Authorization": bearer, "X-Request-Id": strings.Repeat("a", 65)},
			200, "", "fly-local", "success", "cred-17", []string{"rec-000001", "rec-000100"}, 100},
		{"region header that is not a region", "", map[string]string{"Authorization": bearer, "Fly-Region": "iad; drop"},
			200, "", "fly-local", "success", "cred-17", []string{"rec-000001", "rec-000100"}, 100},
	}

	gotRefs := make([]string, len(tests))
	for i, tt := range tests {
		resp := get(t, base+"/v1/records"+tt.query, tt.headers)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tt.wantStatus {
			t.Fatalf("%s: status %d, want %d: %s", tt.name, resp.StatusCode, tt.wantStatus, body)
		}
		ref := resp.Header.Get("X-Request-Id")
		switch {
		case tt.wantRef != "" && ref != tt.wantRef:
			t.Errorf("%s: X-Request-Id = %q, want %q", tt.name, ref, tt.wantRef)
		case tt.wantRef == "" && !uuidPattern.MatchString(ref):
			t.Errorf("%s: X-Request-Id = %q, want a new UUID", tt.name, ref)
		}
		gotRefs[i] = ref
		if resp.StatusCode == http.StatusOK {
			var page pageJSON
			if err := json.Unmarshal(body, &page); err != nil {
				t.Fatal(err)
			}
			if len(page.Records) != tt.wantCount {
				t.Errorf("%s: %d records, want %d", tt.name, len(page.Records), tt.wantCount)
			}
		}
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if e, r := c.counts(); e != len(tests) || r != len(tests) {
		t.Fatalf("stand-ins got %d events and %d receipts, want %d of each", e, r, len(tests))
	}
	events := map[string]ingest.Event{}
	for _, e := range c.events {
		events[e.RequestRef] = e
	}
	receipts := map[string]receiptJSON{}
	for _, r := range c.receipts {
		receipts[r.RequestRef] = r
	}
	for i, tt := range tests {
		ref := gotRefs[i]
		e, ok := events[ref]
		if !ok {
			t.Errorf("%s: no event with request_ref %q", tt.name, ref)
			continue
		}
		if e.Kind != ingest.KindReadCompleted || e.Service != "analytics" || e.Environment != "demo" ||
			e.RegionRef != tt.wantRegion || e.Outcome != tt.wantOutcome || e.CredentialRef != tt.wantCred ||
			!e.ObservedAt.Equal(appNow) {
			t.Errorf("%s: event = %+v", tt.name, e)
		}
		wantIntegration := "analytics-sync"
		if tt.wantCred == unknownRef {
			wantIntegration = unknownRef
		}
		if e.IntegrationRef != wantIntegration {
			t.Errorf("%s: event integration_ref = %q, want %q", tt.name, e.IntegrationRef, wantIntegration)
		}

		r := receipts[ref]
		if r.CredentialRef != e.CredentialRef || r.IntegrationRef != e.IntegrationRef || r.RegionRef != e.RegionRef ||
			r.Outcome != e.Outcome || !r.ObservedAt.Equal(appNow) {
			t.Errorf("%s: receipt %+v does not match event %+v", tt.name, r, e)
		}
		if r.RecordRefs == nil {
			t.Errorf("%s: record_refs is null, want a list", tt.name)
		}
		if len(r.RecordRefs) != tt.wantCount {
			t.Errorf("%s: receipt lists %d records, want %d", tt.name, len(r.RecordRefs), tt.wantCount)
		} else if tt.wantRecords != nil && (r.RecordRefs[0] != tt.wantRecords[0] || r.RecordRefs[tt.wantCount-1] != tt.wantRecords[1]) {
			t.Errorf("%s: receipt lists %s to %s, want %s to %s", tt.name,
				r.RecordRefs[0], r.RecordRefs[tt.wantCount-1], tt.wantRecords[0], tt.wantRecords[1])
		}
	}

	eventIDs := map[string]bool{}
	for _, e := range c.events {
		eventIDs[e.EventID] = true
	}
	if len(eventIDs) != len(tests) {
		t.Errorf("events carry %d distinct event IDs, want %d", len(eventIDs), len(tests))
	}
	for _, secret := range []string{integrationToken, detectorToken, evidenceToken, "wrong-token"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs contain the secret %q", secret)
		}
	}
	checkFirstRun(t, logs.Bytes())
	checkFirstRunCapture(t, logs.Bytes())
}

// checkFirstRun runs the demo's untouched log output through automatic
// mapping, as a developer's first `nightwatch investigate` would, with no
// hand-written mapping and no answers.
func checkFirstRun(t *testing.T, output []byte) {
	t.Helper()
	lines := bytes.Split(bytes.TrimSpace(output), []byte("\n"))
	m, questions := observe.Propose(lines)
	for _, q := range questions {
		if q.Kind == observe.QuestionUnsupported || q.Kind == observe.QuestionRoutes {
			t.Fatalf("automatic mapping stops on the demo output: %s: %s", q.Kind, q.Text)
		}
	}
	// The demo accepts reusable client IDs, so nothing confirms that request
	// IDs are unique, and the counts stay in completion lines.
	if m.RequestIDsUnique {
		t.Error("the proposed mapping confirms unique request IDs by itself")
	}
	m.Source = "demo-api"
	imp, err := observe.Read(context.Background(), bytes.NewReader(output), m, observe.ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s := imp.Stats; s.Lines != 13 || s.Accepted != 11 || s.Success != 8 || s.Denied != 2 || s.ClientError != 1 {
		t.Errorf("stats = %+v, want 13 lines, 11 accepted, 8 success, 2 denied, 1 client error", s)
	}
	for _, o := range imp.Observations {
		if o.Operation != "GET /v1/records" {
			t.Errorf("operation %q, want GET /v1/records", o.Operation)
		}
	}

	// A generic "request" message is not a completion marker: without the
	// explicit marker, automatic mapping must stop and say why.
	generic := bytes.ReplaceAll(output, []byte(`"msg":"request.completed"`), []byte(`"msg":"request"`))
	_, questions = observe.Propose(bytes.Split(bytes.TrimSpace(generic), []byte("\n")))
	if len(questions) == 0 || questions[0].Kind != observe.QuestionUnsupported {
		t.Errorf("a generic request message was accepted as a completion: %+v", questions)
	}
}

func TestAppFlushesOnShutdown(t *testing.T) {
	c := &collector{t: t}
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), testAppOptions(), clock.NewFake(appNow), slog.New(slog.NewTextHandler(t.Output(), nil)))
	base, stop := startApp(t, a)
	for i := range 3 {
		resp := get(t, fmt.Sprintf("%s/v1/records?page=%d", base, i+1), map[string]string{"Authorization": "Bearer " + integrationToken})
		resp.Body.Close()
	}
	if e, r := c.counts(); e != 0 || r != 0 {
		t.Fatalf("stand-ins got %d events and %d receipts before shutdown, want none", e, r)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if e, r := c.counts(); e != 3 || r != 3 {
		t.Errorf("after shutdown the stand-ins have %d events and %d receipts, want 3 of each", e, r)
	}
}

func TestAppNeverBlocksOnHangingServices(t *testing.T) {
	c := &collector{t: t, hang: true}
	opts := testAppOptions()
	opts.Emitter.QueueSize = 4
	opts.Emitter.BatchSize = 2
	opts.Emitter.FlushInterval = 5 * time.Millisecond
	opts.Emitter.FlushTimeout = 200 * time.Millisecond
	opts.PostTimeout = 50 * time.Millisecond
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), opts, clock.NewFake(appNow), slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)

	for i := range 40 {
		start := time.Now()
		resp := get(t, fmt.Sprintf("%s/v1/records?page=%d", base, i+1), map[string]string{"Authorization": "Bearer " + integrationToken})
		resp.Body.Close()
		if d := time.Since(start); d > time.Second {
			t.Fatalf("request %d took %s while the services hang", i, d)
		}
	}
	if a.events.Dropped() == 0 || a.receipts.Dropped() == 0 {
		t.Errorf("dropped %d events and %d receipts, want drops once the queues fill", a.events.Dropped(), a.receipts.Dropped())
	}

	start := time.Now()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("shutdown took %s while the services hang", d)
	}
	if got := a.events.Dropped(); got != 40 {
		t.Errorf("events dropped = %d, want all 40 after the flush gives up", got)
	}
}

func TestAppHealth(t *testing.T) {
	c := &collector{t: t}
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), testAppOptions(), clock.NewFake(appNow), slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, _ := startApp(t, a)
	resp := get(t, base+"/healthz", nil)
	defer resp.Body.Close()
	var h struct {
		Status  string `json:"status"`
		Records int    `json:"records"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || h.Status != "ok" || h.Records != DatasetSize {
		t.Errorf("healthz = %d %+v", resp.StatusCode, h)
	}
	if e, r := c.counts(); e != 0 || r != 0 {
		t.Errorf("healthz produced %d events and %d receipts, want none", e, r)
	}
}

func TestAppReplacesRepeatedRequestIDs(t *testing.T) {
	c := &collector{t: t}
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), testAppOptions(), clock.NewFake(appNow), slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)
	auth := "Bearer " + integrationToken

	var refs []string
	for range 5 {
		resp := get(t, base+"/v1/records", map[string]string{"Authorization": auth, "X-Request-Id": "same-id-every-time"})
		resp.Body.Close()
		refs = append(refs, resp.Header.Get("X-Request-Id"))
	}
	// A client also cannot reuse an ID that the server handed out.
	resp := get(t, base+"/v1/records", map[string]string{"Authorization": auth})
	resp.Body.Close()
	serverID := resp.Header.Get("X-Request-Id")
	resp = get(t, base+"/v1/records", map[string]string{"Authorization": auth, "X-Request-Id": serverID})
	resp.Body.Close()
	refs = append(refs, serverID, resp.Header.Get("X-Request-Id"))

	if refs[0] != "same-id-every-time" {
		t.Errorf("first use of a client ID was replaced: %q", refs[0])
	}
	if refs[6] == serverID {
		t.Error("a reused server ID was accepted")
	}
	if got := a.replacedIDs.Load(); got != 5 {
		t.Errorf("replaced IDs = %d, want 5", got)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	stored := map[string]bool{}
	for _, r := range c.receipts {
		stored[r.RequestRef] = true
	}
	if len(c.receipts) != 7 || len(stored) != 7 {
		t.Errorf("evidence stand-in got %d receipts with %d distinct refs, want 7 and 7", len(c.receipts), len(stored))
	}
	for _, ref := range refs {
		if !stored[ref] {
			t.Errorf("no receipt for request ref %q", ref)
		}
	}
}

func TestRecentRefsCoverTwoMinutes(t *testing.T) {
	s := newRecentRefs(2)
	m := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	steps := []struct {
		ref  string
		at   time.Duration
		want bool
	}{
		{"id-a", 10 * time.Second, true},
		{"id-a", 50 * time.Second, false},
		{"id-a", 90 * time.Second, false}, // the previous minute still counts
		{"id-b", 90 * time.Second, true},
		{"id-a", 120 * time.Second, true}, // two minutes on, id-a has expired
		{"id-b", 150 * time.Second, false},
		{"id-c", 150 * time.Second, true},
		{"id-d", 150 * time.Second, false}, // the minute is full
		{"id-e", 5 * time.Minute, true},    // after a gap, both minutes start empty
		{"id-c", 5 * time.Minute, true},
	}
	for i, st := range steps {
		if got := s.claim(st.ref, m.Add(st.at)); got != st.want {
			t.Errorf("step %d: claim(%s, +%s) = %v, want %v", i, st.ref, st.at, got, st.want)
		}
	}
}

func TestAppRejectsHead(t *testing.T) {
	c := &collector{t: t}
	a := newApp(testAppConfig(c.detector().URL, c.evidence().URL), testAppOptions(), clock.NewFake(appNow), slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)
	req, err := http.NewRequest(http.MethodHead, base+"/v1/records?page=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+integrationToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET" {
		t.Errorf("HEAD = %d, Allow %q; want 405 and GET", resp.StatusCode, resp.Header.Get("Allow"))
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if e, r := c.counts(); e != 0 || r != 0 {
		t.Errorf("HEAD produced %d events and %d receipts, want none", e, r)
	}
}

// evidenceMaxBodyBytes is the request body limit of the evidence service
// (maxBodyBytes in package evidence, which does not export it).
const evidenceMaxBodyBytes = 1 << 20

// TestFullReceiptBatchFitsTheBodyLimit guards the batch size. It builds the
// largest batch the app can send: the longest client request ID and region,
// and full pages.
func TestFullReceiptBatchFitsTheBodyLimit(t *testing.T) {
	batch := make([]receiptJSON, min(defaultAppOptions().Emitter.BatchSize, maxReceiptBatch))
	for i := range batch {
		batch[i] = responseReceipt{
			RequestRef: strings.Repeat("r", 64), CredentialRef: "cred-17", IntegrationRef: "analytics-sync", RegionRef: "fly-abcdefgh",
			ObservedAt: appNow.Add(123456789), Outcome: outcomeSuccess, FirstRecord: 84000, RecordCount: MaxPageLimit,
		}.wire()
	}
	body, err := json.Marshal(map[string]any{"receipts": batch})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a full batch is %d bytes, %.0f%% of the limit", len(body), 100*float64(len(body))/evidenceMaxBodyBytes)
	if len(body) > evidenceMaxBodyBytes/2 {
		t.Errorf("a full batch is %d bytes, more than half of the %d-byte limit", len(body), evidenceMaxBodyBytes)
	}
}

func TestEmitterRetriesAndDropsRejectedBatches(t *testing.T) {
	opts := emitterOptions{QueueSize: 10, BatchSize: 10, FlushInterval: time.Hour, FlushTimeout: time.Second,
		Backoff: backoff{Base: time.Millisecond, Cap: time.Millisecond}}
	var attempts [][]string
	failures := []error{
		&statusError{Status: http.StatusServiceUnavailable},
		fmt.Errorf("post: connection refused"),
		nil,
		&statusError{Status: http.StatusUnprocessableEntity},
	}
	e := newEmitter("test", opts, func(ctx context.Context, batch []eventJSON) error {
		ids := make([]string, len(batch))
		for i, ev := range batch {
			ids[i] = ev.EventID
		}
		attempts = append(attempts, ids)
		return failures[len(attempts)-1]
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	e.Enqueue(eventJSON{EventID: "evt-1"})
	e.Enqueue(eventJSON{EventID: "evt-2"})
	e.flush(nil)
	if len(attempts) != 3 || e.Dropped() != 0 {
		t.Fatalf("after two retryable failures: %d attempts, dropped %d", len(attempts), e.Dropped())
	}
	// The detector drops a repeated event ID, so a retry must resend the same
	// IDs and nothing else.
	for i, ids := range attempts {
		if !slices.Equal(ids, []string{"evt-1", "evt-2"}) {
			t.Errorf("attempt %d sent %v, want [evt-1 evt-2]", i+1, ids)
		}
	}
	e.Enqueue(eventJSON{EventID: "evt-3"})
	e.flush(nil)
	if len(attempts) != 4 || e.Dropped() != 1 {
		t.Errorf("a 422 should drop the batch without a retry: %d attempts, dropped %d", len(attempts), e.Dropped())
	}
}

func TestEmitterReportsDropsDuringAnOutage(t *testing.T) {
	logs := &syncBuffer{}
	opts := emitterOptions{QueueSize: 1, BatchSize: 1, FlushInterval: time.Hour, FlushTimeout: 10 * time.Millisecond,
		Backoff: backoff{Base: time.Millisecond, Cap: 5 * time.Millisecond}}
	e := newEmitter("test", opts, func(ctx context.Context, batch []int) error {
		return &statusError{Status: http.StatusServiceUnavailable}
	}, slog.New(slog.NewTextHandler(logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// The first item goes into the retrying batch, the second fills the
	// queue and the rest are dropped.
	deadline := time.Now().Add(2 * time.Second)
	for e.Dropped() < 3 && time.Now().Before(deadline) {
		e.Enqueue(1)
		time.Sleep(time.Millisecond)
	}
	for !strings.Contains(logs.String(), "items dropped") {
		if time.Now().After(deadline) {
			t.Fatalf("no drop report while the service was down; logs:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// syncBuffer is a log sink that is safe for concurrent writes.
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
