package demo

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// fakeWaiter moves its clock instead of sleeping. A sleep that reaches
// stopAt cancels the run instead.
type fakeWaiter struct {
	*clock.Fake
	stopAt time.Time
	cancel context.CancelFunc
}

func (f *fakeWaiter) SleepUntil(ctx context.Context, t time.Time) error {
	if !f.stopAt.IsZero() && !t.Before(f.stopAt) {
		f.cancel()
		return context.Canceled
	}
	if t.After(f.Now()) {
		f.Set(t)
	}
	return ctx.Err()
}

func testSchedulerKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	return ed25519.NewKeyFromSeed(seed)
}

// jobReceipts stands in for the evidence service's scheduler route. It
// keeps only envelopes that verify with testSchedulerKey.
type jobReceipts struct {
	mu       sync.Mutex
	receipts []receipt.Receipt
}

func (j *jobReceipts) server(t *testing.T, token string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/scheduler/receipts" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("evidence stand-in: %s %s with the wrong token", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var env receipt.Envelope
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&env); err != nil {
			t.Errorf("evidence stand-in: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		rc, _, err := receipt.VerifyEnvelope(testSchedulerKey().Public().(ed25519.PublicKey), env)
		if err != nil {
			t.Errorf("evidence stand-in: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		j.mu.Lock()
		j.receipts = append(j.receipts, rc)
		j.mu.Unlock()
		w.Write([]byte(`{"status":"accepted"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (j *jobReceipts) byID() map[string]receipt.Receipt {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := map[string]receipt.Receipt{}
	for _, r := range j.receipts {
		out[r.JobID] = r
	}
	return out
}

func TestSyncSignsOneReceiptPerMinute(t *testing.T) {
	// The API stand-in maps each page to the X-Request-Id that asked for it.
	var mu sync.Mutex
	idByPage := map[int]string{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if r.Header.Get("Authorization") != "Bearer "+integrationToken || r.URL.Query().Get("limit") != "20" {
			t.Errorf("sync request has the wrong token or limit: %s", r.URL)
		}
		mu.Lock()
		idByPage[page] = r.Header.Get("X-Request-Id")
		mu.Unlock()
		w.Write([]byte(`{"records":[]}`))
	}))
	t.Cleanup(api.Close)
	stored := &jobReceipts{}
	ev := stored.server(t, "scheduler-token")

	cfg := SyncConfig{
		TargetURL:     api.URL,
		Token:         integrationToken,
		CredentialRef: "cred-17",
		DatasetScope:  "analytics.records",
		Evidence:      Endpoint{URL: ev.URL, Token: "scheduler-token"},
		SchedulerKey:  testSchedulerKey(),
	}
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Stop at the second request of the third minute, after the second
	// receipt went out.
	w := &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(2*time.Minute + 7500*time.Millisecond), cancel: cancel}
	j := newSyncJob(cfg, w, slog.New(slog.NewTextHandler(t.Output(), nil)))
	var ids []string
	var sentAt []time.Time
	j.newID = func() string {
		id := fmt.Sprintf("sync-test-%04d", len(ids)+1)
		ids = append(ids, id)
		sentAt = append(sentAt, w.Now())
		return id
	}

	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}

	if len(ids) != 25 {
		t.Fatalf("the job sent %d requests, want 25", len(ids))
	}
	// Requests go out at 2.5 s, 7.5 s, ... 57.5 s into each minute.
	for i, at := range sentAt {
		want := m0.Add(time.Duration(i/12)*time.Minute + 2500*time.Millisecond + time.Duration(i%12)*5*time.Second)
		if !at.Equal(want) {
			t.Errorf("request %d went out at %s, want %s", i, at.Format("15:04:05.000"), want.Format("15:04:05.000"))
		}
	}
	for page := 1; page <= 25; page++ {
		if idByPage[page] != ids[page-1] {
			t.Errorf("page %d carried X-Request-Id %q, want %q", page, idByPage[page], ids[page-1])
		}
	}

	got := stored.byID()
	want := []struct {
		jobID  string
		minute time.Time
		refs   []string
		signed time.Time
	}{
		{"sync-20261227T0340Z", m0, ids[0:12], m0.Add(time.Minute + syncReceiptDelay)},
		{"sync-20261227T0341Z", m0.Add(time.Minute), ids[12:24], m0.Add(2*time.Minute + syncReceiptDelay)},
		// The job signs the open minute when it stops.
		{"sync-20261227T0342Z", m0.Add(2 * time.Minute), ids[24:25], m0.Add(2*time.Minute + 2500*time.Millisecond)},
	}
	if len(got) != len(want) {
		t.Fatalf("evidence got %d receipts, want %d", len(got), len(want))
	}
	for _, wr := range want {
		r, ok := got[wr.jobID]
		if !ok {
			t.Errorf("no receipt %s", wr.jobID)
			continue
		}
		if r.JobKind != receipt.KindScheduledSync || r.ApprovedBy != "scheduler" || r.CredentialRef != "cred-17" ||
			r.DatasetScope != "analytics.records" || !r.WindowStart.Equal(wr.minute) || !r.WindowEnd.Equal(wr.minute.Add(time.Minute)) {
			t.Errorf("%s: receipt = %+v", wr.jobID, r)
		}
		if !slices.Equal(r.RequestRefs, wr.refs) {
			t.Errorf("%s: request_refs = %v, want %v", wr.jobID, r.RequestRefs, wr.refs)
		}
		if !r.SignedAt.Equal(wr.signed) || !r.CoverageThrough.Equal(wr.signed) {
			t.Errorf("%s: signed_at %v, coverage_through %v, want both %v", wr.jobID, r.SignedAt, r.CoverageThrough, wr.signed)
		}
	}
}

func TestSyncPagesWrapAround(t *testing.T) {
	j := newSyncJob(SyncConfig{}, nil, nil)
	j.page = PageCount(syncPageLimit)
	if a, b := j.nextPage(), j.nextPage(); a != 4215 || b != 1 {
		t.Errorf("pages after the last = %d, %d; want 4215, 1", a, b)
	}
}

// listWaiter records each time that the job waits for.
type listWaiter struct {
	*fakeWaiter
	until []time.Time
}

func (r *listWaiter) SleepUntil(ctx context.Context, t time.Time) error {
	r.until = append(r.until, t)
	return r.fakeWaiter.SleepUntil(ctx, t)
}

// sentRequest is one request of the job, as its transport saw it.
type sentRequest struct {
	route     string
	token     string
	requestID string
}

// spyTransport records each request of the job and sends it on.
type spyTransport struct {
	mu   sync.Mutex
	sent []sentRequest
}

func (r *spyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.sent = append(r.sent, sentRequest{route: req.Method + " " + req.URL.Path,
		token: strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "), requestID: req.Header.Get("X-Request-Id")})
	r.mu.Unlock()
	return http.DefaultTransport.RoundTrip(req)
}

func (r *spyTransport) requests(route string) []sentRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sentRequest
	for _, s := range r.sent {
		if s.route == route {
			out = append(out, s)
		}
	}
	return out
}

// syncWaits returns the times that the job waits for in its first minutes
// from m0 on: each later minute first waits for the receipt of the minute
// before. With book, each minute waits for 30 s between its sixth and
// seventh read.
func syncWaits(m0 time.Time, minutes int, book bool) []time.Time {
	var out []time.Time
	for m := range minutes {
		start := m0.Add(time.Duration(m) * time.Minute)
		if m > 0 {
			out = append(out, start.Add(2*time.Second))
		}
		for i := range 12 {
			if book && i == 6 {
				out = append(out, start.Add(30*time.Second))
			}
			out = append(out, start.Add(2500*time.Millisecond+time.Duration(i)*5*time.Second))
		}
	}
	return out
}

func clockTimes(ts []time.Time) string {
	var b strings.Builder
	for _, t := range ts {
		b.WriteString(" " + t.Format("15:04:05.0"))
	}
	return b.String()
}

// jsonLines returns the JSON log lines whose msg is msg.
func jsonLines(t *testing.T, logs, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(logs) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// With a booking token, the job books once a minute as the booking app:
// at 30 s, between its sixth and seventh read, with the booking credential
// and no request ID of its own, so the app assigns one. After a revoke of
// the sync job's key, its reads get 401 and the bookings still succeed.
func TestSyncBooksOnceAMinute(t *testing.T) {
	var appLogs syncBuffer
	_, base, admin, _ := twoKeyApp(t, &appLogs)
	if status, ans := adminCall(t, admin, actionsig.PathRevoke, signedBody(t, wakeKey, revokeAction(approvalA))); status != http.StatusOK {
		t.Fatalf("revoke = %d %+v", status, ans)
	}

	cfg := SyncConfig{TargetURL: base, TokenEnv: "TEST_INTEGRATION_TOKEN", Token: integrationToken, CredentialRef: "cred-17",
		DatasetScope: "analytics.records", BookingTokenEnv: "TEST_OTHER", BookingToken: otherToken}
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Stop when the job waits for the receipt time of the third minute.
	w := &listWaiter{fakeWaiter: &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(3 * time.Minute), cancel: cancel}}
	var jobLogs syncBuffer
	j := newSyncJob(cfg, w, slog.New(slog.NewJSONHandler(&jobLogs, nil)))
	sent := &spyTransport{}
	j.client = &http.Client{Transport: sent, Timeout: 5 * time.Second}

	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}

	want := append(syncWaits(m0, 3, true), m0.Add(3*time.Minute+2*time.Second))
	if !slices.EqualFunc(w.until, want, time.Time.Equal) {
		t.Errorf("the job waited for%s\nwant%s", clockTimes(w.until), clockTimes(want))
	}
	bookings, reads := sent.requests("POST /v1/bookings"), sent.requests("GET /v1/records")
	if len(bookings) != 3 || len(reads) != 36 {
		t.Fatalf("the job sent %d bookings and %d reads, want 3 and 36", len(bookings), len(reads))
	}
	for i, b := range bookings {
		if b.token != otherToken || b.requestID != "" {
			t.Errorf("booking %d did not carry the booking token alone (request ID %q)", i+1, b.requestID)
		}
	}
	for i, r := range reads {
		if r.token != integrationToken {
			t.Errorf("read %d did not carry the sync job's token", i+1)
		}
	}

	var booked, refused int
	for _, l := range jsonLines(t, appLogs.String(), "request.completed") {
		ref, _ := l["request_ref"].(string)
		switch {
		case l["route"] == "/v1/bookings" && l["credential_ref"] == "cred-23" && l["status"] == float64(http.StatusOK) && requestIDPattern.MatchString(ref):
			booked++
		case l["route"] == "/v1/records" && l["credential_ref"] == "cred-17" && l["status"] == float64(http.StatusUnauthorized):
			refused++
		default:
			t.Errorf("the app logged an unexpected request: %v", l)
		}
	}
	if booked != 3 || refused != 36 {
		t.Errorf("the app logged %d bookings and %d refused reads, want 3 and 36", booked, refused)
	}
	logged := jsonLines(t, jobLogs.String(), "booking")
	for _, l := range logged {
		if id, _ := l["request_id"].(string); l["status"] != float64(http.StatusOK) || !requestIDPattern.MatchString(id) {
			t.Errorf("booking log line = %v", l)
		}
	}
	if len(logged) != 3 {
		t.Errorf("the job logged %d bookings, want 3", len(logged))
	}
	if text := jobLogs.String(); strings.Contains(text, otherToken) || strings.Contains(text, integrationToken) ||
		strings.Contains(text, "sends no bookings") {
		t.Errorf("job log:\n%s", text)
	}
}

// Without a booking token, the job sends no booking, keeps the schedule of
// its reads, and says so once.
func TestSyncWithoutABookingToken(t *testing.T) {
	for _, tt := range []struct {
		name, env, level, reason string
	}{
		{"no booking_token_env", "", "INFO", "booking_token_env is not set"},
		{"empty variable", "NIGHTWATCH_DEMO_BOOKING_TOKEN", "WARN", "environment variable NIGHTWATCH_DEMO_BOOKING_TOKEN is unset or empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/records" {
					t.Errorf("the job sent %s %s", r.Method, r.URL.Path)
				}
				w.Write([]byte(`{"records":[]}`))
			}))
			t.Cleanup(api.Close)
			cfg := SyncConfig{TargetURL: api.URL, Token: integrationToken, CredentialRef: "cred-17", DatasetScope: "analytics.records",
				BookingTokenEnv: tt.env}
			m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w := &listWaiter{fakeWaiter: &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(2 * time.Minute), cancel: cancel}}
			var logs syncBuffer
			j := newSyncJob(cfg, w, slog.New(slog.NewJSONHandler(&logs, nil)))

			if err := j.run(ctx); err != nil {
				t.Fatal(err)
			}

			want := append(syncWaits(m0, 2, false), m0.Add(2*time.Minute+2*time.Second))
			if !slices.EqualFunc(w.until, want, time.Time.Equal) {
				t.Errorf("the job waited for%s\nwant%s", clockTimes(w.until), clockTimes(want))
			}
			lines := jsonLines(t, logs.String(), "sync job sends no bookings")
			if len(lines) != 1 || lines[0]["level"] != tt.level || lines[0]["reason"] != tt.reason {
				t.Errorf("lines about bookings = %v, want one %s line: %s", lines, tt.level, tt.reason)
			}
		})
	}
}
