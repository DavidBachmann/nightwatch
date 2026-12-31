package detector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	auditToken    = "audit-token"
	deployToken   = "deploy-token"
	spritesToken  = "sprites-token"
	evidenceToken = "evidence-token"
	operatorToken = "operator-token-for-tests"
)

// grantKey is the HMAC key that the detector and the evidence stand-in share.
var grantKey = bytes.Repeat([]byte("k"), 32)

var (
	ctx = context.Background()
	// The demo minute: 03:41 to 03:42 UTC. It is complete at 03:42:10.
	minute   = time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	complete = minute.Add(70 * time.Second)
	cred     = detect.CredentialKey{Service: "analytics", Environment: "demo", IntegrationRef: "analytics-sync", CredentialRef: "cred-17"}
)

// notifierStub is the notifier Sprite. respond answers the nth page,
// counting from 1. exportRespond answers the nth export; without it, Resend
// accepts every export.
type notifierStub struct {
	mu            sync.Mutex
	keys          []string
	messages      []notify.Message
	exportKeys    []string
	exports       []map[string]string
	exportRefs    []*notify.ArchiveRef
	checks        []notify.Approval
	checkDown     bool
	respond       func(call int, w http.ResponseWriter, r *http.Request)
	exportRespond func(call int, w http.ResponseWriter, r *http.Request)
	// archive takes the requests to the archive route.
	archive http.Handler
}

func (n *notifierStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/recipients/check" {
		// The stub's recipients never change, so every approval of its
		// version is current.
		var a notify.Approval
		json.NewDecoder(r.Body).Decode(&a)
		n.mu.Lock()
		n.checks = append(n.checks, a)
		down := n.checkDown
		n.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if a.RecipientVersion != stubVersion {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprintf(w, `{"status": "rejected", "provider": %q, "error_code": "recipients_changed"}`, a.Route)
			return
		}
		fmt.Fprintf(w, `{"status": "current", "route": %q, "recipient_version": %q}`, a.Route, a.RecipientVersion)
		return
	}
	if r.URL.Path == "/v1/archive" {
		n.archive.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/v1/export" {
		body, _ := io.ReadAll(r.Body)
		var e map[string]string
		json.Unmarshal(body, &e)
		var ref struct{ Archive *notify.ArchiveRef }
		json.Unmarshal(body, &ref)
		n.mu.Lock()
		n.exportRefs = append(n.exportRefs, ref.Archive)
		n.exportKeys = append(n.exportKeys, r.Header.Get("Idempotency-Key"))
		n.exports = append(n.exports, e)
		call, respond := len(n.exports), n.exportRespond
		n.mu.Unlock()
		if respond != nil {
			respond(call, w, r)
			return
		}
		acceptExport(w)
		return
	}
	var m notify.Message
	json.NewDecoder(r.Body).Decode(&m)
	n.mu.Lock()
	n.keys = append(n.keys, r.Header.Get("Idempotency-Key"))
	n.messages = append(n.messages, m)
	call := len(n.keys)
	n.mu.Unlock()
	n.respond(call, w, r)
}

func (n *notifierStub) calls() ([]string, []notify.Message) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.keys), slices.Clone(n.messages)
}

func (n *notifierStub) exported() ([]string, []map[string]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.exportKeys), slices.Clone(n.exports)
}

func (n *notifierStub) setExportRespond(f func(int, http.ResponseWriter, *http.Request)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.exportRespond = f
}

// stubVersion is the recipient version that the notifier stub reports.
const stubVersion = "5eed5eed5eed5eed5eed5eed5eed5eed"

func accept(w http.ResponseWriter) {
	w.Write([]byte(`{"status": "accepted", "provider": "slack", "provider_ref": "1766806920.000100", "route": "slack", ` +
		`"recipient_version": "` + stubVersion + `"}`))
}

func acceptExport(w http.ResponseWriter) {
	w.Write([]byte(`{"status": "accepted", "provider": "resend", "provider_ref": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"}`))
}

func alwaysAccept(_ int, w http.ResponseWriter, _ *http.Request) { accept(w) }

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type harness struct {
	t            *testing.T
	clock        *clock.Fake
	store        *cases.Store
	dbPath       string
	cfg          config.Config
	w            *Detector
	api          *httptest.Server
	operator     *httptest.Server
	notifier     *notifierStub
	evidence     *evidenceStub
	investigator *investigatorStub
	logs         *syncBuffer
}

func testConfig(notifierURL string) config.Config {
	return config.Config{
		ListenAddr:       "127.0.0.1:0",
		CaseIDStart:      42,
		Lateness:         config.Duration(10 * time.Second),
		EvaluateInterval: config.Duration(10 * time.Millisecond),
		DeliverInterval:  config.Duration(10 * time.Millisecond),
		DispatchInterval: config.Duration(10 * time.Millisecond),
		Sources: []config.Source{
			{Name: "access-audit", Token: auditToken, Kinds: []string{"read.completed", "heartbeat"}},
			{Name: "deploy-log", Token: deployToken, Kinds: []string{"heartbeat"}},
		},
		Baselines: []config.Baseline{{
			Service: cred.Service, Environment: cred.Environment, IntegrationRef: cred.IntegrationRef,
			CredentialRef: cred.CredentialRef, ExpectedPerMinute: 12, ExpectedRegions: []string{"region-1"},
		}},
		Notifier: config.Notifier{
			URL:          notifierURL,
			Token:        spritesToken,
			Destination:  "primary",
			CaseLinkBase: "https://nightwatch.example/cases",
			Timeout:      config.Duration(2 * time.Second),
			RetryBase:    config.Duration(2 * time.Second),
			RetryCap:     config.Duration(60 * time.Second),
			MaxAttempts:  3,
			// The validated defaults: a critical page waits for triage.
			TriageDeadline: config.DefaultTriageDeadline,
			TriageMode:     config.TriageModeAgent,
		},
		Investigator: config.Investigator{URL: "http://127.0.0.1:1", Token: spritesToken, Deadline: config.Duration(300 * time.Second)},
		Evidence:     config.Evidence{URL: "http://127.0.0.1:1", Token: evidenceToken},
		Grant:        config.Grant{Key: grantKey},
		Operator:     config.Operator{ListenAddr: "127.0.0.1:0", Token: operatorToken},
		WakeSigning: config.WakeSigning{
			KeyID:      "detector-1",
			PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
		},
	}
}

func newHarness(t *testing.T, respond func(int, http.ResponseWriter, *http.Request), adjust ...func(*config.Config)) *harness {
	t.Helper()
	stub := &notifierStub{respond: respond}
	notifierSrv := httptest.NewServer(stub)
	t.Cleanup(notifierSrv.Close)
	ev := newEvidenceStub(t)
	inv := newInvestigatorStub(t)

	cfg := testConfig(notifierSrv.URL)
	cfg.Evidence.URL, cfg.Investigator.URL = ev.srv.URL, inv.srv.URL
	for _, f := range adjust {
		f(&cfg)
	}

	dbPath := filepath.Join(t.TempDir(), "nightwatch.db")
	store, err := cases.Open(ctx, dbPath, cases.Options{
		CaseIDStart:    int64(cfg.CaseIDStart),
		Destination:    cfg.Notifier.Destination,
		CaseLinkBase:   cfg.Notifier.CaseLinkBase,
		TriageDeadline: time.Duration(cfg.Notifier.TriageDeadline),
		RulesOnly:      cfg.Notifier.TriageMode == config.TriageModeRulesOnly,
		Lateness:       time.Duration(cfg.Lateness),
		Archive:        cfg.Notifier.Archive,
		WeeklyReport:   cfg.Notifier.WeeklyReport,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	clk := clock.NewFake(minute.Add(-30 * time.Second))
	notifier, err := newNotifierClient(cfg, clk)
	if err != nil {
		t.Fatal(err)
	}
	invClient, err := newInvestigator(cfg, clk)
	if err != nil {
		t.Fatal(err)
	}
	evClient, err := newEvidence(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(io.MultiWriter(t.Output(), logs), nil))
	w := New(cfg, Deps{Store: store, Notifier: notifier, Investigator: invClient, Evidence: evClient, Clock: clk, Log: log})
	inv.setVerifier(newInvestigatorVerifier(t, cfg, clk))
	api := httptest.NewServer(w.Handler())
	t.Cleanup(api.Close)
	op := httptest.NewServer(w.OperatorHandler())
	t.Cleanup(op.Close)
	// Jobs that tests start must finish before the servers close.
	t.Cleanup(w.running.Wait)

	return &harness{t: t, clock: clk, store: store, dbPath: dbPath, cfg: cfg, w: w, api: api, operator: op,
		notifier: stub, evidence: ev, investigator: inv, logs: logs}
}

func readEvent(id string, at time.Time, region string) map[string]any {
	return map[string]any{
		"schema":          1,
		"source":          "access-audit",
		"event_id":        id,
		"observed_at":     at.Format(time.RFC3339Nano),
		"service":         cred.Service,
		"environment":     cred.Environment,
		"kind":            "read.completed",
		"integration_ref": cred.IntegrationRef,
		"credential_ref":  cred.CredentialRef,
		"request_ref":     "req-" + id,
		"region_ref":      region,
		"outcome":         "success",
	}
}

// readEvents returns n successful reads spread over the minute that starts at
// start, cycling through regions.
func readEvents(prefix string, n int, start time.Time, regions ...string) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		at := start.Add(time.Duration(i) * time.Minute / time.Duration(n))
		out[i] = readEvent(fmt.Sprintf("%s-%d", prefix, i), at, regions[i%len(regions)])
	}
	return out
}

func (h *harness) postBody(token string, body []byte) (int, string) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.api.URL+"/v1/events", bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (h *harness) post(token string, events ...map[string]any) (int, string) {
	h.t.Helper()
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		h.t.Fatal(err)
	}
	return h.postBody(token, body)
}

func (h *harness) mustPost(events ...map[string]any) {
	h.t.Helper()
	if status, body := h.post(auditToken, events...); status != http.StatusAccepted {
		h.t.Fatalf("POST /v1/events = %d %s, want 202", status, body)
	}
}

func (h *harness) incidents() []cases.Incident {
	h.t.Helper()
	incs, err := h.store.Incidents(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return incs
}

func (h *harness) deliveries() []cases.Delivery {
	h.t.Helper()
	ds, err := h.store.Deliveries(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return ds
}

func (h *harness) reads(start time.Time) int {
	h.t.Helper()
	w, ok, err := h.store.Window(ctx, cred, start)
	if err != nil {
		h.t.Fatal(err)
	}
	if !ok {
		return 0
	}
	return w.Reads
}

func (h *harness) health() map[string]any {
	h.t.Helper()
	resp, err := http.Get(h.api.URL + "/healthz")
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET /healthz = %d, want 200", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		h.t.Fatal(err)
	}
	return body
}

func TestIntakeAuth(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	deployRead := readEvent("d-1", minute, "region-1")
	deployRead["source"] = "deploy-log"

	tests := []struct {
		name   string
		token  string
		event  map[string]any
		status int
	}{
		{"missing token", "", readEvent("a-1", minute, "region-1"), http.StatusUnauthorized},
		{"wrong token", "not-a-token", readEvent("a-2", minute, "region-1"), http.StatusUnauthorized},
		{"payload names another source", auditToken, deployRead, http.StatusForbidden},
		{"kind the source may not send", deployToken, deployRead, http.StatusForbidden},
		{"allowed", auditToken, readEvent("a-3", minute, "region-1"), http.StatusAccepted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if status, body := h.post(tt.token, tt.event); status != tt.status {
				t.Errorf("status = %d %s, want %d", status, body, tt.status)
			}
		})
	}
	if got := h.reads(minute); got != 1 {
		t.Errorf("window reads = %d, want only the allowed event", got)
	}
}

func TestIntakeValidation(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	event := func(edit func(map[string]any)) []byte {
		e := readEvent("v-1", minute, "region-1")
		edit(e)
		b, _ := json.Marshal(map[string]any{"events": []any{e}})
		return b
	}

	tests := []struct {
		name   string
		body   []byte
		status int
	}{
		{"unknown field", event(func(e map[string]any) { e["request_body"] = "secret" }), http.StatusUnprocessableEntity},
		{"unknown schema", event(func(e map[string]any) { e["schema"] = 2 }), http.StatusUnprocessableEntity},
		{"missing field", event(func(e map[string]any) { delete(e, "credential_ref") }), http.StatusUnprocessableEntity},
		{"bad timestamp", event(func(e map[string]any) { e["observed_at"] = "yesterday" }), http.StatusUnprocessableEntity},
		{"oversized body", append([]byte(`{"events": [`), bytes.Repeat([]byte(" "), 1<<20)...), http.StatusRequestEntityTooLarge},
		{"malformed JSON", []byte(`{"events": [`), http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if status, body := h.postBody(auditToken, tt.body); status != tt.status {
				t.Errorf("status = %d %s, want %d", status, body, tt.status)
			}
		})
	}
	if got := h.reads(minute); got != 0 {
		t.Errorf("window reads = %d, want no stored events", got)
	}
}

// TestDemoSurge replays the demo spike with duplicate, reordered and late
// events. It must open one incident and send one initial page.
func TestDemoSurge(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	spike := readEvents("spike", 847, minute, "region-1", "region-2", "region-3")

	// Later events arrive first, and the second batch repeats 100 of them.
	reordered := slices.Clone(spike[400:])
	slices.Reverse(reordered)
	h.clock.Set(minute.Add(55 * time.Second))
	h.mustPost(reordered...)
	h.clock.Set(minute.Add(62 * time.Second))
	h.mustPost(append(slices.Clone(spike[:400]), spike[500:600]...)...)
	// The next minute is normal.
	h.mustPost(readEvents("normal", 12, minute.Add(time.Minute), "region-1")...)

	h.clock.Set(complete.Add(-time.Millisecond))
	h.w.evaluateWindows(ctx)
	if incs := h.incidents(); len(incs) != 0 {
		t.Fatalf("incidents before the window is complete = %+v", incs)
	}

	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	incs := h.incidents()
	if len(incs) != 1 {
		t.Fatalf("incidents = %+v, want one", incs)
	}
	if inc := incs[0]; inc.CaseID() != "NW-42" || inc.Severity != detect.Critical ||
		inc.State != cases.StateInvestigating || inc.Fingerprint.Signal != detect.ReadSurge {
		t.Errorf("incident = %+v, want NW-42 critical investigating read surge", inc)
	}
	jobs, err := h.store.PendingJobs(ctx, 10)
	if err != nil || len(jobs) != 1 || jobs[0].Step != cases.StepInvestigate {
		t.Errorf("jobs = %+v, %v; want one investigate job", jobs, err)
	}

	h.w.deliverDue(ctx)
	if keys, _ := h.notifier.calls(); len(keys) != 0 {
		t.Fatalf("notifier calls = %v, want the first page held for triage", keys)
	}
	h.passTriageDeadline()
	h.w.deliverDue(ctx)
	keys, msgs := h.notifier.calls()
	if len(keys) != 1 || keys[0] != h.deliveries()[0].Key() || !strings.HasSuffix(keys[0], "/NW-42/1/primary") {
		t.Fatalf("notifier calls = %v, want one with key <installation>/NW-42/1/primary", keys)
	}
	wantMsg := notify.Message{
		DeliveryID: 1,
		CaseID:     "NW-42",
		UpdateNo:   1,
		Severity:   "critical",
		Symptom:    "analytics: 847 successful reads with one key in one minute. Usually 12. An investigation runs.",
		ObservedAt: minute.Add(time.Minute),
		CaseLink:   "https://nightwatch.example/cases/NW-42",
	}
	if !reflect.DeepEqual(msgs[0], wantMsg) {
		t.Errorf("message = %+v\nwant %+v", msgs[0], wantMsg)
	}
	if d := h.deliveries()[0]; d.Status != cases.DeliveryAccepted || d.Provider != "slack" || d.ProviderRef != "1766806920.000100" {
		t.Errorf("delivery = %+v, want accepted by slack", d)
	}

	// Late events amend the window. They update the incident and page no one.
	h.clock.Set(complete.Add(20 * time.Second))
	h.mustPost(append(readEvents("late", 10, minute, "region-4"), spike[0])...)
	h.w.evaluateWindows(ctx)
	h.w.deliverDue(ctx)

	if got := h.reads(minute); got != 857 {
		t.Errorf("spike window reads = %d, want 857", got)
	}
	if got := h.reads(minute.Add(time.Minute)); got != 12 {
		t.Errorf("normal window reads = %d, want 12", got)
	}
	if incs := h.incidents(); len(incs) != 1 || incs[0].Version != 2 {
		t.Errorf("incidents = %+v, want NW-42 updated once", incs)
	}
	if n := len(h.deliveries()); n != 1 {
		t.Errorf("deliveries = %d, want one initial page", n)
	}
	if keys, _ := h.notifier.calls(); len(keys) != 1 {
		t.Errorf("notifier calls = %d, want 1", len(keys))
	}
}

func TestLateEventCrossingThresholdFiresOnce(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.clock.Set(minute.Add(59 * time.Second))
	h.mustPost(readEvents("r", 499, minute, "region-1")...)

	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	if incs := h.incidents(); len(incs) != 0 {
		t.Fatalf("499 reads opened %+v", incs)
	}

	for i, at := range []time.Duration{30 * time.Second, 40 * time.Second} {
		h.clock.Set(complete.Add(at))
		h.mustPost(readEvent(fmt.Sprintf("late-%d", i), minute.Add(59*time.Second), "region-1"))
		h.w.evaluateWindows(ctx)
		h.w.deliverDue(ctx)
	}
	h.clock.Advance(time.Duration(h.cfg.Notifier.TriageDeadline))
	h.w.deliverDue(ctx)

	if incs := h.incidents(); len(incs) != 1 || incs[0].Severity != detect.Critical {
		t.Errorf("incidents = %+v, want one critical incident", incs)
	}
	if keys, _ := h.notifier.calls(); len(keys) != 1 {
		t.Errorf("notifier calls = %v, want one page", keys)
	}
}

func TestNewRegionWithoutSurge(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustPost(readEvents("r", 20, minute, "region-1", "region-2")...)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	h.w.deliverDue(ctx)

	incs := h.incidents()
	if len(incs) != 1 || incs[0].Severity != detect.Moderate || incs[0].State != cases.StateTriaging ||
		incs[0].Fingerprint.Signal != detect.UnusualActivity {
		t.Fatalf("incidents = %+v, want one moderate triaging incident", incs)
	}
	jobs, _ := h.store.PendingJobs(ctx, 10)
	if len(jobs) != 1 || jobs[0].Step != cases.StepTriage {
		t.Errorf("jobs = %+v, want one triage job", jobs)
	}
	if n := len(h.deliveries()); n != 0 {
		t.Errorf("deliveries = %d, want no page", n)
	}
	if keys, _ := h.notifier.calls(); len(keys) != 0 {
		t.Errorf("notifier calls = %v, want none", keys)
	}
}

// queueSurgePage makes the demo surge and queues its page.
func (h *harness) queueSurgePage() {
	h.t.Helper()
	h.mustPost(readEvents("spike", 600, minute, "region-1")...)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	if n := len(h.deliveries()); n != 1 {
		h.t.Fatalf("deliveries = %d, want 1", n)
	}
	h.passTriageDeadline()
}

// passTriageDeadline moves the clock to the triage deadline of a case that
// opened at complete, so the outbox releases its first page.
func (h *harness) passTriageDeadline() {
	h.clock.Set(complete.Add(time.Duration(h.cfg.Notifier.TriageDeadline)))
}

func TestDeliveryRetriesWithSameKey(t *testing.T) {
	h := newHarness(t, func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		accept(w)
	})
	h.queueSurgePage()

	h.w.deliverDue(ctx)
	d := h.deliveries()[0]
	if d.Status != cases.DeliveryPending || d.Attempts != 1 || !strings.Contains(d.LastError, "status 500") {
		t.Fatalf("after a 500: %+v, want pending with the error recorded", d)
	}
	// Equal jitter puts the first retry between 1s and 2s after the failure.
	if wait := d.NextTry.Sub(h.clock.Now()); wait < time.Second || wait >= 2*time.Second {
		t.Errorf("retry in %v, want between 1s and 2s", wait)
	}

	h.w.deliverDue(ctx)
	if keys, _ := h.notifier.calls(); len(keys) != 1 {
		t.Fatalf("notifier called %d times before the retry was due", len(keys))
	}

	h.clock.Advance(2 * time.Second)
	h.w.deliverDue(ctx)
	keys, msgs := h.notifier.calls()
	if len(keys) != 2 || keys[0] != keys[1] || keys[0] != h.deliveries()[0].Key() {
		t.Errorf("Idempotency-Keys = %v, want the same key twice", keys)
	}
	if len(msgs) == 2 && !reflect.DeepEqual(msgs[0], msgs[1]) {
		t.Errorf("retry sent a different message:\n%+v\n%+v", msgs[0], msgs[1])
	}
	if d := h.deliveries()[0]; d.Status != cases.DeliveryAccepted || d.Attempts != 2 {
		t.Errorf("delivery = %+v, want accepted on attempt 2", d)
	}
}

func TestDeliveryTimeoutIsRetried(t *testing.T) {
	h := newHarness(t, func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			// Wait past the client timeout. The server sees the client hang
			// up once the body is read.
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		accept(w)
	}, func(c *config.Config) { c.Notifier.Timeout = config.Duration(100 * time.Millisecond) })
	h.queueSurgePage()

	h.w.deliverDue(ctx)
	if d := h.deliveries()[0]; d.Status != cases.DeliveryPending || !strings.Contains(d.LastError, "Client.Timeout") {
		t.Fatalf("after a timeout: %+v, want pending as uncertain", d)
	}
	h.clock.Advance(2 * time.Second)
	h.w.deliverDue(ctx)

	keys, _ := h.notifier.calls()
	if len(keys) != 2 || keys[0] != keys[1] {
		t.Errorf("Idempotency-Keys = %v, want the same key twice", keys)
	}
	if d := h.deliveries()[0]; d.Status != cases.DeliveryAccepted {
		t.Errorf("delivery = %+v, want accepted after the retry", d)
	}
}

func TestDeliveryFailsAfterMaxAttempts(t *testing.T) {
	h := newHarness(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	h.queueSurgePage()

	for range 5 {
		h.w.deliverDue(ctx)
		h.clock.Advance(time.Minute)
	}
	if keys, _ := h.notifier.calls(); len(keys) != 3 {
		t.Errorf("notifier calls = %d, want max_attempts = 3", len(keys))
	}
	if d := h.deliveries()[0]; d.Status != cases.DeliveryFailed || d.Attempts != 3 {
		t.Errorf("delivery = %+v, want failed after 3 attempts", d)
	}
	body := h.health()
	if body["failed_deliveries"] != float64(1) || body["oldest_failed_delivery_at"] != "2026-12-27T03:42:10Z" ||
		body["oldest_pending_delivery_age_seconds"] != nil {
		t.Errorf("healthz = %v, want one failed delivery queued at 03:42:10", body)
	}
	if !strings.Contains(h.logs.String(), "page failed") {
		t.Error("a failed page was not logged")
	}
}

func TestShutdownDuringLastAttemptKeepsPagePending(t *testing.T) {
	received := make(chan struct{}, 1)
	h := newHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		received <- struct{}{}
		<-r.Context().Done()
	}, func(c *config.Config) {
		c.Notifier.MaxAttempts = 1
		c.Notifier.Timeout = config.Duration(time.Minute)
	})
	h.queueSurgePage()

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.deliverDue(runCtx)
		close(done)
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the notifier was never called")
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deliverDue did not return after shutdown")
	}

	d := h.deliveries()[0]
	if d.Status != cases.DeliveryPending || d.Attempts != 0 || !d.NextTry.Equal(h.clock.Now()) {
		t.Errorf("delivery = %+v, want pending, attempt not counted, due at once", d)
	}
	if !strings.Contains(h.logs.String(), "interrupted by shutdown") {
		t.Error("the interrupted attempt was not logged")
	}
}

func TestCredentialWithoutBaseline(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	unmonitored := func(prefix string, n int, start time.Time) []map[string]any {
		events := readEvents(prefix, n, start, "region-5")
		for _, e := range events {
			e["credential_ref"] = "cred-99"
		}
		return events
	}
	h.mustPost(unmonitored("a", 20, minute)...)
	h.mustPost(unmonitored("b", 20, minute.Add(time.Minute))...)
	h.clock.Set(complete.Add(time.Minute))
	h.w.evaluateWindows(ctx)

	if incs := h.incidents(); len(incs) != 0 {
		t.Errorf("incidents = %+v, want none: nothing is unusual without a baseline", incs)
	}
	if got := h.health()["coverage_warnings"]; got != float64(1) {
		t.Errorf("coverage_warnings = %v, want 1", got)
	}

	// The absolute surge rule still applies.
	h.mustPost(unmonitored("c", 500, minute.Add(2*time.Minute))...)
	h.clock.Set(complete.Add(2 * time.Minute))
	h.w.evaluateWindows(ctx)
	incs := h.incidents()
	if len(incs) != 1 || incs[0].Severity != detect.Critical || incs[0].Fingerprint.Key.CredentialRef != "cred-99" {
		t.Errorf("incidents = %+v, want one critical incident for cred-99", incs)
	}
	if n := strings.Count(h.logs.String(), "coverage warning"); n != 1 {
		t.Errorf("coverage warning logged %d times, want once per credential", n)
	}
}

// TestRejectedRequestsNeverLogPayload sends a marker in every part of a
// request that a client controls and checks that no log line repeats it.
func TestRejectedRequestsNeverLogPayload(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	const marker = "nw-payload-marker"
	body := func(edit func(map[string]any)) []byte {
		e := readEvent("p-1", minute, "region-1")
		if edit != nil {
			edit(e)
		}
		b, _ := json.Marshal(map[string]any{"events": []any{e}})
		return b
	}
	repeated := strings.Replace(string(body(nil)), `"kind":"read.completed"`, `"kind":"read.completed","kind":"`+marker+`"`, 1)

	tests := []struct {
		name   string
		token  string
		body   []byte
		status int
	}{
		{"long unknown field", auditToken, body(func(e map[string]any) { e[marker+strings.Repeat("k", 100_000)] = 1 }), 422},
		{"unknown kind", auditToken, body(func(e map[string]any) { e["kind"] = marker }), 422},
		{"wrong type", auditToken, body(func(e map[string]any) { e["schema"] = marker }), 422},
		{"oversized value", auditToken, body(func(e map[string]any) { e["region_ref"] = marker + strings.Repeat("r", 300) }), 422},
		{"payload names another source", auditToken, body(func(e map[string]any) { e["source"] = marker }), 403},
		{"repeated key", auditToken, []byte(repeated), 422},
		{"malformed JSON", auditToken, []byte(`{"events": [{"` + marker), 400},
		{"marker as token", marker, body(nil), 401},
		{"accepted event", auditToken, body(func(e map[string]any) { e["region_ref"] = marker }), 202},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, resp := h.postBody(tt.token, tt.body)
			if status != tt.status {
				t.Errorf("status = %d %.200s, want %d", status, resp, tt.status)
			}
			if len(resp) > 300 {
				t.Errorf("response is %d bytes long", len(resp))
			}
		})
	}
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)

	logs := h.logs.String()
	if strings.Contains(logs, marker) {
		t.Errorf("logs contain the payload marker:\n%.2000s", logs)
	}
	for _, line := range strings.Split(logs, "\n") {
		if len(line) > 1000 {
			t.Errorf("log line is %d bytes long: %.200s", len(line), line)
		}
	}
	if !strings.Contains(logs, "code=unknown_field") || !strings.Contains(logs, "code=source_mismatch") {
		t.Errorf("rejections are not logged with their codes:\n%.2000s", logs)
	}
}

func TestServe(t *testing.T) {
	notifierSrv := httptest.NewServer(&notifierStub{respond: alwaysAccept})
	defer notifierSrv.Close()
	cfg := testConfig(notifierSrv.URL)
	cfg.DatabasePath = filepath.Join(t.TempDir(), "nightwatch.db")
	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(t.Output(), logs), nil))

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- Serve(runCtx, cfg, log, "") }()

	var addr string
	deadline := time.Now().Add(5 * time.Second)
	for addr == "" {
		if time.Now().After(deadline) {
			t.Fatalf("Serve did not log its address:\n%s", logs.String())
		}
		for _, line := range strings.Split(logs.String(), "\n") {
			var entry struct{ Msg, Addr string }
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "detector started" {
				addr = entry.Addr
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.HasSuffix(addr, ":0") {
		t.Fatalf("Serve logged %s, want the bound port", addr)
	}

	event := readEvent("s-1", clock.System{}.Now(), "region-1")
	b, _ := json.Marshal(map[string]any{"events": []any{event}})
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/events", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+auditToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /v1/events = %d, want 202", resp.StatusCode)
	}

	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Serve did not return after shutdown")
	}
	if !strings.Contains(logs.String(), "detector stopped") {
		t.Error("Serve did not log its shutdown")
	}
	if _, err := http.Get("http://" + addr + "/healthz"); err == nil {
		t.Error("the listener still answers after shutdown")
	}

	store, err := cases.Open(ctx, cfg.DatabasePath, cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://x"})
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer store.Close()
	if h, err := store.Health(ctx); err != nil || h.LastEventAt.IsZero() {
		t.Errorf("health after restart = %+v, %v; want the stored event", h, err)
	}
}

func TestStuckNotifierDoesNotBlockIntake(t *testing.T) {
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	h := newHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		received <- struct{}{}
		<-release
		accept(w)
	}, func(c *config.Config) {
		c.Notifier.Timeout = config.Duration(time.Minute)
		// The page goes out at once, so the delivery loop reaches the
		// notifier without a triage hold.
		c.Notifier.TriageDeadline = 0
	})
	// Cleanups run last first, so the notifier is released before its
	// server closes.
	t.Cleanup(func() { close(release) })

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.Run(runCtx)
		close(done)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})

	h.mustPost(readEvents("spike", 600, minute, "region-1")...)
	h.clock.Set(complete)
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the delivery loop never called the notifier")
	}

	// The delivery loop is now inside a notifier call that will not return.
	client := &http.Client{Timeout: 2 * time.Second}
	body, _ := json.Marshal(map[string]any{"events": readEvents("more", 50, minute.Add(time.Minute), "region-1")})
	req, _ := http.NewRequest(http.MethodPost, h.api.URL+"/v1/events", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+auditToken)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("intake blocked while the notifier was stuck: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d, want 202", resp.StatusCode)
	}
	t.Logf("intake answered in %v while the notifier was stuck", time.Since(start))

	h.clock.Advance(15 * time.Second)
	hresp, err := http.Get(h.api.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer hresp.Body.Close()
	var health struct {
		OldestPendingDeliveryAgeSeconds *int64 `json:"oldest_pending_delivery_age_seconds"`
	}
	json.NewDecoder(hresp.Body).Decode(&health)
	if health.OldestPendingDeliveryAgeSeconds == nil || *health.OldestPendingDeliveryAgeSeconds != 15 {
		t.Errorf("oldest pending delivery age = %v, want 15", health.OldestPendingDeliveryAgeSeconds)
	}
}

func TestHealthz(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	body := h.health()
	want := map[string]any{
		"status":                              "ok",
		"last_event_at":                       nil,
		"oldest_pending_delivery_age_seconds": nil,
		"failed_deliveries":                   float64(0),
		"oldest_failed_delivery_at":           nil,
		"held_deliveries":                     float64(0),
		"coverage_warnings":                   float64(0),
	}
	if len(body) != len(want) {
		t.Errorf("healthz fields = %v, want %v", body, want)
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("empty healthz %s = %v, want %v", k, body[k], v)
		}
	}

	h.clock.Set(minute.Add(20 * time.Second))
	h.mustPost(readEvent("e-1", minute, "region-1"))
	if got := h.health()["last_event_at"]; got != "2026-12-27T03:41:20Z" {
		t.Errorf("last_event_at = %v, want 2026-12-27T03:41:20Z", got)
	}
}

func TestBackoff(t *testing.T) {
	base, cap := 2*time.Second, 60*time.Second
	tests := []struct {
		attempt int
		jitter  float64
		want    time.Duration
	}{
		{1, 0, 1 * time.Second},
		{1, 0.999999999, 2*time.Second - 1},
		{2, 0, 2 * time.Second},
		{3, 0.5, 6 * time.Second},
		{5, 0, 16 * time.Second},
		{6, 0, 30 * time.Second},
		{7, 0, 30 * time.Second},
		{50, 0.5, 45 * time.Second},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("attempt %d jitter %v", tt.attempt, tt.jitter), func(t *testing.T) {
			if got := backoff(tt.attempt, base, cap, tt.jitter); got != tt.want {
				t.Errorf("backoff() = %v, want %v", got, tt.want)
			}
		})
	}

	// A cap near the largest duration must not overflow while doubling.
	huge := time.Duration(math.MaxInt64)
	for _, attempt := range []int{2, 40, 100, 1000} {
		if got := backoff(attempt, 3*time.Second, huge, 0.999); got <= 0 || got > huge {
			t.Errorf("backoff(%d) with a huge cap = %v", attempt, got)
		}
	}
}

// The detector's notifier client signs for the notifier audience with the key
// from the config, so the notifier's verifier accepts its requests.
func TestNotifierClientSignsForNotifier(t *testing.T) {
	verified := make(chan error, 1)
	var verifier *wakesig.Verifier
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		verified <- verifier.Verify(r, body)
		accept(w)
	}))
	defer srv.Close()
	cfg := testConfig(srv.URL)
	clk := clock.NewFake(minute)
	var err error
	verifier, err = wakesig.NewVerifier(wakesig.AudienceNotifier, map[string]ed25519.PublicKey{
		cfg.WakeSigning.KeyID: cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey),
	}, clk)
	if err != nil {
		t.Fatal(err)
	}

	c, err := newNotifierClient(cfg, clk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Deliver(ctx, "inst/NW-42/1/primary", notify.Message{DeliveryID: 1, CaseID: "NW-42", UpdateNo: 1}); err != nil {
		t.Fatal(err)
	}
	if err := <-verified; err != nil {
		t.Errorf("the notifier verifier rejects the detector's request: %v", err)
	}
}
