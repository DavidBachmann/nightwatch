package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

const (
	testReceiptToken   = "receipt-source-token-0123456789"
	testSchedulerToken = "scheduler-token-0123456789"
	testDetectorToken  = "detector-token-0123456789"
	testGrantKey       = "grant-key-0123456789abcdef0123456789"
	testCredential     = "cred-17"
	testIntegration    = "analytics-sync"
	testScope          = "analytics.records"
)

var allTools = []string{
	"get_identity_history", "compare_activity", "get_deployment",
	"match_jobs", "summarize_exposure", "check_advisory", toolCompareResponseShape,
}

// demoMinute is the attack minute of the demo story.
var demoMinute = time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)

type harness struct {
	t            *testing.T
	svc          *service
	srv          *httptest.Server
	clock        *clock.Fake
	schedulerKey ed25519.PrivateKey
}

func testConfig(t *testing.T, schedulerPub ed25519.PublicKey) Config {
	return Config{
		ListenAddr:   ":0",
		DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
		FixturesDir:  filepath.Join("..", "..", "fixtures", "evidence"),
		Credentials: []Credential{{
			CredentialRef:     testCredential,
			ExpectedPerMinute: 12,
			ExpectedRegions:   []string{"fly-iad"},
			DatasetScope:      testScope,
		}},
		GrantCallBudget:  20,
		MaxGrantLifetime: Duration(time.Hour),
		ReceiptSources: []ReceiptSource{{Name: "demo-app", TokenEnv: "RECEIPT_TOKEN", Token: testReceiptToken,
			Sessions: &SessionScope{Service: "analytics", Environment: "demo"}}},
		Scheduler:        Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: testSchedulerToken, PublicKey: base64.StdEncoding.EncodeToString(schedulerPub)},
		DetectorTokenEnv: "DETECTOR_TOKEN",
		DetectorToken:    testDetectorToken,
		GrantKeyEnv:      "GRANT_KEY",
		GrantKey:         testGrantKey,
	}
}

func newHarness(t *testing.T, edit ...func(*Config)) *harness {
	t.Helper()
	return newHarnessWithLog(t, io.Discard, edit...)
}

// newHarnessWithLog writes the service's logs to logs.
func newHarnessWithLog(t *testing.T, logs io.Writer, edit ...func(*Config)) *harness {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	cfg := testConfig(t, priv.Public().(ed25519.PublicKey))
	for _, e := range edit {
		e(&cfg)
	}
	clk := clock.NewFake(demoMinute.Add(time.Hour))
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := newService(context.Background(), cfg, logger, clk)
	if err != nil {
		t.Fatalf("newService: %v", err)
	}
	srv := httptest.NewServer(svc.handler())
	t.Cleanup(func() {
		srv.Close()
		svc.Close()
	})
	return &harness{t: t, svc: svc, srv: srv, clock: clk, schedulerKey: priv}
}

func (h *harness) do(method, path, token string, body any) (int, []byte) {
	h.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		r = bytes.NewReader(b)
	case string:
		r = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, h.srv.URL+path, r)
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, data
}

// postReceipts posts response receipts in batches that stay under the body
// limit.
func (h *harness) postReceipts(receipts []responseReceiptJSON) {
	h.t.Helper()
	const batch = 200
	for i := 0; i < len(receipts); i += batch {
		end := min(i+batch, len(receipts))
		status, body := h.do("POST", "/v1/receipts", testReceiptToken, receiptBatchJSON{Receipts: receipts[i:end]})
		if status != http.StatusOK {
			h.t.Fatalf("post receipts: %d %s", status, body)
		}
	}
}

// postJobReceipt signs r in a DSSE envelope with the scheduler key and
// posts it.
func (h *harness) postJobReceipt(r receipt.Receipt) (int, []byte) {
	h.t.Helper()
	env, err := receipt.SignEnvelope(h.schedulerKey, r)
	if err != nil {
		h.t.Fatalf("sign: %v", err)
	}
	return h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, env)
}

// postReceiptJSON signs r in the older receipt JSON format and posts it.
func (h *harness) postReceiptJSON(r receipt.Receipt) (int, []byte) {
	h.t.Helper()
	sig, err := receipt.Sign(h.schedulerKey, r)
	if err != nil {
		h.t.Fatalf("sign: %v", err)
	}
	r.Signature = sig
	return h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, r)
}

func (h *harness) mustPostJobReceipt(r receipt.Receipt) {
	h.t.Helper()
	if status, body := h.postJobReceipt(r); status != http.StatusOK {
		h.t.Fatalf("post job receipt: %d %s", status, body)
	}
}

func demoSignal(minute time.Time) signalJSON {
	return signalJSON{
		Code:             "integration_read_surge",
		Service:          "analytics",
		Environment:      "demo",
		IntegrationRef:   testIntegration,
		CredentialRef:    testCredential,
		WindowStart:      minute,
		WindowEnd:        minute.Add(time.Minute),
		ObservedRequests: 847,
		ExpectedRequests: 12,
		RegionsObserved:  3,
		RegionsExpected:  1,
	}
}

func (h *harness) postSignal(caseID string, sg signalJSON) string {
	h.t.Helper()
	status, body := h.do("POST", "/v1/cases/"+caseID+"/signals", testDetectorToken, sg)
	if status != http.StatusOK {
		h.t.Fatalf("post signal: %d %s", status, body)
	}
	var out struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatal(err)
	}
	return out.EvidenceID
}

type grantOpt func(*grant.Claims)

func (h *harness) grant(caseID string, w window, opts ...grantOpt) string {
	h.t.Helper()
	c := grant.Claims{
		CaseID:      caseID,
		Role:        roleInvestigator,
		Tools:       allTools,
		WindowStart: w.Start,
		WindowEnd:   w.End,
		ExpiresAt:   h.clock.Now().Add(10 * time.Minute),
		JTI:         "jti-" + caseID,
	}
	for _, o := range opts {
		o(&c)
	}
	token, err := grant.Mint([]byte(testGrantKey), c)
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

type toolResponse struct {
	HTTPStatus  int
	Raw         []byte
	Status      string          `json:"status"`
	EvidenceID  string          `json:"evidence_id"`
	CollectedAt time.Time       `json:"collected_at"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	Data        json.RawMessage `json:"data"`
	Gaps        []gap           `json:"gaps"`
	ErrorCode   string          `json:"error_code"`
}

func (h *harness) tool(token, caseID, tool string, args any) toolResponse {
	h.t.Helper()
	status, body := h.do("POST", "/v1/tools/"+tool, token, map[string]any{"case_id": caseID, "args": args})
	var out toolResponse
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("tool %s: decode %q: %v", tool, body, err)
	}
	out.HTTPStatus, out.Raw = status, body
	return out
}

// data decodes the strict data into dst and fails the test on a non-ok
// status.
func (r toolResponse) data(t *testing.T, dst any) {
	t.Helper()
	if r.Status != statusOK {
		t.Fatalf("status %q (%s), want ok: %s", r.Status, r.ErrorCode, r.Raw)
	}
	dec := json.NewDecoder(bytes.NewReader(r.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("decode data %s: %v", r.Data, err)
	}
}

func (r toolResponse) hasGap(code string) bool {
	for _, g := range r.Gaps {
		if g.Code == code {
			return true
		}
	}
	return false
}

func windowArgs(w window) map[string]any {
	return map[string]any{"window_start": w.Start, "window_end": w.End}
}

func minuteWindow(m time.Time) window { return window{Start: m, End: m.Add(time.Minute)} }

// demoTraffic is one demo minute: twelve sync requests from fly-iad with 20
// records each, and a crawl from three other regions that reads all 84,291
// records in pages of 100, with four retried pages.
type demoTraffic struct {
	syncRefs  []string
	crawlRefs []string
	receipts  []responseReceiptJSON
}

const (
	demoRecords      = 84291
	demoPageSize     = 100
	demoRetriedPages = 4
)

func newDemoTraffic(minute time.Time, prefix string) demoTraffic {
	var d demoTraffic
	for i := range 12 {
		ref := fmt.Sprintf("%s-sync-%02d", prefix, i)
		records := make([]string, 20)
		for j := range records {
			records[j] = recordRef(i*20 + j)
		}
		d.syncRefs = append(d.syncRefs, ref)
		d.receipts = append(d.receipts, responseReceiptJSON{
			RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: minute.Add(time.Duration(i) * 5 * time.Second), Outcome: outcomeSuccess, RecordRefs: records,
		})
	}

	pages := (demoRecords + demoPageSize - 1) / demoPageSize
	order := make([]int, 0, pages+demoRetriedPages)
	for p := range pages {
		order = append(order, p)
	}
	// Retry full pages only, so each retry repeats exactly 100 rows.
	order = append(order, 10, 200, 400, 600)
	regions := []string{"fly-ams", "fly-sin", "fly-gru"}
	step := time.Minute / time.Duration(len(order))
	for i, p := range order {
		ref := fmt.Sprintf("%s-crawl-%04d", prefix, i)
		var records []string
		for r := p * demoPageSize; r < min((p+1)*demoPageSize, demoRecords); r++ {
			records = append(records, recordRef(r))
		}
		d.crawlRefs = append(d.crawlRefs, ref)
		d.receipts = append(d.receipts, responseReceiptJSON{
			RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: regions[i%len(regions)],
			ObservedAt: minute.Add(time.Duration(i) * step), Outcome: outcomeSuccess, RecordRefs: records,
		})
	}
	return d
}

func recordRef(n int) string { return fmt.Sprintf("rec-%05d", n) }

func syncReceipt(minute time.Time, refs []string) receipt.Receipt {
	return receipt.Receipt{
		JobID:           "sync-" + minute.Format("150405"),
		JobKind:         receipt.KindScheduledSync,
		ApprovedBy:      "sync-policy",
		CredentialRef:   testCredential,
		DatasetScope:    testScope,
		WindowStart:     minute,
		WindowEnd:       minute.Add(time.Minute),
		RequestRefs:     refs,
		CoverageThrough: minute.Add(time.Minute),
		SignedAt:        minute.Add(time.Minute + time.Second),
	}
}

func backfillReceipt(jobID string, minute time.Time, refs []string) receipt.Receipt {
	return receipt.Receipt{
		JobID:           jobID,
		JobKind:         receipt.KindBackfill,
		ApprovedBy:      "data-team-lead",
		CredentialRef:   testCredential,
		DatasetScope:    testScope,
		WindowStart:     minute,
		WindowEnd:       minute.Add(time.Minute),
		RequestRefs:     refs,
		CoverageThrough: minute.Add(time.Minute),
		SignedAt:        minute.Add(time.Minute + 2*time.Second),
	}
}

// receiptsAt builds n small successful receipts in the minute.
func receiptsAt(minute time.Time, prefix string, n int) ([]responseReceiptJSON, []string) {
	var out []responseReceiptJSON
	var refs []string
	for i := range n {
		ref := fmt.Sprintf("%s-%d", prefix, i)
		refs = append(refs, ref)
		out = append(out, responseReceiptJSON{
			RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: minute.Add(time.Duration(i) * time.Second), Outcome: outcomeSuccess,
			RecordRefs: []string{recordRef(i)},
		})
	}
	return out, refs
}

// flush writes the refusal summaries now.
func (h *harness) flush() {
	h.t.Helper()
	if err := h.svc.flushRefusals(context.Background()); err != nil {
		h.t.Fatalf("flush refusals: %v", err)
	}
}

// refusalCount sums the refusal summaries for a route and code.
func (h *harness) refusalCount(route, code string) int {
	h.t.Helper()
	var n int
	err := h.svc.store.read.QueryRow(`SELECT COALESCE(SUM(json_extract(detail, '$.count')), 0) FROM audit
		WHERE action = ? AND json_extract(detail, '$.route') = ? AND json_extract(detail, '$.code') = ?`,
		actionRefusalSummary, route, code).Scan(&n)
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}
