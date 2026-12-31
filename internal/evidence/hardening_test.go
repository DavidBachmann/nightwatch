package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

func TestManyRegionsMintOnlyStrictRefs(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	const regions = 20000
	receipts := make([]responseReceiptJSON, regions)
	for i := range receipts {
		receipts[i] = responseReceiptJSON{
			RequestRef: fmt.Sprintf("req-%05d", i), CredentialRef: testCredential, IntegrationRef: testIntegration,
			RegionRef: fmt.Sprintf("region-%05d", i), ObservedAt: demoMinute.Add(time.Duration(i) * time.Millisecond),
			Outcome: outcomeSuccess, RecordRefs: []string{},
		}
	}
	h.postReceipts(receipts)
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	start := time.Now()
	res := h.tool(token, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute)))
	elapsed := time.Since(start)
	var a activityStrict
	res.data(t, &a)
	if !res.Truncated || len(a.NewRegionRefs) != maxStrictRefs || a.RegionsObserved != regions || a.ObservedRequests != regions {
		t.Errorf("activity = truncated %v, %d refs, %d regions, %d requests", res.Truncated, len(a.NewRegionRefs), a.RegionsObserved, a.ObservedRequests)
	}
	if elapsed >= writeTimeout {
		t.Errorf("compare_activity took %s, the write timeout is %s", elapsed, writeTimeout)
	}
	var minted, last int
	if err := h.svc.store.read.QueryRow(`SELECT (SELECT COUNT(*) FROM opaque_refs WHERE case_id = 'NW-42'),
		(SELECT last FROM opaque_ref_counters WHERE case_id = 'NW-42' AND kind = ?)`, refRegion).Scan(&minted, &last); err != nil {
		t.Fatal(err)
	}
	if minted != maxStrictRefs || last != maxStrictRefs {
		t.Errorf("minted %d refs, counter at %d, want %d", minted, last, maxStrictRefs)
	}
}

func TestJobReceiptTimeChecks(t *testing.T) {
	h := newHarness(t)
	now := demoMinute.Add(5 * time.Minute)
	h.clock.Set(now)

	// SignEnvelope refuses such a receipt, so the test signs the payload
	// itself.
	r := syncReceipt(demoMinute, []string{"req-1"})
	canonical, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	covers := func(at time.Time) string { return `"coverage_through":"` + at.UTC().Format(time.RFC3339Nano) + `"` }
	payload := strings.Replace(string(canonical), covers(r.CoverageThrough), covers(r.SignedAt.Add(time.Second)), 1)
	status, body := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, receipt.Envelope{
		Payload:     base64.StdEncoding.EncodeToString([]byte(payload)),
		PayloadType: receipt.PayloadType,
		Signatures: []receipt.EnvelopeSignature{{Sig: base64.StdEncoding.EncodeToString(
			ed25519.Sign(h.schedulerKey, receiptPAE([]byte(payload))))}},
	})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"code":"coverage_after_signing"`) {
		t.Errorf("coverage after signing = %d %s, want 422 coverage_after_signing", status, body)
	}

	future := syncReceipt(demoMinute, []string{"req-1"})
	future.SignedAt = now.Add(time.Hour)
	if status, body := h.postJobReceipt(future); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"code":"future_time"`) {
		t.Errorf("future signed_at = %d %s, want 422 future_time", status, body)
	}

	// A receipt signed a little ahead of the server clock vouches only up to
	// the time the service received it.
	ahead := syncReceipt(now.Add(-time.Minute), []string{"req-1"})
	ahead.CoverageThrough, ahead.SignedAt = now.Add(4*time.Minute), now.Add(4*time.Minute)
	h.mustPostJobReceipt(ahead)
	w := window{Start: now.Add(-time.Minute), End: now.Add(3 * time.Minute)}
	sg := demoSignal(w.Start)
	sg.WindowEnd = w.End
	h.postSignal("NW-42", sg)
	res := h.tool(h.grant("NW-42", w), "NW-42", "match_jobs", windowArgs(w))
	if res.Coverage != coveragePartial || !res.hasGap(codeCoveragePartial) {
		t.Errorf("coverage = %s %s, want partial up to the receive time", res.Coverage, res.Raw)
	}
}

func TestRefusalsAreSummarized(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	expired := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.ExpiresAt = h.clock.Now() })
	valid := h.grant("NW-42", minuteWindow(demoMinute))
	args := windowArgs(minuteWindow(demoMinute))

	for range 30 {
		h.tool("garbage", "NW-42", "match_jobs", args)
	}
	for range 5 {
		h.tool(expired, "NW-42", "match_jobs", args)
	}
	h.tool(valid, "NW-43", "match_jobs", args)
	for range 10 {
		h.do("POST", "/v1/receipts", "nope", receiptBatchJSON{})
	}
	for range 3 {
		h.do("POST", "/v1/receipts", testDetectorToken, receiptBatchJSON{})
	}
	for range 2 {
		h.do("POST", "/v1/receipts", testReceiptToken, receiptBatchJSON{})
	}

	if n := h.countAudit(t, actionToolCall, "", ""); n != 0 {
		t.Errorf("refused calls wrote %d tool_call audit rows, want 0", n)
	}
	if n := h.countAudit(t, actionRefusalSummary, "", ""); n != 0 {
		t.Errorf("summaries written before the flush: %d", n)
	}
	h.flush()
	for _, c := range []struct {
		route, code string
		want        int
	}{
		{"POST /v1/tools/{tool}", codeGrantInvalid, 30},
		{"POST /v1/tools/{tool}", codeGrantExpired, 5},
		{"POST /v1/tools/{tool}", codeCaseMismatch, 1},
		{"POST /v1/receipts", "unauthenticated", 10},
		{"POST /v1/receipts", "wrong_caller", 3},
		{"POST /v1/receipts", codeInvalidReceipt, 2},
	} {
		if n := h.refusalCount(c.route, c.code); n != c.want {
			t.Errorf("%s %s: summary count %d, want %d", c.route, c.code, n, c.want)
		}
	}
	rows := h.countAudit(t, actionRefusalSummary, "", "")
	if rows != 6 {
		t.Errorf("wrote %d summary rows, want one per key (6)", rows)
	}
	var jti string
	if err := h.svc.store.read.QueryRow(`SELECT grant_jti FROM audit WHERE action = ? AND json_extract(detail, '$.code') = ?`,
		actionRefusalSummary, codeCaseMismatch).Scan(&jti); err != nil || jti != "jti-NW-42" {
		t.Errorf("case_mismatch summary jti = %q, %v", jti, err)
	}
	h.flush()
	if n := h.countAudit(t, actionRefusalSummary, "", ""); n != rows {
		t.Errorf("an empty flush wrote rows: %d, want %d", n, rows)
	}
}

func TestGrantCallBudget(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.GrantCallBudget = 3 })
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))
	args := windowArgs(minuteWindow(demoMinute))

	steps := []struct {
		args   any
		status string
		code   string
		id     string
	}{
		{args, statusOK, "", "E2"},
		{map[string]any{"window_start": "yesterday"}, statusInvalid, codeInvalidArgs, "E3"},
		{args, statusOK, "", "E4"},
		{args, statusDenied, codeBudgetExhausted, "E5"},
		{args, statusDenied, codeBudgetExhausted, "E6"},
	}
	for i, st := range steps {
		res := h.tool(token, "NW-42", "match_jobs", st.args)
		if res.Status != st.status || res.ErrorCode != st.code || res.EvidenceID != st.id {
			t.Errorf("call %d = %s, want %s %q %s", i+1, res.Raw, st.status, st.code, st.id)
		}
		if st.code != "" && (len(res.Gaps) != 1 || res.Gaps[0].Detail != gapDetail(st.code)) {
			t.Errorf("call %d gaps = %+v, want the fixed detail for %s", i+1, res.Gaps, st.code)
		}
	}

	other := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.JTI = "jti-second" })
	if res := h.tool(other, "NW-42", "match_jobs", args); res.Status != statusOK {
		t.Errorf("a new grant = %s, want its own budget", res.Raw)
	}
}

func TestGrantLifetimeTooLong(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.ExpiresAt = h.clock.Now().Add(2 * time.Hour) })

	res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	if res.HTTPStatus != http.StatusForbidden || res.ErrorCode != codeGrantLifetimeTooLong || res.EvidenceID != "" {
		t.Errorf("long-lived grant = %d %s", res.HTTPStatus, res.Raw)
	}
}

func TestObservedRequestsCountOncePerRequestRef(t *testing.T) {
	const otherToken = "collector-b-token-0123456789"
	h := newHarness(t, func(c *Config) {
		c.ReceiptSources = append(c.ReceiptSources, ReceiptSource{Name: "collector-b", TokenEnv: "B_TOKEN", Token: otherToken})
	})
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	receipts, _ := receiptsAt(demoMinute, "req", 2)
	h.postReceipts(receipts)
	again := receipts[0]
	again.RecordRefs = []string{"rec-other"}
	if status, body := h.do("POST", "/v1/receipts", otherToken, receiptBatchJSON{Receipts: []responseReceiptJSON{again}}); status != http.StatusOK {
		t.Fatalf("second source = %d %s", status, body)
	}
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))
	args := windowArgs(minuteWindow(demoMinute))

	var a activityStrict
	h.tool(token, "NW-42", "compare_activity", args).data(t, &a)
	var m matchJobsStrict
	h.tool(token, "NW-42", "match_jobs", args).data(t, &m)
	var e exposureStrict
	h.tool(token, "NW-42", "summarize_exposure", args).data(t, &e)
	if a.ObservedRequests != 2 || m.UnmatchedRequests != 2 || e.RowsReturned != 2 {
		t.Errorf("observed %d, unmatched %d, rows %d; want each request once", a.ObservedRequests, m.UnmatchedRequests, e.RowsReturned)
	}
}

func TestRefTiesBreakOnRowID(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	var receipts []responseReceiptJSON
	for i, region := range []string{"zzz-region", "aaa-region"} {
		receipts = append(receipts, responseReceiptJSON{
			RequestRef: fmt.Sprintf("req-%d", i), CredentialRef: testCredential, IntegrationRef: testIntegration,
			RegionRef: region, ObservedAt: demoMinute, Outcome: outcomeSuccess, RecordRefs: []string{},
		})
	}
	h.postReceipts(receipts)
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))
	res := h.tool(token, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute)))

	var ref string
	if err := h.svc.store.read.QueryRow(`SELECT ref FROM opaque_refs WHERE case_id = 'NW-42' AND value = 'zzz-region'`).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	if ref != "R1" {
		t.Errorf("the first received region got %s, want R1: %s", ref, res.Raw)
	}
}

func TestFailedRecordStillAudits(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	if _, err := h.svc.store.write.Exec(`CREATE TRIGGER fail_match BEFORE INSERT ON evidence
		WHEN NEW.tool = 'match_jobs' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	token := h.grant("NW-42", minuteWindow(demoMinute))
	res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	if res.HTTPStatus != http.StatusServiceUnavailable || res.ErrorCode != codeEvidenceUnavailable || res.EvidenceID != "" || string(res.Data) != "{}" {
		t.Errorf("failed record = %d %s", res.HTTPStatus, res.Raw)
	}
	if n := h.countAudit(t, actionToolCall, "$.decided_status", statusOK); n != 1 {
		t.Errorf("found %d audit rows for the unrecorded call, want 1", n)
	}
}

// syncBuffer is a log sink that the server's goroutines can share.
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

// TestLogsCarryNoMarkers drives every route with markers in operator-only
// values, secrets and rejected input, and checks the logs.
func TestLogsCarryNoMarkers(t *testing.T) {
	logs := &syncBuffer{}
	h := newHarnessWithLog(t, logs, func(c *Config) {
		c.FixturesDir = writeMarkerFixtures(t, demoMinute)
		c.Credentials[0].ExpectedRegions = []string{"fly-" + marker + "-iad"}
		c.Credentials[0].DatasetScope = markerScope
	})
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	w := minuteWindow(demoMinute)

	receipts, refs := markerReceipts(6, markerRegions(3), true)
	h.postReceipts(receipts)
	h.mustPostJobReceipt(markerJob(receipt.KindScheduledSync, "sync", refs[:3]))
	conflicting := markerJob(receipt.KindScheduledSync, "sync", refs[:2])
	h.postJobReceipt(conflicting)
	forged := markerJob(receipt.KindBackfill, "forged", refs[3:])
	forgedEnv, err := receipt.SignEnvelope(otherKey(), forged)
	if err != nil {
		t.Fatal(err)
	}
	h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, forgedEnv)
	bad := receipts[0]
	bad.ObservedAt = time.Time{}
	h.do("POST", "/v1/receipts", testReceiptToken, receiptBatchJSON{Receipts: []responseReceiptJSON{bad}})
	h.postMarkerAdvisory("1", window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Hour)})
	h.postSignal("NW-42", demoSignal(demoMinute))

	token := h.grant("NW-42", w)
	for _, tool := range allTools {
		h.tool(token, "NW-42", tool, map[string]any{
			"window_start": w.Start, "window_end": w.End, "at": w.Start.Add(30 * time.Second),
		})
		h.tool(token, "NW-42", tool, windowArgs(w))
	}
	h.tool(token, "NW-42", "match_jobs", map[string]any{"window_start": marker})
	h.do("POST", "/v1/tools/"+marker, token, map[string]any{"case_id": "NW-42"})
	h.do("POST", "/v1/tools/match_jobs", marker+"-not-a-grant", map[string]any{"case_id": marker})
	h.do("POST", "/v1/receipts", marker+"-token", receiptBatchJSON{})
	h.do("GET", "/v1/cases/NW-42/evidence", testDetectorToken, nil)
	h.do("GET", "/v1/cases/NW-42/evidence/E2", testDetectorToken, nil)
	h.do("GET", "/v1/health", testDetectorToken, nil)
	h.flush()
	h.srv.Close()

	out := logs.String()
	if !strings.Contains(out, "tool call") || !strings.Contains(out, "requests refused") {
		t.Fatalf("logs do not show the calls, so this test proves nothing:\n%s", out)
	}
	for _, secret := range []string{marker, strings.ToLower(marker), token, testReceiptToken, testSchedulerToken, testDetectorToken, testGrantKey} {
		if strings.Contains(out, secret) {
			t.Errorf("logs contain %q", secret)
		}
	}
}
