package demo

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/grant"
)

const (
	contractSchedulerToken = "contract-scheduler-token"
	contractDetectorToken  = "contract-detector-token"
	contractGrantKey       = "contract-grant-key-of-at-least-32-bytes"
)

// startEvidence runs the real evidence service on a loopback port and
// returns its base URL.
func startEvidence(t *testing.T) string {
	t.Helper()
	pub := testSchedulerKey().Public().(ed25519.PublicKey)
	for name, value := range map[string]string{
		"NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN":  evidenceToken,
		"NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN": contractSchedulerToken,
		"NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN":  contractDetectorToken,
		"NIGHTWATCH_SCHEDULER_PUBLIC_KEY":     base64.StdEncoding.EncodeToString(pub),
		"NIGHTWATCH_GRANT_KEY":                contractGrantKey,
	} {
		t.Setenv(name, value)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	fixtures, err := filepath.Abs("../../fixtures/evidence")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.json")
	cfgJSON := fmt.Sprintf(`{
		"listen_addr": %q, "database_path": %q, "fixtures_dir": %q,
		"credentials": [{"credential_ref": "cred-17", "expected_per_minute": 12, "expected_regions": ["fly-iad"], "dataset_scope": "analytics.records"}],
		"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN",
			"sessions": {"service": "analytics", "environment": "demo"}}],
		"scheduler": {"token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN", "public_key_env": "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"},
		"detector_token_env": "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"}`,
		addr, filepath.Join(dir, "evidence.db"), fixtures)
	if err := os.WriteFile(path, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := evidence.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- evidence.Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("evidence service: %v", err)
		}
	})

	base := "http://" + addr
	for range 100 {
		if resp, err := http.Get(base + "/healthz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return base
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the evidence service did not start")
	return ""
}

// TestAgainstTheRealEvidenceService sends the app's response receipts and a
// backfill receipt to the real evidence service. Its decoders and its
// signature check must accept them, and its tools must count them.
func TestAgainstTheRealEvidenceService(t *testing.T) {
	evURL := startEvidence(t)

	// The receipts and the backfill window must share one wall-clock minute.
	if left := time.Until(time.Now().Truncate(time.Minute).Add(time.Minute)); left < 10*time.Second {
		time.Sleep(left + 100*time.Millisecond)
	}
	minute := time.Now().UTC().Truncate(time.Minute)

	c := &collector{t: t, serverNow: time.Now}
	a := newApp(testAppConfig(c.detector().URL, evURL), testAppOptions(), clock.System{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)

	// An approved backfill of 10 pages with 2 retries, from one shard.
	opts := CrawlOptions{Target: base, Token: integrationToken, Shard: 1, Shards: 1, Pages: 10, Retries: 2, Workers: 4,
		Deadline: 20 * time.Second, JobID: "backfill-contract", RunKey: testRunKey, Minute: minute}
	sum, err := crawl(context.Background(), http.DefaultClient, &fakeWaiter{Fake: clock.NewFake(minute.Add(crawlStartOffset))}, opts)
	if err != nil || sum.Succeeded() != 12 {
		t.Fatalf("crawl: %v %s", err, sum)
	}
	// Three requests that no job accounts for, and one with a bad token.
	for page := 1; page <= 3; page++ {
		resp := get(t, fmt.Sprintf("%s/v1/records?page=%d&limit=20", base, page), map[string]string{"Authorization": "Bearer " + integrationToken})
		resp.Body.Close()
	}
	resp := get(t, base+"/v1/records", map[string]string{"Authorization": "Bearer wrong-token"})
	resp.Body.Close()

	signer := signerConfig(evURL)
	signer.Evidence.Token = contractSchedulerToken
	_, status, err := postBackfillReceipt(context.Background(), http.DefaultClient, clock.System{}, signer, BackfillOptions{
		JobID: "backfill-contract", RunKey: testRunKey, Minute: minute, Pages: 10, Retries: 2, ApprovedBy: "data-team-lead",
	})
	if err != nil || status != "accepted" {
		t.Fatalf("backfill receipt: %q, %v", status, err)
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if a.receipts.Dropped() != 0 || a.events.Dropped() != 0 {
		t.Fatalf("dropped %d receipts and %d events; the real decoders rejected a batch", a.receipts.Dropped(), a.events.Dropped())
	}
	if e, _ := c.counts(); e != 16 {
		t.Errorf("the detector stand-in got %d events, want 16", e)
	}

	// Ask the evidence service through its tool API, as the investigator.
	ctx := context.Background()
	caseID := "NW-CONTRACT"
	signal := map[string]any{
		"code": "integration_read_surge", "service": "analytics", "environment": "demo",
		"integration_ref": "analytics-sync", "credential_ref": "cred-17",
		"window_start": minute, "window_end": minute.Add(time.Minute),
		"observed_requests": 15, "expected_requests": 12, "regions_observed": 1, "regions_expected": 1,
	}
	if err := postJSON(ctx, http.DefaultClient, evURL+"/v1/cases/"+caseID+"/signals", contractDetectorToken, signal, nil); err != nil {
		t.Fatalf("signal: %v", err)
	}
	token, err := grant.Mint([]byte(contractGrantKey), grant.Claims{
		CaseID: caseID, Role: "investigator", Tools: []string{"match_jobs", "summarize_exposure"},
		WindowStart: minute, WindowEnd: minute.Add(time.Minute), ExpiresAt: time.Now().Add(5 * time.Minute), JTI: "contract",
	})
	if err != nil {
		t.Fatal(err)
	}
	tool := func(name string, data any) {
		t.Helper()
		var out struct {
			Data json.RawMessage `json:"data"`
		}
		body := map[string]any{"case_id": caseID, "args": map[string]any{"window_start": minute, "window_end": minute.Add(time.Minute)}}
		if err := postJSON(ctx, http.DefaultClient, evURL+"/v1/tools/"+name, token, body, &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := json.Unmarshal(out.Data, data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	var jobs struct {
		Matched   int `json:"matched_requests"`
		Unmatched int `json:"unmatched_requests"`
	}
	tool("match_jobs", &jobs)
	if jobs.Matched != 12 || jobs.Unmatched != 3 {
		t.Errorf("match_jobs = %+v, want 12 matched and 3 unmatched", jobs)
	}
	var exposure struct {
		Distinct *int   `json:"distinct_records"`
		Rows     int    `json:"rows_returned"`
		Method   string `json:"counting_method"`
	}
	tool("summarize_exposure", &exposure)
	// 10 full pages, 2 of them twice, and 3 pages of 20 that repeat records.
	if exposure.Distinct == nil || *exposure.Distinct != 1000 || exposure.Rows != 1260 || !strings.HasPrefix(exposure.Method, "distinct") {
		t.Errorf("summarize_exposure = %+v (distinct %v)", exposure, exposure.Distinct)
	}
}
