package investigator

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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	receiptToken  = "receipt-source-token-0123456789"
	schedToken    = "scheduler-token-0123456789"
	detectorToken = "detector-token-0123456789"
	grantKey      = "grant-key-0123456789abcdef0123456789"
	credentialRef = "cred-17"
	integration   = "analytics-sync"
	caseID        = "NW-42"
	wakeKeyID     = "detector-1"
	expertModel   = "anthropic/claude-opus-5.5"
	guardModel    = "anthropic/claude-haiku-5.5"

	syncRequests  = 12
	crawlRequests = 30
)

var (
	schedulerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	wakeKey      = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	allTools     = []string{toolIdentityHistory, toolCompareActivity, toolGetDeployment, toolMatchJobs, toolSummarizeExposure, toolCheckAdvisory}
)

// syncBuffer is a log sink that tests can read while the service writes.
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

// addrWriter passes the listen address from the evidence service's log line
// to a channel.
type addrWriter struct {
	once sync.Once
	addr chan string
}

var listenAddrPattern = regexp.MustCompile(`addr=(\S+)`)

func (w *addrWriter) Write(p []byte) (int, error) {
	if m := listenAddrPattern.FindSubmatch(p); m != nil && bytes.Contains(p, []byte("listening")) {
		w.once.Do(func() { w.addr <- string(m[1]) })
	}
	return len(p), nil
}

// setup configures a test environment.
type setup struct {
	// provider is the model. Nil means deterministic mode.
	provider model.Provider
	// tag goes into every operator-only value of the seeded evidence.
	tag        string
	editConfig func(*Config)
	// evidenceHTTP, when set, sends the investigator's evidence calls.
	evidenceHTTP *http.Client
	// sleep, when set, replaces the env's waitLog as the wait before a
	// model retry.
	sleep        func(context.Context, time.Duration) error
	noModelRetry bool
}

// waitLog records the waits before model retries and returns at once, so
// that a test does not wait for real.
type waitLog struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (w *waitLog) sleep(ctx context.Context, d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waits = append(w.waits, d)
	return ctx.Err()
}

func (w *waitLog) all() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.waits)
}

// env is a real evidence service with seeded data and an investigator in
// front of it.
type env struct {
	t         *testing.T
	evidence  string
	minute    time.Time
	tag       string
	syncRefs  []string
	crawlRefs []string
	cfg       Config
	http      *http.Client
	svc       *service
	inv       *httptest.Server
	logs      *syncBuffer
	signer    *wakesig.Signer
	waits     waitLog
	// sleep and noModelRetry are the setup's.
	sleep        func(context.Context, time.Duration) error
	noModelRetry bool
}

func newEnv(t *testing.T, st setup) *env {
	t.Helper()
	e := &env{
		t:      t,
		tag:    st.tag,
		minute: time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute),
		logs:   &syncBuffer{},
	}
	e.evidence = startEvidence(t, e.fixtures(), e.tag+"analytics.records", "fly-"+e.tag+"iad")

	cfg := Config{
		EvidenceBaseURL: e.evidence,
		WakeSigning:     WakeSigning{KeyID: wakeKeyID, PublicKey: base64.StdEncoding.EncodeToString(wakeKey.Public().(ed25519.PublicKey))},
		Model: ModelConfig{
			ExpertModel: expertModel,
			GuardModel:  guardModel,
			Prices:      testPrices(expertModel, guardModel),
		},
		StateDir: t.TempDir(),
	}
	if st.editConfig != nil {
		st.editConfig(&cfg)
	}
	e.cfg, e.http = cfg, st.evidenceHTTP
	e.sleep, e.noModelRetry = st.sleep, st.noModelRetry
	e.start(st.provider)
	var err error
	e.signer, err = wakesig.NewSigner(wakeKeyID, wakeKey, wakesig.AudienceInvestigator, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// start runs a new investigator on e.cfg in front of the same evidence
// service. Calling it again stands for a restart: the new process shares
// only the state directory with the old one.
func (e *env) start(provider model.Provider) {
	e.t.Helper()
	if e.inv != nil {
		e.inv.Close()
		e.svc.close()
	}
	logger := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sleep := e.sleep
	if sleep == nil {
		sleep = e.waits.sleep
	}
	svc, err := newService(context.Background(), e.cfg, deps{
		resolver:     noConnector{},
		clock:        clock.System{},
		log:          logger,
		provider:     provider,
		evidenceHTTP: e.http,
		sleep:        sleep,
		noModelRetry: e.noModelRetry,
	})
	if err != nil {
		e.t.Fatalf("newService: %v", err)
	}
	srv := httptest.NewServer(svc.handler())
	e.svc, e.inv = svc, srv
	e.t.Cleanup(func() {
		srv.Close()
		svc.close()
	})
}

// testPrices prices an expert model like Claude Opus 5.5 and a guard model
// like Claude Haiku 5.5.
func testPrices(expert, guard string) model.PriceTable {
	return model.PriceTable{
		expert: {InputPerMTok: 4, OutputPerMTok: 20},
		guard:  {InputPerMTok: 0.1, OutputPerMTok: 0.5},
	}
}

// noConnector finds no connector, as outside a Sprite.
type noConnector struct{}

func (noConnector) Find(_ context.Context, query string) (connector.Lookup, error) {
	return connector.Lookup{Query: query, Match: connector.MatchNone}, nil
}

// fixtures returns the fixtures directory. A tagged environment writes its
// own, with the tag in every operator-only value.
func (e *env) fixtures() string {
	if e.tag == "" {
		return filepath.Join("..", "..", "fixtures", "evidence")
	}
	dir := e.t.TempDir()
	identities := fmt.Sprintf(`{"credentials":[{
		"credential_ref": %q, "status": "active", "created_days_ago": 183,
		"scopes": ["%[2]sscope-read"],
		"scope_changes": [{"at": %q, "added": ["%[2]sscope-write"], "removed": ["%[2]sscope-old"]}],
		"last_rotated_days_ago": 30}]}`, credentialRef, e.tag, e.minute.Add(10*time.Second).Format(time.RFC3339))
	deployments := fmt.Sprintf(`{"services":[{"service":"analytics","releases":[
		{"release_ref": "%[1]srel-old", "deployed_at": "-72h", "image_digest": "sha256:%[1]sold"},
		{"release_ref": "%[1]srel-new", "deployed_at": %q, "image_digest": "sha256:%[1]snew"}]}]}`,
		e.tag, e.minute.Add(20*time.Second).Format(time.RFC3339))
	for name, body := range map[string]string{"identities.json": identities, "deployments.json": deployments} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			e.t.Fatal(err)
		}
	}
	return dir
}

// startEvidence runs the evidence service on a free local port until the
// test ends and returns its base URL.
func startEvidence(t *testing.T, fixtures, scope, region string) string {
	t.Helper()
	cfg := evidence.Config{
		ListenAddr:   "127.0.0.1:0",
		DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
		FixturesDir:  fixtures,
		Credentials: []evidence.Credential{{
			CredentialRef: credentialRef, ExpectedPerMinute: 12, ExpectedRegions: []string{region}, DatasetScope: scope,
		}},
		ReceiptSources: []evidence.ReceiptSource{{Name: "demo-app", TokenEnv: "RECEIPT_TOKEN", Token: receiptToken,
			Sessions: &evidence.SessionScope{Service: "analytics", Environment: "demo"}}},
		Scheduler: evidence.Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: schedToken,
			PublicKey: base64.StdEncoding.EncodeToString(schedulerKey.Public().(ed25519.PublicKey))},
		GrantCallBudget:  20,
		MaxGrantLifetime: evidence.Duration(time.Hour),
		DetectorTokenEnv: "DETECTOR_TOKEN",
		DetectorToken:    detectorToken,
		GrantKeyEnv:      "GRANT_KEY",
		GrantKey:         grantKey,
	}
	logs := &addrWriter{addr: make(chan string, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- evidence.Run(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case addr := <-logs.addr:
		return "http://" + addr
	case err := <-done:
		t.Fatalf("evidence service stopped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("evidence service did not start")
	}
	return ""
}

func (e *env) postEvidence(path, token string, body any) {
	e.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.evidence+path, bytes.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("POST %s = %d %s", path, resp.StatusCode, out)
	}
}

type responseReceipt struct {
	RequestRef     string    `json:"request_ref"`
	CredentialRef  string    `json:"credential_ref"`
	IntegrationRef string    `json:"integration_ref"`
	RegionRef      string    `json:"region_ref"`
	ObservedAt     time.Time `json:"observed_at"`
	Outcome        string    `json:"outcome"`
	RecordRefs     []string  `json:"record_refs"`
	RowCount       *int      `json:"row_count,omitempty"`
}

// seedAttack loads the attack minute: twelve sync requests that a signed
// sync receipt accounts for, and a crawl from three other regions that no
// receipt accounts for. Scheduler coverage is complete. An advisory overlaps
// the minute, and the signal is E1.
func (e *env) seedAttack() {
	e.t.Helper()
	e.seed(crawlRequests)
}

// seedSyncOnly loads the attack minute without the crawl, while the signal
// still counts the crawl's requests.
func (e *env) seedSyncOnly() {
	e.t.Helper()
	e.seed(0)
}

func (e *env) seed(crawl int) {
	e.t.Helper()
	var receipts []responseReceipt
	for i := range syncRequests {
		ref := fmt.Sprintf("%sreq-sync-%02d", e.tag, i)
		e.syncRefs = append(e.syncRefs, ref)
		receipts = append(receipts, responseReceipt{
			RequestRef: ref, CredentialRef: credentialRef, IntegrationRef: integration, RegionRef: "fly-" + e.tag + "iad",
			ObservedAt: e.minute.Add(time.Duration(i) * 4 * time.Second), Outcome: "success",
			RecordRefs: []string{e.record(i * 2), e.record(i*2 + 1)},
		})
	}
	regions := []string{"fly-" + e.tag + "ams", "fly-" + e.tag + "sin", "fly-" + e.tag + "gru"}
	for i := range crawl {
		ref := fmt.Sprintf("%sreq-crawl-%02d", e.tag, i)
		e.crawlRefs = append(e.crawlRefs, ref)
		page := i % (crawlRequests - 2) // the last two pages repeat earlier ones
		receipts = append(receipts, responseReceipt{
			RequestRef: ref, CredentialRef: credentialRef, IntegrationRef: integration, RegionRef: regions[i%len(regions)],
			ObservedAt: e.minute.Add(time.Duration(i) * time.Second), Outcome: "success",
			RecordRefs: []string{e.record(100 + page*3), e.record(101 + page*3), e.record(102 + page*3)},
		})
	}
	e.postEvidence("/v1/receipts", receiptToken, map[string]any{"receipts": receipts})
	e.postJob(receipt.Receipt{
		JobID: e.tag + "sync-1", JobKind: receipt.KindScheduledSync, ApprovedBy: e.tag + "sync-policy",
		CredentialRef: credentialRef, DatasetScope: e.tag + "analytics.records",
		WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute), RequestRefs: e.syncRefs,
		CoverageThrough: e.minute.Add(time.Minute), SignedAt: e.minute.Add(time.Minute + time.Second),
	})
	e.postEvidence("/v1/advisories", detectorToken, map[string]any{
		"advisory_ref": e.tag + "adv-1", "provider": e.tag + "provider", "product": e.tag + "product",
		"integration_refs": []string{integration},
		"window_start":     e.minute.Add(-time.Hour), "window_end": e.minute.Add(time.Hour),
		"issued_at": e.minute.Add(-2 * time.Hour), "title": e.tag + "title", "body": e.tag + "body text",
	})
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := ev.WithToken(detectorToken).Signal(context.Background(), caseID, client.Signal{
		Code: "integration_read_surge", Service: "analytics", Environment: "demo",
		IntegrationRef: integration, CredentialRef: credentialRef,
		WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ObservedRequests: syncRequests + crawlRequests, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1,
	})
	if err != nil || id != "E1" {
		e.t.Fatalf("signal = %q, %v", id, err)
	}
}

// addBackfill posts a signed backfill receipt that accounts for the crawl.
func (e *env) addBackfill() {
	e.t.Helper()
	e.postJob(receipt.Receipt{
		JobID: e.tag + "backfill-1", JobKind: receipt.KindBackfill, ApprovedBy: e.tag + "data-team-lead",
		CredentialRef: credentialRef, DatasetScope: e.tag + "analytics.records",
		WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute), RequestRefs: e.crawlRefs,
		CoverageThrough: e.minute.Add(time.Minute), SignedAt: e.minute.Add(time.Minute + 2*time.Second),
	})
}

func (e *env) postJob(r receipt.Receipt) {
	e.t.Helper()
	sig, err := receipt.Sign(schedulerKey, r)
	if err != nil {
		e.t.Fatal(err)
	}
	r.Signature = sig
	e.postEvidence("/v1/scheduler/receipts", schedToken, r)
}

func (e *env) record(n int) string { return fmt.Sprintf("%srec-%05d", e.tag, n) }

func (e *env) window() windowArgs {
	return windowArgs{WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute)}
}

// grant mints a case grant for one job.
func (e *env) grant(jobID string, tools []string) string {
	e.t.Helper()
	token, err := grant.Mint([]byte(grantKey), grant.Claims{
		CaseID: caseID, Role: "investigator", Tools: tools,
		WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + jobID,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return token
}

func (e *env) job(jobID, role string) Job {
	recipe, tools := RecipeActivity, allTools
	if role == RoleGuard {
		recipe, tools = RecipeTriage, []string{toolCompareActivity, toolMatchJobs}
	}
	return Job{
		JobID: jobID, CaseID: caseID, Role: role, Recipe: recipe,
		Signal: Signal{
			Code: "integration_read_surge", EvidenceID: "E1", Service: "analytics", Environment: "demo",
			IntegrationRef: integration, CredentialRef: credentialRef,
			WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
			ObservedRequests: syncRequests + crawlRequests, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1,
		},
		Grant:           e.grant(jobID, tools),
		DeadlineSeconds: 60,
	}
}

// post signs body with signer and sends it to the investigator.
func (e *env) post(signer *wakesig.Signer, body []byte) (int, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.inv.URL+"/v1/jobs/run", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if signer != nil {
		if err := signer.Sign(req, body); err != nil {
			e.t.Fatal(err)
		}
	}
	resp, err := e.inv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, out
}

// run posts a signed job and decodes the 200 result.
func (e *env) run(job Job) (Result, []byte) {
	e.t.Helper()
	body, err := json.Marshal(job)
	if err != nil {
		e.t.Fatal(err)
	}
	status, raw := e.post(e.signer, body)
	if status != http.StatusOK {
		e.t.Fatalf("POST /v1/jobs/run = %d %s", status, raw)
	}
	var res Result
	if err := json.Unmarshal(raw, &res); err != nil {
		e.t.Fatalf("decode result %s: %v", raw, err)
	}
	return res, raw
}

// Scripted model turns.

func call(id, name string, args any) model.ToolCall {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return model.ToolCall{ID: id, Name: name, Arguments: raw}
}

// replayData stands in for a provider's signed reasoning. It must never
// leave the model conversation.
const replayData = `{"reasoning":"REASONINGMARK the crawl looks like theft"}`

func toolTurn(calls ...model.ToolCall) fake.Step {
	return fake.Step{Response: model.Response{
		ToolCalls:  calls,
		StopReason: model.StopToolUse,
		Model:      expertModel,
		Usage:      model.Usage{InputTokens: 1000, OutputTokens: 200},
		Replay:     model.Replay{Provider: "fake", Data: json.RawMessage(replayData)},
	}}
}

// openingTurn calls the opening pair for the signal window.
func (e *env) openingTurn() fake.Step {
	w := e.window()
	return toolTurn(call("c1", toolMatchJobs, w), call("c2", toolCompareActivity, w))
}

// gather calls six evidence tools for the signal window in the two turns
// that the recipe needs, and then takes the given steps.
func (e *env) gather(then ...fake.Step) []fake.Step {
	w := e.window()
	return append([]fake.Step{e.openingTurn(), toolTurn(
		call("c3", toolSummarizeExposure, w),
		call("c4", toolCheckAdvisory, w),
		call("c5", toolIdentityHistory, map[string]any{}),
		call("c6", toolGetDeployment, map[string]any{"at": e.minute.Add(30 * time.Second)}),
	)}, then...)
}

// attackSubmission is a valid report for the attack minute after gather,
// which creates E2 to E7. E2 and E3 are the opening pair in either order.
func attackSubmission() submission {
	return submission{
		Assessment: report.AssessmentSuspectedMisuse,
		Summary:    "No approved job accounts for 30 of 42 requests through analytics-sync. The evidence cannot identify the caller.",
		Observations: []report.Observation{
			{Text: "The credential made 42 requests against a baseline of 12.", Evidence: []string{"E1"}},
			{Text: "30 requests match no approved job, and scheduler coverage is complete.", Evidence: []string{"E2", "E3"}},
		},
		Hypotheses: []report.Hypothesis{
			{Text: "An approved backfill explains the spike.", Status: report.HypothesisContradicted,
				Evidence: []string{"E2"}, WouldDistinguish: "A signed job receipt that lists the crawl requests."},
		},
		Unknowns: []string{"Who sent the requests.", "Whether the caller kept the data."},
		RecommendedAction: report.Action{
			Type: report.ActionReviewSuspension, Rationale: "No approved job explains 30 requests.",
			Impact: "Pausing the connection delays analytics updates.", Evidence: []string{"E2"},
		},
		Attribution: report.Attribution{MatchedRequests: syncRequests, UnmatchedRequests: crawlRequests, Coverage: report.CoverageComplete},
	}
}

func submit(id string, s submission) fake.Step {
	return toolTurn(call(id, toolSubmitReport, s))
}
