package investigator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

func errUnavailable() error {
	return &model.Error{Kind: model.ErrUnavailable, Provider: "openrouter", StatusCode: 503}
}

func TestToolCallsRunOnlyOnToolUse(t *testing.T) {
	p := fake.New(fake.Step{Response: model.Response{
		StopReason: model.StopEndTurn,
		ToolCalls:  []model.ToolCall{{ID: "x1", Name: toolMatchJobs, Arguments: json.RawMessage(`{}`)}},
	}})
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	res, _ := e.run(e.job("job-end-turn-tools", RoleExpert))

	wantFallback(t, res, reasonModelStopped)
	for _, te := range res.Trace {
		if te.Kind == TraceTool {
			t.Fatalf("a tool ran before the fallback: %+v", res.Trace)
		}
		if te.Kind == TraceFallback {
			break
		}
	}
	if res.Usage.ToolCalls != 3 {
		t.Errorf("tool calls = %d, want the 3 of the fallback", res.Usage.ToolCalls)
	}
}

// peakTransport delays each evidence call and records how many ran at once.
type peakTransport struct {
	inFlight, peak atomic.Int32
}

func (pt *peakTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := pt.inFlight.Add(1)
	defer pt.inFlight.Add(-1)
	for {
		p := pt.peak.Load()
		if n <= p || pt.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(40 * time.Millisecond)
	return http.DefaultTransport.RoundTrip(r)
}

func TestEvidenceCallsRunConcurrently(t *testing.T) {
	for name, steps := range map[string]func(e *env) []fake.Step{
		// The second turn asks for more calls than may run at once.
		"model turn": func(e *env) []fake.Step {
			steps := e.gather(submit("s1", attackSubmission()))
			for i := range maxConcurrentTools {
				steps[1].Response.ToolCalls = append(steps[1].Response.ToolCalls,
					call(fmt.Sprintf("d%d", i), toolCompareActivity, e.window()))
			}
			return steps
		},
		"fallback": func(e *env) []fake.Step { return []fake.Step{{Err: errUnavailable()}} },
	} {
		t.Run(name, func(t *testing.T) {
			pt := &peakTransport{}
			p := fake.New()
			e := newEnv(t, setup{provider: p, evidenceHTTP: &http.Client{Transport: pt}})
			e.seedAttack()
			p.Push(steps(e)...)

			res, raw := e.run(e.job("job-concurrent", RoleExpert))

			if res.Report == nil {
				t.Fatalf("result = %s", raw)
			}
			if got := pt.peak.Load(); got < 2 || got > maxConcurrentTools {
				t.Errorf("peak concurrent evidence calls = %d, want 2 to %d", got, maxConcurrentTools)
			}
		})
	}
}

func TestDeniedRequiredToolDoesNotCount(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.openingTurn(), submit("s1", attackSubmission()))
	job := e.job("job-denied", RoleExpert)
	job.Grant = e.grant("job-denied", []string{toolCompareActivity, toolSummarizeExposure, toolCheckAdvisory})

	res, _ := e.run(job)

	results := lastResults(t, p.Requests()[2])
	var msg struct {
		Missing []string `json:"missing"`
	}
	if len(results) != 1 || json.Unmarshal(results[0].Content, &msg) != nil || !slices.Equal(msg.Missing, []string{toolMatchJobs, toolSummarizeExposure, toolCheckAdvisory}) {
		t.Errorf("submission answer = %+v", results)
	}
	wantFallback(t, res, reasonModelError)
	if res.Report.Assessment != report.AssessmentInsufficientEvidence || res.Report.Attribution.Coverage != report.CoverageNone {
		t.Errorf("report = %+v", res.Report)
	}
}

func TestJobOutlivesACallerThatHangsUp(t *testing.T) {
	gate := newGate()
	e := newEnv(t, setup{provider: gate})
	e.seedAttack()
	body := mustJSON(t, e.job("job-hangup", RoleExpert))

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.inv.URL+"/v1/jobs/run", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.signer.Sign(req, body); err != nil {
		t.Fatal(err)
	}
	hungUp := make(chan struct{})
	go func() {
		defer close(hungUp)
		if resp, err := e.inv.Client().Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-gate.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the job did not reach the model")
	}
	cancel()
	<-hungUp
	close(gate.release)

	var res Result
	for range 200 {
		status, raw := e.post(e.signer, body)
		if status == http.StatusConflict {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		if status != http.StatusOK || json.Unmarshal(raw, &res) != nil {
			t.Fatalf("retry = %d %s", status, raw)
		}
		break
	}
	if res.Status != StatusNeedsHuman || res.Report == nil || res.Usage.ToolCalls != 3 {
		t.Errorf("stored result = %+v", res)
	}
	// One job sends the outage call and its retries.
	if n := gate.calls.Load(); n != 1+maxModelRetries {
		t.Errorf("the model was called %d times, want %d; the retry must get the stored result", n, 1+maxModelRetries)
	}
}

func TestRejectedCallsShareOneTraceEntry(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(toolTurn(
		call("r1", "read_source_excerpt", map[string]any{}),
		call("r2", toolMatchJobs, map[string]any{"window_start": "yesterday"}),
		call("r3", toolCompareActivity, e.window()),
		call("r4", "shell", map[string]any{"cmd": "id"}),
	), fake.Step{Err: errUnavailable()})

	res, _ := e.run(e.job("job-rejected", RoleExpert))

	var rejected []TraceEntry
	for _, te := range entries(res, TraceTool) {
		if te.Status == "rejected" {
			rejected = append(rejected, te)
		}
	}
	if len(rejected) != 1 || rejected[0].Name != "rejected_calls" || rejected[0].Detail != "count=3 invalid_args=1 unknown_tool=2" {
		t.Errorf("rejected trace = %+v", rejected)
	}
	for _, te := range res.Trace {
		if strings.Contains(te.Name+te.Detail, "shell") || strings.Contains(te.Name+te.Detail, "read_source") {
			t.Errorf("a model-chosen tool name reached the trace: %+v", te)
		}
	}
}

func TestModelErrorsLogOnlyTheirKind(t *testing.T) {
	refused := &model.Error{Kind: model.ErrRefused, Provider: "anthropic", StatusCode: 200, Category: "cyber",
		Message: "REFUSALTEXT this looks like an attack plan"}
	p := fake.New(fake.Step{Err: refused})
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	e.run(e.job("job-refused", RoleExpert))

	logs := e.logs.String()
	if strings.Contains(logs, "REFUSALTEXT") {
		t.Error("the refusal text reached the log")
	}
	if !strings.Contains(logs, "error_kind=refused") {
		t.Errorf("the log lacks the error kind:\n%s", logs)
	}
}

func TestInvalidRequestCostsNothing(t *testing.T) {
	p := fake.New(fake.Step{Err: &model.Error{Kind: model.ErrInvalidRequest}})
	e := newEnv(t, setup{provider: p})
	e.seedAttack()

	res, _ := e.run(e.job("job-invalid-request", RoleExpert))

	if res.Usage.CostUSD != 0 {
		t.Errorf("cost = %v; a request that never left the process must not keep its reservation", res.Usage.CostUSD)
	}
}

func TestFallbackModelDoublesTheReservationAndPricesHigh(t *testing.T) {
	const fallbackModel = "claude-opus-5"
	p := fake.New()
	e := newEnv(t, setup{provider: p, editConfig: func(c *Config) {
		c.Model.Provider = ProviderAnthropic
		c.Model.Fallbacks = map[string]string{expertModel: fallbackModel}
		c.Model.Prices[fallbackModel] = model.Price{InputPerMTok: 5, OutputPerMTok: 25}
	}})
	e.seedAttack()

	j := e.svc.newJobRun(e.job("job-reserve", RoleExpert))
	req := model.Request{Model: expertModel, System: expertPrompt, MaxOutputTokens: expertMaxOutputTokens,
		Messages: []model.Message{{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: "signal"}}}}}
	primary := model.EstimateMaxCost(req, model.Price{InputPerMTok: 4, OutputPerMTok: 20})
	fallback := model.EstimateMaxCost(req, model.Price{InputPerMTok: 5, OutputPerMTok: 25})
	if got := j.reserve(req); got != primary+fallback {
		t.Errorf("reserve = %v, want %v + %v", got, primary, fallback)
	}

	p.Push(e.gather(submit("s1", attackSubmission()))...)
	res, _ := e.run(e.job("job-fallback-price", RoleExpert))
	// Each call reports 1000 input and 200 output tokens without a cost.
	if want := 3 * (1000*5.0 + 200*25.0) / 1e6; res.Usage.CostUSD < want-1e-12 || res.Usage.CostUSD > want+1e-12 {
		t.Errorf("cost = %v, want %v at the fallback model's higher price", res.Usage.CostUSD, want)
	}
}

func TestReplayedRequestAfterRestartIsRefused(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gather(submit("s1", attackSubmission()))...)
	body := mustJSON(t, e.job("job-replay", RoleExpert))
	req, err := http.NewRequest(http.MethodPost, e.inv.URL+"/v1/jobs/run", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.signer.Sign(req, body); err != nil {
		t.Fatal(err)
	}
	signed := req.Header.Clone()
	send := func() int {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, e.inv.URL+"/v1/jobs/run", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header = signed.Clone()
		resp, err := e.inv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if status := send(); status != http.StatusOK {
		t.Fatalf("first send = %d", status)
	}
	e.start(fake.New())
	if status := send(); status != http.StatusUnauthorized {
		t.Errorf("replay after a restart = %d, want 401", status)
	}
}

func TestNonceFileFailureAnswers503(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	if err := e.svc.nonces.Close(); err != nil {
		t.Fatal(err)
	}
	status, raw := e.post(e.signer, mustJSON(t, e.job("job-no-disk", RoleExpert)))
	if status != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"error_code":"state_unavailable"`) {
		t.Errorf("got %d %s, want 503 state_unavailable", status, raw)
	}
	if len(p.Requests()) != 0 {
		t.Error("the job ran without a durable nonce")
	}
}

func TestUnusableStateDirStopsStartup(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, setup{})
	cfg := e.cfg
	cfg.StateDir = notADir
	_, err := newService(context.Background(), cfg, deps{resolver: noConnector{}, clock: clock.System{}, log: e.svc.log})
	if err == nil || !strings.Contains(err.Error(), "state_dir") {
		t.Fatalf("newService = %v, want a state_dir error", err)
	}
}
