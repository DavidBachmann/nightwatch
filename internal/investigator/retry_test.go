package investigator

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/model/openrouter"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// routerStep is one answer of the fake OpenRouter endpoint: an error
// status, or the reply of a scripted turn.
type routerStep struct {
	status     int
	retryAfter string
	reply      fake.Step
}

func failWith(status int, retryAfter string) routerStep {
	return routerStep{status: status, retryAfter: retryAfter}
}

// fakeRouter answers OpenRouter chat completions from a script, so that
// the real adapter reads each status and Retry-After header.
type fakeRouter struct {
	mu    sync.Mutex
	steps []routerStep
	calls int
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	f.calls++
	var s routerStep
	if len(f.steps) > 0 {
		s, f.steps = f.steps[0], f.steps[1:]
	} else {
		// 400 is not retried, so a short script fails the test plainly.
		s = failWith(http.StatusBadRequest, "")
	}
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if s.status != 0 {
		if s.retryAfter != "" {
			w.Header().Set("Retry-After", s.retryAfter)
		}
		w.WriteHeader(s.status)
		fmt.Fprintf(w, `{"error":{"code":%d,"message":"scripted failure"}}`, s.status)
		return
	}
	json.NewEncoder(w).Encode(routerReply(s.reply.Response))
}

func (f *fakeRouter) push(steps ...routerStep) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.steps = append(f.steps, steps...)
}

// reply pushes one reply for each scripted turn.
func (f *fakeRouter) reply(turns ...fake.Step) {
	for _, s := range turns {
		f.push(routerStep{reply: s})
	}
}

func (f *fakeRouter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// routerReply encodes a scripted tool turn as an OpenRouter reply.
func routerReply(r model.Response) map[string]any {
	calls := []map[string]any{}
	for _, c := range r.ToolCalls {
		calls = append(calls, map[string]any{"id": c.ID, "type": "function",
			"function": map[string]any{"name": c.Name, "arguments": string(c.Arguments)}})
	}
	return map[string]any{
		"model": r.Model,
		"choices": []any{map[string]any{"finish_reason": "tool_calls",
			"message": map[string]any{"content": nil, "tool_calls": calls}}},
		"usage": map[string]any{"prompt_tokens": r.Usage.InputTokens, "completion_tokens": r.Usage.OutputTokens},
	}
}

// newRouterEnv starts the fake OpenRouter endpoint and an investigator that
// calls it through the real adapter. The script needs the env, so the
// caller pushes the steps after this returns.
func newRouterEnv(t *testing.T, st setup) (*env, *fakeRouter) {
	t.Helper()
	router := &fakeRouter{}
	srv := httptest.NewTLSServer(router)
	t.Cleanup(srv.Close)
	p, err := openrouter.New(openrouter.Config{BaseURL: srv.URL, Mode: connector.ModeDev, APIKey: "test-key", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	st.provider = p
	e := newEnv(t, st)
	e.seedAttack()
	return e, router
}

func wantWaits(t *testing.T, e *env, want ...time.Duration) {
	t.Helper()
	if got := e.waits.all(); !slices.Equal(got, want) {
		t.Errorf("waits = %v, want %v", got, want)
	}
}

func wantModelTrace(t *testing.T, res Result, want ...string) {
	t.Helper()
	if got := statuses(entries(res, TraceModel)); !slices.Equal(got, want) {
		t.Errorf("model trace = %v, want %v", got, want)
	}
}

func wantModelReport(t *testing.T, res Result, raw []byte) {
	t.Helper()
	if res.Status != StatusReported || res.Report == nil || res.Report.Source != report.SourceModel || len(entries(res, TraceFallback)) != 0 {
		t.Fatalf("result = %s, want the model's report and no fallback", raw)
	}
}

// One 429 with Retry-After: 1 costs one wait of a second. The retry is not
// another model call of the recipe, and the 429 costs nothing.
func TestRateLimitedCallIsRetried(t *testing.T) {
	e, router := newRouterEnv(t, setup{})
	router.push(failWith(http.StatusTooManyRequests, "1"))
	router.reply(e.gather(submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-429-once", RoleExpert))

	wantModelReport(t, res, raw)
	wantModelTrace(t, res, "rate_limited", "retry", "tool_use", "tool_use", "tool_use")
	wantWaits(t, e, time.Second)
	if retry := entries(res, TraceModel)[1]; retry.Name != expertModel || retry.Detail != "wait_ms=1000" {
		t.Errorf("retry entry = %+v", retry)
	}
	want := testPrices(expertModel, guardModel)[expertModel].Cost(3000, 600)
	if u := res.Usage; u.ModelCalls != 3 || u.InputTokens != 3000 || u.OutputTokens != 600 || math.Abs(u.CostUSD-want) > 1e-12 {
		t.Errorf("usage = %+v, want 3 model calls that cost $%f", u, want)
	}
	if n := router.count(); n != 4 {
		t.Errorf("router got %d requests, want 4", n)
	}
	if logs := e.logs.String(); !strings.Contains(logs, `msg="retrying model call"`) || strings.Contains(logs, `msg="model call failed"`) {
		t.Errorf("logs = %s", logs)
	}
}

// Three 429s without Retry-After use both retries, after 2 and 5 seconds.
// The job then falls back with model_error and logs one failed call.
func TestRateLimitsRunOut(t *testing.T) {
	e, router := newRouterEnv(t, setup{})
	limited := failWith(http.StatusTooManyRequests, "")
	router.push(limited, limited, limited)

	res, _ := e.run(e.job("job-429-thrice", RoleExpert))

	wantFallback(t, res, reasonModelError)
	wantModelTrace(t, res, "rate_limited", "retry", "rate_limited", "retry", "rate_limited")
	wantWaits(t, e, 2*time.Second, 5*time.Second)
	if u := res.Usage; u.ModelCalls != 1 || u.CostUSD != 0 || u.ToolCalls != 3 {
		t.Errorf("usage = %+v, want one model call that cost nothing and the fallback's 3 tool calls", u)
	}
	if n := router.count(); n != 3 {
		t.Errorf("router got %d requests, want 3", n)
	}
	logs := e.logs.String()
	if strings.Count(logs, `msg="retrying model call"`) != 2 || strings.Count(logs, `msg="model call failed"`) != 1 ||
		!strings.Contains(logs, `msg="model call failed" job_id=job-429-thrice model=`+expertModel+` error_kind=rate_limited status_code=429`) {
		t.Errorf("logs = %s", logs)
	}
}

func TestRetryWaitIsCapped(t *testing.T) {
	e, router := newRouterEnv(t, setup{})
	router.push(failWith(http.StatusTooManyRequests, "120"))
	router.reply(e.gather(submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-429-capped", RoleExpert))

	wantModelReport(t, res, raw)
	wantWaits(t, e, maxRetryWait)
}

// A 30-second job gives the model 15 seconds. The capped wait of 20 seconds
// would cross that line, so the job falls back at once, with the real
// sleep in place.
func TestRetryNeverWaitsIntoTheFallbackTime(t *testing.T) {
	e, router := newRouterEnv(t, setup{sleep: sleepContext})
	router.push(failWith(http.StatusTooManyRequests, "120"))
	job := e.job("job-429-late", RoleExpert)
	job.DeadlineSeconds = 30

	start := time.Now()
	res, _ := e.run(job)

	wantFallback(t, res, reasonModelError)
	wantModelTrace(t, res, "rate_limited")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("job took %s; it must not wait", d)
	}
	if n := router.count(); n != 1 || res.Usage.ToolCalls != 3 {
		t.Errorf("router got %d requests, tool calls %d; want 1 and the fallback's 3", n, res.Usage.ToolCalls)
	}
}

// A 10-second job gives the model 5 seconds: room for the first wait of 2
// seconds, but not for the second of 5.
func TestSecondRetryStopsAtTheFallbackTime(t *testing.T) {
	e, router := newRouterEnv(t, setup{})
	down := failWith(http.StatusServiceUnavailable, "")
	router.push(down, down, down)
	job := e.job("job-503-late", RoleExpert)
	job.DeadlineSeconds = 10

	res, _ := e.run(job)

	wantFallback(t, res, reasonModelError)
	wantModelTrace(t, res, "unavailable", "retry", "unavailable")
	wantWaits(t, e, 2*time.Second)
}

func TestUnavailableIsRetried(t *testing.T) {
	e, router := newRouterEnv(t, setup{})
	router.push(failWith(http.StatusServiceUnavailable, ""))
	router.reply(e.gather(submit("s1", attackSubmission()))...)

	res, raw := e.run(e.job("job-503-once", RoleExpert))

	wantModelReport(t, res, raw)
	wantModelTrace(t, res, "unavailable", "retry", "tool_use", "tool_use", "tool_use")
	wantWaits(t, e, 2*time.Second)
	if res.Usage.ModelCalls != 3 {
		t.Errorf("usage = %+v, want 3 model calls", res.Usage)
	}
}

func TestRejectedCallsAreNotRetried(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			e, router := newRouterEnv(t, setup{})
			router.push(failWith(status, "1"))
			router.reply(e.gather()...)

			res, _ := e.run(e.job("job-rejected", RoleExpert))

			wantFallback(t, res, reasonModelError)
			wantModelTrace(t, res, "rejected")
			wantWaits(t, e)
			if n := router.count(); n != 1 {
				t.Errorf("router got %d requests, want 1", n)
			}
			// A rejected request may have been billed, so it keeps its
			// reservation.
			if res.Usage.CostUSD <= 0 {
				t.Errorf("cost = %v, want the reservation", res.Usage.CostUSD)
			}
		})
	}
}

// A retry needs the budget for another attempt. A 503 keeps its
// reservation, so a cap of one and a half reservations allows no retry.
func TestRetryNeedsTheBudget(t *testing.T) {
	probe, router := newRouterEnv(t, setup{})
	router.push(failWith(http.StatusBadRequest, ""))
	res, _ := probe.run(probe.job("job-probe", RoleExpert))
	reserved := res.Usage.CostUSD
	if reserved <= 0 {
		t.Fatalf("reservation = %v", reserved)
	}

	e, router := newRouterEnv(t, setup{editConfig: func(c *Config) { c.CostCapUSD = 1.5 * reserved }})
	down := failWith(http.StatusServiceUnavailable, "")
	router.push(down, down)

	res, _ = e.run(e.job("job-503-budget", RoleExpert))

	wantFallback(t, res, reasonModelError)
	wantModelTrace(t, res, "unavailable")
	wantWaits(t, e)
	if n := router.count(); n != 1 {
		t.Errorf("router got %d requests, want 1", n)
	}
}

// A wait that the job's context ends falls back with the deadline as its
// reason, in time for the fallback. The stand-in sleep ignores the
// duration and returns only when the context ends.
func TestRetryWaitEndsWithTheContext(t *testing.T) {
	untilDone := func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	e, router := newRouterEnv(t, setup{sleep: untilDone})
	router.push(failWith(http.StatusTooManyRequests, "1"))
	router.reply(e.gather()...)
	job := e.job("job-429-cut", RoleExpert)
	job.DeadlineSeconds = 4

	start := time.Now()
	res, _ := e.run(job)

	wantFallback(t, res, reasonDeadline)
	wantModelTrace(t, res, "rate_limited")
	if d := time.Since(start); d > 4*time.Second || res.Usage.ToolCalls != 3 {
		t.Errorf("job took %s with %d tool calls; want the fallback within the deadline", d, res.Usage.ToolCalls)
	}
}

func TestSleepContextEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleepContext(ctx, time.Hour); err != context.Canceled || time.Since(start) > time.Second {
		t.Errorf("sleepContext = %v after %s, want context.Canceled at once", err, time.Since(start))
	}
	if err := sleepContext(context.Background(), time.Millisecond); err != nil {
		t.Errorf("sleepContext = %v, want nil", err)
	}
}

// A stand-in provider that never recovers turns retries off.
func TestNoModelRetry(t *testing.T) {
	e, router := newRouterEnv(t, setup{noModelRetry: true})
	router.push(failWith(http.StatusServiceUnavailable, ""))
	router.reply(e.gather()...)

	res, _ := e.run(e.job("job-no-retry", RoleExpert))

	wantFallback(t, res, reasonModelError)
	wantModelTrace(t, res, "unavailable")
	wantWaits(t, e)
	if n := router.count(); n != 1 {
		t.Errorf("router got %d requests, want 1", n)
	}
}
