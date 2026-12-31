package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// stub serves one handler and records what reached it.
func stub(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func newClient(t *testing.T, base string, edit ...func(*Config)) *Client {
	t.Helper()
	cfg := Config{BaseURL: base}
	for _, e := range edit {
		e(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const envelopeOK = `{"status":"ok","evidence_id":"E6","collected_at":"2026-12-27T03:43:12Z","coverage":"complete","truncated":false,
	"data":{"matched_requests":12,"unmatched_requests":847,"coverage":"complete","job_refs":["J1"]},"gaps":[],"error_code":""}`

func TestToolSendsGrantAndDecodesEnvelope(t *testing.T) {
	var got struct {
		path, auth, contentType string
		body                    map[string]json.RawMessage
	}
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		got.path, got.auth, got.contentType = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		json.NewDecoder(r.Body).Decode(&got.body)
		io.WriteString(w, envelopeOK)
	})
	c := newClient(t, srv.URL+"/").WithToken("grant-token")
	env, err := c.Tool(context.Background(), "match_jobs", "NW-42", json.RawMessage(`{"window_start":"2026-12-27T03:41:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/v1/tools/match_jobs" || got.auth != "Bearer grant-token" || got.contentType != "application/json" {
		t.Errorf("request = %+v", got)
	}
	if string(got.body["case_id"]) != `"NW-42"` || string(got.body["args"]) != `{"window_start":"2026-12-27T03:41:00Z"}` {
		t.Errorf("body = %s %s", got.body["case_id"], got.body["args"])
	}
	if env.Status != "ok" || env.EvidenceID != "E6" || env.Coverage != "complete" ||
		!env.CollectedAt.Equal(time.Date(2026, 12, 27, 3, 43, 12, 0, time.UTC)) || !strings.Contains(string(env.Data), `"job_refs":["J1"]`) {
		t.Errorf("envelope = %+v", env)
	}
}

func TestToolSendsEmptyArgsAsObject(t *testing.T) {
	var args string
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		args = string(body["args"])
		io.WriteString(w, envelopeOK)
	})
	if _, err := newClient(t, srv.URL).Tool(context.Background(), "get_identity_history", "NW-42", nil); err != nil {
		t.Fatal(err)
	}
	if args != "{}" {
		t.Errorf("args = %s, want {}", args)
	}
}

func TestToolReturnsEnvelopeForRefusals(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"status":"denied","evidence_id":"E7","coverage":"not_applicable","data":{},
			"gaps":[{"code":"tool_not_granted","detail":"The grant does not allow this tool."}],"error_code":"tool_not_granted"}`)
	})
	env, err := newClient(t, srv.URL).Tool(context.Background(), "get_deployment", "NW-42", nil)
	if err != nil {
		t.Fatal(err)
	}
	if env.Status != "denied" || env.ErrorCode != "tool_not_granted" || len(env.Gaps) != 1 || env.Gaps[0].Code != "tool_not_granted" {
		t.Errorf("envelope = %+v", env)
	}
}

func TestToolRejectsResponsesThatAreNotEnvelopes(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"error body": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"missing token","code":"unauthenticated"}`)
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, `<html>bad gateway</html>`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := stub(t, h)
			_, err := newClient(t, srv.URL).Tool(context.Background(), "match_jobs", "NW-42", nil)
			var se *StatusError
			if !errors.As(err, &se) {
				t.Fatalf("err = %v, want *StatusError", err)
			}
		})
	}
}

func TestNeverFollowsRedirects(t *testing.T) {
	var followed atomic.Bool
	target := stub(t, func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
		io.WriteString(w, envelopeOK)
	})
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/tools/match_jobs", http.StatusTemporaryRedirect)
	})
	_, err := newClient(t, srv.URL).WithToken("grant").Tool(context.Background(), "match_jobs", "NW-42", nil)
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v, want a redirect StatusError", err)
	}
	if followed.Load() {
		t.Error("the client followed the redirect")
	}
}

func TestBoundsTheResponseBody(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"status":"ok","data":"`+strings.Repeat("x", 2048)+`"}`)
	})
	c := newClient(t, srv.URL, func(c *Config) { c.MaxResponseBytes = 1024 })
	if _, err := c.Tool(context.Background(), "match_jobs", "NW-42", nil); err == nil || !strings.Contains(err.Error(), "larger than 1024 bytes") {
		t.Fatalf("err = %v", err)
	}
}

func TestTimesOutEachCall(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c := newClient(t, srv.URL, func(c *Config) { c.Timeout = 50 * time.Millisecond })
	start := time.Now()
	_, err := c.Tool(context.Background(), "match_jobs", "NW-42", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("call took %s", d)
	}
}

// TestOwnershipHistoryOutlivesTheTimeout holds every call longer than the
// timeout. Only ownership_history gets an answer, because the service may
// hold that call for its history wait.
func TestOwnershipHistoryOutlivesTheTimeout(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
			io.WriteString(w, `{"status":"ok","coverage":"complete","data":{}}`)
		case <-r.Context().Done():
		}
	})
	c := newClient(t, srv.URL, func(c *Config) { c.Timeout = 50 * time.Millisecond })
	if env, err := c.Tool(context.Background(), "ownership_history", "NW-42", nil); err != nil || env.Coverage != "complete" {
		t.Errorf("ownership_history = %+v, %v; want the held answer", env, err)
	}
	if _, err := c.Tool(context.Background(), "compare_activity", "NW-42", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("compare_activity err = %v, want a deadline error", err)
	}
}

func TestRejectsBadInputBeforeAnyRequest(t *testing.T) {
	var calls atomic.Int32
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) })
	c := newClient(t, srv.URL)
	ctx := context.Background()
	if _, err := c.Tool(ctx, "../operator", "NW-42", nil); err == nil {
		t.Error("a bad tool name passed")
	}
	if _, err := c.Tool(ctx, "match_jobs", "NW-42/../x", nil); err == nil {
		t.Error("a bad case ID passed")
	}
	if _, err := c.Tool(ctx, "match_jobs", "NW-42", json.RawMessage(`{"a":`)); err == nil {
		t.Error("invalid args passed")
	}
	if _, err := c.Evidence(ctx, "?x"); err == nil {
		t.Error("a bad case ID passed Evidence")
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests reached the server", calls.Load())
	}
}

func TestNewChecksTheBaseURL(t *testing.T) {
	for _, raw := range []string{"", "nightwatch-evidence.flycast:8080", "ftp://host", "http://user:pw@host", "http://host?x=1", "http://host#f"} {
		if _, err := New(Config{BaseURL: raw}); err == nil {
			t.Errorf("New(%q) succeeded", raw)
		}
	}
	if _, err := New(Config{BaseURL: "http://nightwatch-evidence.flycast:8080"}); err != nil {
		t.Errorf("New with the evidence URL: %v", err)
	}
}

func TestDefaultTransportUsesNoProxy(t *testing.T) {
	c := newClient(t, "http://nightwatch-evidence.flycast:8080")
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %T with proxy set", c.http.Transport)
	}
}

// SessionSource escapes the service and the environment into the query,
// sends the detector's token and decodes the health. An error status keeps
// only the service's error code.
func TestSessionSourceAsksWithTheQuery(t *testing.T) {
	var query, auth string
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		query, auth = r.URL.RawQuery, r.Header.Get("Authorization")
		if r.URL.Path != "/v1/session-source" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, `{"service":"nw demo","environment":"prod&x","bound":true,"source":"demo-app","delivery":"current",
			"delivered_through":"2026-12-29T20:00:00Z","requests":3,"requests_with_record_refs":2,"checked_at":"2026-12-29T20:00:30Z"}`)
	})
	got, err := newClient(t, srv.URL).WithToken("detector-token").SessionSource(context.Background(), "nw demo", "prod&x")
	if err != nil {
		t.Fatal(err)
	}
	if query != "environment=prod%26x&service=nw+demo" || auth != "Bearer detector-token" {
		t.Errorf("query %q, auth %q", query, auth)
	}
	if !got.Bound || got.Source != "demo-app" || got.Delivery != "current" || got.DeliveredThrough == nil || got.Requests != 3 ||
		got.WithRecordRefs != 2 || got.RunFrom != nil {
		t.Errorf("health = %+v", got)
	}

	down := stub(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, `{"error":"storage unavailable","code":"storage_unavailable"}`)
	})
	var se *StatusError
	if _, err := newClient(t, down.URL).SessionSource(context.Background(), "a", "b"); !errors.As(err, &se) ||
		se.StatusCode != http.StatusServiceUnavailable || se.Code != "storage_unavailable" {
		t.Errorf("error = %v, want a 503 status error", err)
	}
}

func TestSignalPostsAndReturnsEvidenceID(t *testing.T) {
	var got Signal
	var path, auth string
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&got)
		io.WriteString(w, `{"evidence_id":"E1"}`)
	})
	start := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	sig := Signal{Code: "integration_read_surge", Service: "analytics", Environment: "demo",
		IntegrationRef: "analytics-sync", CredentialRef: "cred-17", WindowStart: start, WindowEnd: start.Add(time.Minute),
		ObservedRequests: 859, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1}
	id, err := newClient(t, srv.URL).WithToken("detector-token").Signal(context.Background(), "NW-42", sig)
	if err != nil {
		t.Fatal(err)
	}
	if id != "E1" || path != "/v1/cases/NW-42/signals" || auth != "Bearer detector-token" || got != sig {
		t.Errorf("id %s, path %s, auth %s, body %+v", id, path, auth, got)
	}
}

func TestSignalReturnsServiceErrorCode(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		io.WriteString(w, `{"error":"the case already has a different signal","code":"signal_conflict"}`)
	})
	_, err := newClient(t, srv.URL).Signal(context.Background(), "NW-42", Signal{})
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusConflict || se.Code != "signal_conflict" {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "different signal") {
		t.Errorf("error carries the service message: %v", err)
	}
}

func TestEvidenceListsRows(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/cases/NW-42/evidence" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		io.WriteString(w, `{"case_id":"NW-42","evidence":[
			{"case_id":"NW-42","evidence_id":"E1","kind":"signal","status":"ok","gaps":[],"strict":{},"operator":{"signal":{}}},
			{"case_id":"NW-42","evidence_id":"E2","kind":"tool","tool":"match_jobs","status":"ok","gaps":[],"strict":{"matched_requests":12},"operator":{"jobs":[]}}]}`)
	})
	rows, err := newClient(t, srv.URL).WithToken("detector-token").Evidence(context.Background(), "NW-42")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[1].Tool != "match_jobs" || string(rows[1].Strict) != `{"matched_requests":12}` {
		t.Errorf("rows = %+v", rows)
	}
}

func TestToolWithOriginSendsTheOrigin(t *testing.T) {
	var bodies []map[string]json.RawMessage
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		io.WriteString(w, envelopeOK)
	})
	c := newClient(t, srv.URL).WithToken("grant")
	origin := &Origin{Turn: 2, Initiator: "model", Need: "optional", Prompt: "expert.v6"}
	if _, err := c.ToolWithOrigin(context.Background(), "get_deployment", "NW-42", nil, origin); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tool(context.Background(), "match_jobs", "NW-42", nil); err != nil {
		t.Fatal(err)
	}
	if got := string(bodies[0]["origin"]); got != `{"turn":2,"initiator":"model","need":"optional","prompt":"expert.v6"}` {
		t.Errorf("origin = %s", got)
	}
	if _, ok := bodies[1]["origin"]; ok {
		t.Errorf("Tool sent an origin: %s", bodies[1]["origin"])
	}
}

func TestEvidenceReadsTheOrigin(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"case_id":"NW-42","evidence":[
			{"case_id":"NW-42","evidence_id":"E1","kind":"signal","status":"ok","gaps":[],"strict":{},"operator":{}},
			{"case_id":"NW-42","evidence_id":"E2","kind":"tool","tool":"get_deployment","status":"ok","gaps":[],
			 "origin":{"turn":0,"initiator":"fallback","need":"required","prompt":"expert.v5"},"strict":{},"operator":{}}]}`)
	})
	rows, err := newClient(t, srv.URL).WithToken("detector-token").Evidence(context.Background(), "NW-42")
	if err != nil {
		t.Fatal(err)
	}
	want := Origin{Initiator: "fallback", Need: "required", Prompt: "expert.v5"}
	if len(rows) != 2 || rows[0].Origin != nil || rows[1].Origin == nil || *rows[1].Origin != want {
		t.Errorf("rows = %+v", rows)
	}
}

// The Fly proxy can answer 502 or 503 while the evidence Machine stops or
// starts, so Wake asks again until the service answers.
func TestWakeWaitsForTheServiceToStart(t *testing.T) {
	var calls atomic.Int32
	srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/healthz" {
			t.Errorf("Wake sent %s %s", r.Method, r.URL.Path)
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			io.WriteString(w, `{"status":"ok"}`)
		}
	})
	if err := newClient(t, srv.URL).Wake(context.Background()); err != nil || calls.Load() != 3 {
		t.Errorf("Wake = %v after %d calls, want success on the third", err, calls.Load())
	}
}

// The Timeout of the client bounds a query, not the start of the service.
func TestWakeOutlastsTheTimeoutOfACall(t *testing.T) {
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request) { time.Sleep(100 * time.Millisecond) })
	c := newClient(t, srv.URL, func(cfg *Config) { cfg.Timeout = 10 * time.Millisecond })
	if err := c.Wake(context.Background()); err != nil {
		t.Errorf("Wake = %v", err)
	}
}

func TestWakeEnds(t *testing.T) {
	var status atomic.Int32
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(status.Load())) })
	c := newClient(t, srv.URL)
	var se *StatusError

	status.Store(http.StatusNotFound)
	if err := c.Wake(context.Background()); !errors.As(err, &se) || se.StatusCode != http.StatusNotFound {
		t.Errorf("Wake on 404 = %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.Wake(ctx); !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("Wake with an ended context = %v", err)
	}
}

// A refused or reset connection does not end the wait.
func TestWakeRetriesALostConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	woken := make(chan error, 1)
	c := newClient(t, "http://"+addr)
	go func() { woken <- c.Wake(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	if ln, err = net.Listen("tcp", addr); err != nil {
		t.Skipf("another process took %s: %v", addr, err)
	}
	var calls atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			conn, _, _ := http.NewResponseController(w).Hijack()
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close()
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	if err := <-woken; err != nil || calls.Load() != 2 {
		t.Errorf("Wake = %v after %d answered calls, want success on the second", err, calls.Load())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	srv.Close()
	if err := c.Wake(ctx); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("Wake with an ended context = %v, want the refused connection", err)
	}
}

// The Machine can stop between two calls, so a call survives one failure
// of the Fly proxy. A tool call may not run twice, so it survives only a 503,
// which says that no Machine got it.
func TestCallsSurviveAFailureOfTheProxy(t *testing.T) {
	ctx := context.Background()
	const signal = `{"evidence_id":"E1"}`
	calls := map[string]struct {
		answer string
		call   func(*Client) error
		on502  bool
	}{
		"evidence":       {`{"evidence":[]}`, func(c *Client) error { _, err := c.Evidence(ctx, "NW-42"); return err }, true},
		"signal":         {signal, func(c *Client) error { _, err := c.Signal(ctx, "NW-42", Signal{}); return err }, true},
		"request set":    {"", func(c *Client) error { return c.RequestSet(ctx, "NW-42", requestset.Set{}) }, true},
		"request check":  {signal, func(c *Client) error { _, err := c.CheckRequests(ctx, "NW-42", RequestCheck{}); return err }, true},
		"link check":     {signal, func(c *Client) error { _, err := c.CheckLink(ctx, "NW-42", LinkCheck{}); return err }, true},
		"session source": {`{}`, func(c *Client) error { _, err := c.SessionSource(ctx, "a", "b"); return err }, true},
		"tool":           {envelopeOK, func(c *Client) error { _, err := c.Tool(ctx, "match_jobs", "NW-42", nil); return err }, false},
	}
	for name, tt := range calls {
		for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable} {
			t.Run(fmt.Sprintf("%s after %d", name, status), func(t *testing.T) {
				t.Parallel()
				var bodies []string
				srv := stub(t, func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					bodies = append(bodies, string(b))
					switch {
					case len(bodies) == 1:
						w.WriteHeader(status)
					case tt.answer == "":
						w.WriteHeader(http.StatusNoContent)
					default:
						io.WriteString(w, tt.answer)
					}
				})
				err := tt.call(newClient(t, srv.URL))
				want := 2
				if status == http.StatusBadGateway && !tt.on502 {
					want = 1
				}
				if (err == nil) != (want == 2) || len(bodies) != want {
					t.Errorf("err = %v after %d requests, want %d", err, len(bodies), want)
				}
				if len(bodies) == 2 && bodies[0] != bodies[1] {
					t.Errorf("the retry sent %q, not %q", bodies[1], bodies[0])
				}
			})
		}
	}
}

// The service's own 503 is an answer, and the retries end with the call's
// timeout.
func TestTheServicesOwnFailureIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	own := stub(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, `{"error":"storage unavailable","code":"storage_unavailable"}`)
	})
	var se *StatusError
	if _, err := newClient(t, own.URL).Evidence(context.Background(), "NW-42"); !errors.As(err, &se) || se.Code != "storage_unavailable" || calls.Load() != 1 {
		t.Errorf("err = %v after %d requests, want storage_unavailable after one", err, calls.Load())
	}
	down := stub(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	c := newClient(t, down.URL, func(cfg *Config) { cfg.Timeout = 50 * time.Millisecond })
	if _, err := c.Evidence(context.Background(), "NW-42"); !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("err = %v, want the 503 when the time is up", err)
	}
}
