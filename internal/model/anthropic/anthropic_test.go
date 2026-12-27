package anthropic

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
)

const (
	gatewayBase = "http://sprite.internal/v1/gateway/anthropic/conn_test"
	gatewayPath = "/v1/gateway/anthropic/conn_test/v1/messages"
)

// setCredentialEnv fills every variable that the SDK would read by default.
// None of them may reach a request.
func setCredentialEnv(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "token-from-env")
	t.Setenv("ANTHROPIC_BASE_URL", "https://wrong.example")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Api-Key: header-from-env")
	t.Setenv("ANTHROPIC_PROFILE", "missing-profile")
}

// gatewayClient sends every request to srv, so that http://sprite.internal
// reaches the test server as it reaches the gateway inside a Sprite.
func gatewayClient(srv *httptest.Server) *http.Client {
	addr := srv.Listener.Addr().String()
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}}
}

type capture struct {
	header http.Header
	raw    []byte
	body   map[string]any
}

// gatewayServer fails the test when a request carries a credential or misses
// the gateway path. It records each request and answers with next.
func gatewayServer(t *testing.T, next func(n int, c capture) (int, string)) (*httptest.Server, *[]capture) {
	t.Helper()
	var seen []capture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{"Authorization", "X-Api-Key"} {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("request carries %s header %q; the gateway adds the credential", h, v)
			}
		}
		if r.Method != http.MethodPost || r.Host != "sprite.internal" || r.URL.Path != gatewayPath {
			t.Errorf("request = %s %s%s, want POST sprite.internal%s", r.Method, r.Host, r.URL.Path, gatewayPath)
		}
		c := capture{header: r.Header.Clone()}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		c.raw = raw
		if err := json.Unmarshal(raw, &c.body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		seen = append(seen, c)
		status, body := next(len(seen), c)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "11")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func newGatewayClient(t *testing.T, srv *httptest.Server, fallbacks map[string]string) *Client {
	t.Helper()
	c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv), Fallbacks: fallbacks})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func expertRequest() model.Request {
	return model.Request{
		Model:  "claude-opus-5-5",
		System: "You are the Expert.",
		Messages: []model.Message{
			{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: "Case NW-42: integration_read_surge."}}},
		},
		Tools: []model.Tool{{
			Name:        "match_jobs",
			Description: "Attested job matches in the case window.",
			Schema:      json.RawMessage(`{"type":"object","properties":{"window":{"type":"string"}},"required":["window"],"additionalProperties":false}`),
		}},
		MaxOutputTokens: 4096,
	}
}

const endTurnReply = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
"content":[{"type":"thinking","thinking":"","signature":"sig-a"},{"type":"text","text":"No approved job matches."}],
"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":900,"output_tokens":120}}`

func TestGatewayModeSendsNoCredential(t *testing.T) {
	setCredentialEnv(t)
	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	c := newGatewayClient(t, srv, nil)
	resp, err := c.Complete(context.Background(), expertRequest())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "No approved job matches." || resp.StopReason != model.StopEndTurn || resp.Model != "claude-opus-5-5" {
		t.Errorf("response = %+v", resp)
	}
	if resp.Usage.InputTokens != 900 || resp.Usage.OutputTokens != 120 || resp.Usage.CostKnown {
		t.Errorf("usage = %+v", resp.Usage)
	}
	if len(*seen) != 1 {
		t.Fatalf("server saw %d requests", len(*seen))
	}
	for _, h := range []string{"Traceparent", "Anthropic-Beta"} {
		if v := (*seen)[0].header.Get(h); v != "" {
			t.Errorf("header %s = %q, want none", h, v)
		}
	}
}

// The SDK options alone, without the transport guard, must keep the
// environment's credentials out of the request.
func TestSDKOptionsIgnoreEnvironment(t *testing.T) {
	setCredentialEnv(t)
	srv, _ := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	cfg := Config{BaseURL: gatewayBase}
	api := sdk.NewClient(sdkOptions(cfg, gatewayClient(srv), 5*time.Second)...)
	_, err := api.Beta.Messages.New(context.Background(), sdk.BetaMessageNewParams{
		Model:     "claude-haiku-5-5",
		MaxTokens: 16,
		Messages:  []sdk.BetaMessageParam{sdk.NewBetaUserMessage(sdk.NewBetaTextBlock("hi"))},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGuardStripsCredentials(t *testing.T) {
	var got http.Header
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r.Header
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	req, _ := http.NewRequest(http.MethodPost, gatewayBase, nil)
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("X-Api-Key", "y")
	if _, err := (&guardTransport{base: base, stripCredentials: true, maxBody: 10}).RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "" || got.Get("X-Api-Key") != "" {
		t.Errorf("guard sent %v", got)
	}
	if req.Header.Get("Authorization") == "" {
		t.Error("guard must not change the caller's request")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRequestShape(t *testing.T) {
	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	c := newGatewayClient(t, srv, nil)
	if _, err := c.Complete(context.Background(), expertRequest()); err != nil {
		t.Fatal(err)
	}
	body := (*seen)[0].body
	for _, field := range []string{"thinking", "temperature", "top_p", "top_k", "output_config", "fallbacks", "stream"} {
		if _, ok := body[field]; ok {
			t.Errorf("request has field %q: %v", field, body[field])
		}
	}
	if body["model"] != "claude-opus-5-5" || body["max_tokens"] != float64(4096) {
		t.Errorf("model or max_tokens wrong: %v", body)
	}
	if tc, _ := body["tool_choice"].(map[string]any); tc["type"] != "auto" {
		t.Errorf("tool_choice = %v, want auto", body["tool_choice"])
	}
	sys := body["system"].([]any)[0].(map[string]any)
	if sys["text"] != "You are the Expert." {
		t.Errorf("system = %v", body["system"])
	}
	tool := body["tools"].([]any)[0].(map[string]any)
	schema := tool["input_schema"].(map[string]any)
	if tool["name"] != "match_jobs" || schema["additionalProperties"] != false || schema["required"] == nil {
		t.Errorf("tool = %v", tool)
	}
}

func TestEffortGoesInOutputConfig(t *testing.T) {
	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	c := newGatewayClient(t, srv, nil)
	req := expertRequest()
	req.Effort = model.EffortHigh
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	oc, _ := (*seen)[0].body["output_config"].(map[string]any)
	if len(oc) != 1 || oc["effort"] != "high" {
		t.Errorf("output_config = %v", (*seen)[0].body["output_config"])
	}
	if _, ok := (*seen)[0].body["thinking"]; ok {
		t.Error("effort must not add a thinking field")
	}
}

func TestToolCallRoundTrip(t *testing.T) {
	srv, seen := gatewayServer(t, func(n int, _ capture) (int, string) {
		if n == 1 {
			return 200, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
"content":[
 {"type":"thinking","thinking":"","signature":"sig-1"},
 {"type":"text","text":"Checking scheduler receipts."},
 {"type":"tool_use","id":"toolu_1","name":"match_jobs","input":{"window":"03:41-03:43"}}],
"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":1000,"output_tokens":200}}`
		}
		return 200, endTurnReply
	})
	c := newGatewayClient(t, srv, nil)
	req := expertRequest()
	first, err := c.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if first.StopReason != model.StopToolUse || len(first.ToolCalls) != 1 || first.Text != "Checking scheduler receipts." {
		t.Fatalf("first = %+v", first)
	}
	call := first.ToolCalls[0]
	var args map[string]string
	if err := json.Unmarshal(call.Arguments, &args); err != nil || call.ID != "toolu_1" || args["window"] != "03:41-03:43" {
		t.Fatalf("tool call = %+v, args %v (%v)", call, args, err)
	}

	turn, err := first.AssistantMessage()
	if err != nil {
		t.Fatal(err)
	}
	req.Messages = append(req.Messages, turn, model.Message{
		Role: model.RoleUser,
		Parts: []model.Part{
			model.Text{Text: "One model call left."},
			model.ToolResult{CallID: "toolu_1", Content: json.RawMessage(`{"status":"denied"}`), IsError: true},
		},
	})
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	msgs := (*seen)[1].body["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("second request has %d messages", len(msgs))
	}
	asst := msgs[1].(map[string]any)
	blocks := asst["content"].([]any)
	if asst["role"] != "assistant" || len(blocks) != 3 {
		t.Fatalf("assistant turn = %v", asst)
	}
	thinking := blocks[0].(map[string]any)
	if thinking["type"] != "thinking" || thinking["signature"] != "sig-1" {
		t.Errorf("thinking block = %v, want it back unchanged", thinking)
	}
	if v, ok := thinking["thinking"]; !ok || v != "" {
		t.Errorf("thinking text = %v (present %v), want an empty string", v, ok)
	}
	use := blocks[2].(map[string]any)
	input, _ := use["input"].(map[string]any)
	if use["type"] != "tool_use" || use["id"] != "toolu_1" || use["name"] != "match_jobs" || input["window"] != "03:41-03:43" {
		t.Errorf("tool_use block = %v", use)
	}

	user := msgs[2].(map[string]any)
	ublocks := user["content"].([]any)
	result := ublocks[0].(map[string]any)
	if result["type"] != "tool_result" || result["tool_use_id"] != "toolu_1" || result["is_error"] != true {
		t.Errorf("first user block = %v, want the tool result", result)
	}
	if text := ublocks[1].(map[string]any); text["type"] != "text" {
		t.Errorf("second user block = %v, want text after the result", text)
	}
	content, _ := result["content"].([]any)
	if len(content) != 1 || content[0].(map[string]any)["text"] != `{"status":"denied"}` {
		t.Errorf("tool result content = %v, want one text block with the JSON result", result["content"])
	}
}

func TestAssistantTurnFromPartsWithoutReplay(t *testing.T) {
	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	c := newGatewayClient(t, srv, nil)
	req := expertRequest()
	req.Messages = append(req.Messages,
		model.Message{Role: model.RoleAssistant, Parts: []model.Part{
			model.ToolCall{ID: "toolu_9", Name: "match_jobs", Arguments: json.RawMessage(`{"window":"w"}`)},
		}},
		model.Message{Role: model.RoleUser, Parts: []model.Part{model.ToolResult{CallID: "toolu_9", Content: json.RawMessage(`{}`)}}},
	)
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	use := (*seen)[0].body["messages"].([]any)[1].(map[string]any)["content"].([]any)[0].(map[string]any)
	if use["type"] != "tool_use" || use["id"] != "toolu_9" || use["input"].(map[string]any)["window"] != "w" {
		t.Errorf("tool_use = %v", use)
	}
}

func TestRefusal(t *testing.T) {
	srv, _ := gatewayServer(t, func(int, capture) (int, string) {
		return 200, `{"id":"msg_r","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],
"stop_reason":"refusal","stop_sequence":null,
"stop_details":{"type":"refusal","category":"cyber","explanation":"declined by a safety classifier"},
"usage":{"input_tokens":700,"output_tokens":0}}`
	})
	c := newGatewayClient(t, srv, nil)
	resp, err := c.Complete(context.Background(), expertRequest())
	var me *model.Error
	if !errors.Is(err, model.ErrRefused) || !errors.As(err, &me) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	if me.Category != "cyber" || me.Message != "declined by a safety classifier" {
		t.Errorf("error = %+v", me)
	}
	if resp.StopReason != model.StopRefusal || resp.Usage.InputTokens != 700 {
		t.Errorf("response = %+v, want the refusal's usage", resp)
	}
}

func TestFallbackListedOnlyWhenConfigured(t *testing.T) {
	fallbacks := map[string]string{"claude-opus-5-5": "claude-opus-4-8"}
	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })

	c := newGatewayClient(t, srv, fallbacks)
	if _, err := c.Complete(context.Background(), expertRequest()); err != nil {
		t.Fatal(err)
	}
	guard := expertRequest()
	guard.Model = "claude-haiku-5-5"
	if _, err := c.Complete(context.Background(), guard); err != nil {
		t.Fatal(err)
	}
	if _, err := newGatewayClient(t, srv, nil).Complete(context.Background(), expertRequest()); err != nil {
		t.Fatal(err)
	}

	enabled := (*seen)[0]
	list, _ := enabled.body["fallbacks"].([]any)
	if len(list) != 1 {
		t.Fatalf("fallbacks = %v, want one entry", enabled.body["fallbacks"])
	}
	if entry := list[0].(map[string]any); len(entry) != 1 || entry["model"] != "claude-opus-4-8" {
		t.Errorf("fallback entry = %v", entry)
	}
	if beta := enabled.header.Get("Anthropic-Beta"); !strings.Contains(beta, "server-side-fallback-2026-07-01") {
		t.Errorf("anthropic-beta = %q", beta)
	}
	for i, name := range map[int]string{1: "model without an entry", 2: "fallbacks disabled"} {
		c := (*seen)[i]
		if _, ok := c.body["fallbacks"]; ok {
			t.Errorf("%s: request has fallbacks %v", name, c.body["fallbacks"])
		}
		if beta := c.header.Get("Anthropic-Beta"); beta != "" {
			t.Errorf("%s: anthropic-beta = %q", name, beta)
		}
	}
}

func TestFallbackServedReply(t *testing.T) {
	srv, seen := gatewayServer(t, func(n int, _ capture) (int, string) {
		if n > 1 {
			return 200, endTurnReply
		}
		return 200, `{"id":"msg_f","type":"message","role":"assistant","model":"claude-opus-4-8",
"content":[
 {"type":"thinking","thinking":"","signature":"sig-declined"},
 {"type":"tool_use","id":"toolu_old","name":"match_jobs","input":{"window":"x"}},
 {"type":"text","text":"Partial note."},
 {"type":"fallback","from":{"model":"claude-opus-5-5"},"to":{"model":"claude-opus-4-8"},"trigger":{"type":"refusal","category":"cyber"}},
 {"type":"thinking","thinking":"","signature":"sig-served"},
 {"type":"tool_use","id":"toolu_new","name":"match_jobs","input":{"window":"y"}}],
"stop_reason":"tool_use","stop_sequence":null,
"usage":{"input_tokens":800,"output_tokens":50,"iterations":[
 {"type":"message","model":"claude-opus-5-5","input_tokens":800,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},
 {"type":"fallback_message","model":"claude-opus-4-8","input_tokens":800,"output_tokens":50,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}]}}`
	})
	c := newGatewayClient(t, srv, map[string]string{"claude-opus-5-5": "claude-opus-4-8"})
	req := expertRequest()
	resp, err := c.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Model != "claude-opus-4-8" {
		t.Errorf("model = %q, want the fallback model", resp.Model)
	}
	if resp.Usage.InputTokens != 1600 || resp.Usage.OutputTokens != 50 {
		t.Errorf("usage = %+v, want both attempts summed", resp.Usage)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != "toolu_new" {
		t.Errorf("tool calls = %+v, want only the served model's call", resp.ToolCalls)
	}

	if resp.Text != "" {
		t.Errorf("text = %q; text from before the fallback is not the served model's answer", resp.Text)
	}
	asst, err := resp.AssistantMessage()
	if err != nil {
		t.Fatal(err)
	}
	req.Messages = append(req.Messages, asst, model.Message{Role: model.RoleUser,
		Parts: []model.Part{model.ToolResult{CallID: "toolu_new", Content: json.RawMessage(`{}`)}}})
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	blocks := (*seen)[1].body["messages"].([]any)[1].(map[string]any)["content"].([]any)
	var kinds []string
	for _, b := range blocks {
		bm := b.(map[string]any)
		kind := bm["type"].(string)
		if sig, ok := bm["signature"].(string); ok {
			kind += ":" + sig
		}
		if id, ok := bm["id"].(string); ok {
			kind += ":" + id
		}
		kinds = append(kinds, kind)
	}
	want := "text,fallback,thinking:sig-served,tool_use:toolu_new"
	if got := strings.Join(kinds, ","); got != want {
		t.Errorf("replayed blocks = %s, want %s", got, want)
	}
}

func TestHTTPErrors(t *testing.T) {
	tests := []struct {
		status int
		body   string
		kind   error
		retry  time.Duration
	}{
		{429, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`, model.ErrRateLimited, 11 * time.Second},
		{529, `{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}`, model.ErrUnavailable, 11 * time.Second},
		{500, `{"type":"error","error":{"type":"api_error","message":"boom"}}`, model.ErrUnavailable, 11 * time.Second},
		{400, `{"type":"error","error":{"type":"invalid_request_error","message":"bad field"}}`, model.ErrRejected, 11 * time.Second},
		{402, `{"type":"error","error":{"type":"billing_error","message":"no credit"}}`, model.ErrOutOfCredit, 11 * time.Second},
		{403, `gateway denied`, model.ErrRejected, 11 * time.Second},
	}
	for _, tt := range tests {
		srv, seen := gatewayServer(t, func(int, capture) (int, string) { return tt.status, tt.body })
		_, err := newGatewayClient(t, srv, nil).Complete(context.Background(), expertRequest())
		var me *model.Error
		if !errors.Is(err, tt.kind) || !errors.As(err, &me) {
			t.Fatalf("status %d: err = %v, want %v", tt.status, err, tt.kind)
		}
		if me.StatusCode != tt.status || me.RetryAfter != tt.retry || me.Message == "" {
			t.Errorf("status %d: error = %+v", tt.status, me)
		}
		if len(*seen) != 1 {
			t.Errorf("status %d: server saw %d requests; the client must not retry", tt.status, len(*seen))
		}
	}
}

func TestClientTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv), Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), expertRequest()); !errors.Is(err, model.ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
}

func TestOversizedAndInvalidBodies(t *testing.T) {
	for name, tt := range map[string]struct {
		body string
		max  int64
	}{
		"oversized": {endTurnReply + strings.Repeat(" ", 4096), 1024},
		"not json":  {`<html>bad gateway</html>`, 0},
		"bad input": {`{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5",
"content":[{"type":"tool_use","id":"t","name":"match_jobs","input":[1,2]}],"stop_reason":"tool_use","usage":{"input_tokens":1,"output_tokens":1}}`, 0},
	} {
		srv, _ := gatewayServer(t, func(int, capture) (int, string) { return 200, tt.body })
		c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv), MaxResponseBytes: tt.max})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Complete(context.Background(), expertRequest()); !errors.Is(err, model.ErrInvalidResponse) {
			t.Errorf("%s: err = %v, want ErrInvalidResponse", name, err)
		}
	}
}

func TestNewChecksConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"gateway", Config{BaseURL: gatewayBase}, true},
		{"gateway with key", Config{BaseURL: gatewayBase, APIKey: "sk-ant-x"}, false},
		{"gateway with direct URL", Config{BaseURL: "https://api.anthropic.com"}, false},
		{"dev", Config{BaseURL: "https://api.anthropic.com", Mode: connector.ModeDev, APIKey: "sk-ant-x"}, true},
		{"self fallback", Config{BaseURL: gatewayBase, Fallbacks: map[string]string{"a": "a"}}, false},
		{"empty fallback", Config{BaseURL: gatewayBase, Fallbacks: map[string]string{"a": ""}}, false},
	}
	for _, tt := range tests {
		_, err := New(tt.cfg)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok=%v", tt.name, err, tt.ok)
		}
	}
}

func TestDevModeSendsKey(t *testing.T) {
	var got http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, endTurnReply)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Mode: connector.ModeDev, APIKey: "sk-ant-dev", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), expertRequest()); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer sk-ant-dev" && got.Get("X-Api-Key") != "sk-ant-dev" {
		t.Errorf("dev request headers carry no key: %v", got)
	}
}

// New must wire the credential guard in gateway mode: a credential that the
// SDK adds never reaches the gateway.
func TestNewWiresCredentialGuard(t *testing.T) {
	srv, _ := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	c, err := newClient(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv)},
		option.WithHeader("Authorization", "Bearer injected"), option.WithHeader("X-Api-Key", "injected"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), expertRequest()); err != nil {
		t.Fatal(err)
	}
}

// With a propagator registered and a trace in the context, the SDK would add
// trace headers unless its telemetry is off.
func TestNoTraceHeaders(t *testing.T) {
	old := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(old) })

	srv, seen := gatewayServer(t, func(int, capture) (int, string) { return 200, endTurnReply })
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:     trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8},
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), sc)
	if _, err := newGatewayClient(t, srv, nil).Complete(ctx, expertRequest()); err != nil {
		t.Fatal(err)
	}
	if v := (*seen)[0].header.Get("Traceparent"); v != "" {
		t.Errorf("traceparent = %q, want none", v)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, endTurnReply)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Complete(context.Background(), expertRequest())
	if followed || !errors.Is(err, model.ErrRejected) {
		t.Fatalf("followed = %v, err = %v, want ErrRejected", followed, err)
	}
}

func TestGatewayModeIgnoresHTTPProxy(t *testing.T) {
	proxied := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, endTurnReply)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)

	c, err := New(Config{BaseURL: gatewayBase, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// sprite.internal does not resolve here, so the call fails. It must not
	// succeed through the proxy.
	if _, err := c.Complete(context.Background(), expertRequest()); err == nil || proxied {
		t.Fatalf("err = %v, proxied = %v", err, proxied)
	}
}

func TestOutOfCredit(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		body   string
	}{
		"billing_error": {403, `{"type":"error","error":{"type":"billing_error","message":"This organization has been disabled."}}`},
		"low balance": {400, `{"type":"error","error":{"type":"invalid_request_error",` +
			`"message":"Your credit balance is too low to access the Anthropic API."}}`},
	} {
		srv, _ := gatewayServer(t, func(int, capture) (int, string) { return tt.status, tt.body })
		_, err := newGatewayClient(t, srv, nil).Complete(context.Background(), expertRequest())
		if !errors.Is(err, model.ErrOutOfCredit) {
			t.Errorf("%s: err = %v, want ErrOutOfCredit", name, err)
		}
	}
}

func TestMaxTokensDropsToolCalls(t *testing.T) {
	srv, _ := gatewayServer(t, func(int, capture) (int, string) {
		return 200, `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5",
"content":[{"type":"thinking","thinking":"","signature":"sig-m"},{"type":"text","text":"Checking"},
 {"type":"tool_use","id":"toolu_cut","name":"match_jobs","input":{}}],
"stop_reason":"max_tokens","stop_sequence":null,"usage":{"input_tokens":500,"output_tokens":4096}}`
	})
	resp, err := newGatewayClient(t, srv, nil).Complete(context.Background(), expertRequest())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StopReason != model.StopMaxTokens || len(resp.ToolCalls) != 0 || resp.Usage.OutputTokens != 4096 {
		t.Errorf("resp = %+v", resp)
	}
	if strings.Contains(string(resp.Replay.Data), "toolu_cut") {
		t.Errorf("replay keeps the dropped tool call: %s", resp.Replay.Data)
	}
}

func TestUnusableReplyKeepsUsage(t *testing.T) {
	for name, content := range map[string]string{
		"array input":   `[{"type":"tool_use","id":"t1","name":"match_jobs","input":[1,2]}]`,
		"duplicate IDs": `[{"type":"tool_use","id":"t1","name":"match_jobs","input":{}},{"type":"tool_use","id":"t1","name":"match_jobs","input":{}}]`,
	} {
		srv, _ := gatewayServer(t, func(int, capture) (int, string) {
			return 200, `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5","content":` + content +
				`,"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":300,"output_tokens":40}}`
		})
		resp, err := newGatewayClient(t, srv, nil).Complete(context.Background(), expertRequest())
		if !errors.Is(err, model.ErrInvalidResponse) {
			t.Errorf("%s: err = %v, want ErrInvalidResponse", name, err)
		}
		if resp.Usage.OutputTokens != 40 || resp.Model != "claude-opus-5-5" || len(resp.ToolCalls) != 0 {
			t.Errorf("%s: resp = %+v, want usage and model without tool calls", name, resp)
		}
	}
}

func TestReplayMustMatchToolCalls(t *testing.T) {
	sent := false
	srv, _ := gatewayServer(t, func(int, capture) (int, string) { sent = true; return 200, endTurnReply })
	req := expertRequest()
	req.Messages = append(req.Messages,
		model.Message{
			Role:   model.RoleAssistant,
			Parts:  []model.Part{model.ToolCall{ID: "toolu_edited", Name: "match_jobs", Arguments: json.RawMessage(`{}`)}},
			Replay: model.Replay{Provider: ProviderName, Data: json.RawMessage(`[{"type":"tool_use","id":"toolu_1","name":"match_jobs","input":{}}]`)},
		},
		model.Message{Role: model.RoleUser, Parts: []model.Part{model.ToolResult{CallID: "toolu_edited", Content: json.RawMessage(`{}`)}}},
	)
	_, err := newGatewayClient(t, srv, nil).Complete(context.Background(), req)
	if !errors.Is(err, model.ErrInvalidRequest) || sent {
		t.Fatalf("err = %v, sent = %v, want ErrInvalidRequest before any call", err, sent)
	}
}

func TestReplayKeepsLargeNumbers(t *testing.T) {
	srv, seen := gatewayServer(t, func(n int, _ capture) (int, string) {
		if n > 1 {
			return 200, endTurnReply
		}
		return 200, `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5",
"content":[{"type":"tool_use","id":"toolu_n","name":"match_jobs","input":{"window":"w","request_ref":12345678901234567890}}],
"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}`
	})
	c := newGatewayClient(t, srv, nil)
	req := expertRequest()
	resp, err := c.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.ToolCalls[0].Arguments), "12345678901234567890") {
		t.Errorf("arguments = %s", resp.ToolCalls[0].Arguments)
	}
	asst, err := resp.AssistantMessage()
	if err != nil {
		t.Fatal(err)
	}
	req.Messages = append(req.Messages, asst, model.Message{Role: model.RoleUser,
		Parts: []model.Part{model.ToolResult{CallID: "toolu_n", Content: json.RawMessage(`{}`)}}})
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string((*seen)[1].raw), "12345678901234567890") {
		t.Errorf("replayed request lost digits: %s", (*seen)[1].raw)
	}
}
