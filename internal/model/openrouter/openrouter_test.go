package openrouter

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
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
)

const (
	gatewayBase = "http://sprite.internal/v1/gateway/openrouter/conn_test/api/v1"
	gatewayPath = "/v1/gateway/openrouter/conn_test/api/v1/chat/completions"
)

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

// gatewayServer fails the test when a request carries a credential or misses
// the gateway path, then calls handle.
func gatewayServer(t *testing.T, handle func(w http.ResponseWriter, body map[string]any)) (*httptest.Server, *Client) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{"Authorization", "X-Api-Key"} {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("request carries %s header %q; the gateway adds the credential", h, v)
			}
		}
		if r.Method != http.MethodPost || r.URL.Path != gatewayPath || r.Host != "sprite.internal" {
			t.Errorf("request = %s %s%s, want POST sprite.internal%s", r.Method, r.Host, r.URL.Path, gatewayPath)
		}
		if got := r.Header.Get("X-Title"); got != "Nightwatch" {
			t.Errorf("X-Title = %q", got)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		handle(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv)})
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func baseRequest() model.Request {
	return model.Request{
		Model:  "anthropic/claude-haiku-5.5",
		System: "You are the Guard.",
		Messages: []model.Message{
			{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: "Signal integration_read_surge on E1."}}},
		},
		Tools: []model.Tool{{
			Name:        "query_events",
			Description: "Redacted aggregates within the case window.",
			Schema:      json.RawMessage(`{"type":"object","properties":{"signal":{"type":"string"}},"required":["signal"]}`),
		}},
		MaxOutputTokens: 1024,
	}
}

const okReply = `{"id":"gen-1","model":"anthropic/claude-haiku-5.5","choices":[{"finish_reason":"stop",
"message":{"role":"assistant","content":"observe"}}],"usage":{"prompt_tokens":120,"completion_tokens":8,"cost":0.00042}}`

func TestRequestShapeInGatewayMode(t *testing.T) {
	var got map[string]any
	_, c := gatewayServer(t, func(w http.ResponseWriter, body map[string]any) {
		got = body
		reply(w, 200, okReply)
	})
	resp, err := c.Complete(context.Background(), baseRequest())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "observe" || resp.StopReason != model.StopEndTurn {
		t.Errorf("response = %+v", resp)
	}

	want := map[string]any{
		"allow_fallbacks":    false,
		"data_collection":    "deny",
		"require_parameters": true,
	}
	prov, _ := got["provider"].(map[string]any)
	if len(prov) != len(want) {
		t.Errorf("provider = %v, want exactly %v", prov, want)
	}
	for k, v := range want {
		if prov[k] != v {
			t.Errorf("provider.%s = %v, want %v", k, prov[k], v)
		}
	}
	for _, field := range []string{"models", "route", "reasoning", "temperature", "usage"} {
		if _, ok := got[field]; ok {
			t.Errorf("request has field %q: %v", field, got[field])
		}
	}
	if got["model"] != "anthropic/claude-haiku-5.5" || got["max_tokens"] != float64(1024) || got["tool_choice"] != "auto" {
		t.Errorf("model, max_tokens or tool_choice wrong: %v", got)
	}

	msgs := got["messages"].([]any)
	sys := msgs[0].(map[string]any)
	if sys["role"] != "system" || sys["content"] != "You are the Guard." {
		t.Errorf("messages[0] = %v", sys)
	}
	user := msgs[1].(map[string]any)
	if user["role"] != "user" || user["content"] != "Signal integration_read_surge on E1." {
		t.Errorf("messages[1] = %v", user)
	}

	tool := got["tools"].([]any)[0].(map[string]any)
	fn := tool["function"].(map[string]any)
	if tool["type"] != "function" || fn["name"] != "query_events" || fn["description"] == "" {
		t.Errorf("tool = %v", tool)
	}
	if params, _ := fn["parameters"].(map[string]any); params["type"] != "object" {
		t.Errorf("tool parameters = %v", fn["parameters"])
	}
}

func TestReasoningEffortOnlyWhenSet(t *testing.T) {
	var got map[string]any
	_, c := gatewayServer(t, func(w http.ResponseWriter, body map[string]any) {
		got = body
		reply(w, 200, okReply)
	})
	req := baseRequest()
	req.Effort = model.EffortLow
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	r, _ := got["reasoning"].(map[string]any)
	if len(r) != 1 || r["effort"] != "low" {
		t.Errorf("reasoning = %v, want {effort: low}", got["reasoning"])
	}
}

func TestToolCallRoundTrip(t *testing.T) {
	calls := 0
	_, c := gatewayServer(t, func(w http.ResponseWriter, body map[string]any) {
		calls++
		if calls == 1 {
			reply(w, 200, `{"model":"anthropic/claude-haiku-5.5","choices":[{"finish_reason":"tool_calls",
"message":{"role":"assistant","content":null,
 "reasoning_details":[{"type":"reasoning.encrypted","id":"r1","index":0,"data":"c2lnbmVk"}],
 "tool_calls":[{"id":"call_7","type":"function","function":{"name":"query_events","arguments":"{\"signal\":\"surge\"}"}}]}}],
"usage":{"prompt_tokens":300,"completion_tokens":40}}`)
			return
		}
		msgs := body["messages"].([]any)
		if len(msgs) != 4 {
			t.Fatalf("second call has %d messages, want 4: %v", len(msgs), msgs)
		}
		asst := msgs[2].(map[string]any)
		if asst["role"] != "assistant" || asst["content"] != nil {
			t.Errorf("assistant turn = %v, want role assistant and null content", asst)
		}
		tc := asst["tool_calls"].([]any)[0].(map[string]any)
		fn := tc["function"].(map[string]any)
		if tc["id"] != "call_7" || tc["type"] != "function" || fn["name"] != "query_events" {
			t.Errorf("tool call = %v", tc)
		}
		if args, ok := fn["arguments"].(string); !ok || args != `{"signal":"surge"}` {
			t.Errorf("arguments = %#v, want the JSON object as a string", fn["arguments"])
		}
		rd, _ := asst["reasoning_details"].([]any)
		if len(rd) != 1 || rd[0].(map[string]any)["data"] != "c2lnbmVk" {
			t.Errorf("reasoning_details = %v, want the block from the first reply", asst["reasoning_details"])
		}
		toolMsg := msgs[3].(map[string]any)
		if toolMsg["role"] != "tool" || toolMsg["tool_call_id"] != "call_7" || toolMsg["content"] != `{"status":"ok","count":847}` {
			t.Errorf("tool message = %v", toolMsg)
		}
		reply(w, 200, okReply)
	})

	req := baseRequest()
	first, err := c.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if first.StopReason != model.StopToolUse || len(first.ToolCalls) != 1 {
		t.Fatalf("first reply = %+v", first)
	}
	call := first.ToolCalls[0]
	if call.ID != "call_7" || call.Name != "query_events" || string(call.Arguments) != `{"signal":"surge"}` {
		t.Errorf("tool call = %+v", call)
	}
	if first.Replay.Provider != ProviderName {
		t.Errorf("replay = %+v", first.Replay)
	}

	asst, err := first.AssistantMessage()
	if err != nil {
		t.Fatal(err)
	}
	req.Messages = append(req.Messages, asst, model.Message{
		Role:  model.RoleUser,
		Parts: []model.Part{model.ToolResult{CallID: "call_7", Content: json.RawMessage(`{"status":"ok","count":847}`)}},
	})
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("server saw %d calls", calls)
	}
}

func TestToolErrorResultIsMarked(t *testing.T) {
	got := toolResultContent(model.ToolResult{CallID: "c", Content: json.RawMessage(`{"code":"denied"}`), IsError: true})
	if got != `{"is_error":true,"result":{"code":"denied"}}` {
		t.Errorf("content = %s", got)
	}
}

func TestToolResultsPrecedeUserText(t *testing.T) {
	msgs := buildMessages("", []model.Message{{Role: model.RoleUser, Parts: []model.Part{
		model.Text{Text: "Budget left: 2 calls."},
		model.ToolResult{CallID: "a", Content: json.RawMessage(`{}`)},
		model.ToolResult{CallID: "b", Content: json.RawMessage(`[]`)},
	}}})
	roles := []string{}
	for _, m := range msgs {
		roles = append(roles, m.Role+":"+m.ToolCallID)
	}
	if strings.Join(roles, ",") != "tool:a,tool:b,user:" {
		t.Errorf("order = %v", roles)
	}
}

func TestFinishReasonMapping(t *testing.T) {
	tests := []struct {
		finish, native string
		stop           model.StopReason
		err            error
	}{
		{"stop", "end_turn", model.StopEndTurn, nil},
		{"tool_calls", "tool_use", model.StopToolUse, nil},
		{"length", "max_tokens", model.StopMaxTokens, nil},
		{"content_filter", "", model.StopRefusal, model.ErrRefused},
		{"stop", "refusal", model.StopRefusal, model.ErrRefused},
		{"error", "", "", model.ErrUnavailable},
		{"", "", model.StopOther, nil},
		{"something_new", "", model.StopOther, nil},
	}
	for _, tt := range tests {
		t.Run(tt.finish+"/"+tt.native, func(t *testing.T) {
			body := `{"model":"m","choices":[{"finish_reason":"` + tt.finish + `","native_finish_reason":"` + tt.native +
				`","message":{"content":"x"}}],"usage":{"prompt_tokens":5,"completion_tokens":1}}`
			resp, err := parseResponse([]byte(body))
			if !errors.Is(err, tt.err) || (tt.err == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			if resp.StopReason != tt.stop {
				t.Errorf("stop = %q, want %q", resp.StopReason, tt.stop)
			}
			if resp.Usage.InputTokens != 5 {
				t.Errorf("usage must survive a refusal or a reply error: %+v", resp.Usage)
			}
		})
	}
}

func TestRefusalTextMeansRefused(t *testing.T) {
	body := `{"model":"m","choices":[{"finish_reason":"stop","message":{"content":"","refusal":"I can't help with that."}}],
"usage":{"prompt_tokens":9,"completion_tokens":3,"cost":0.001}}`
	resp, err := parseResponse([]byte(body))
	if !errors.Is(err, model.ErrRefused) || resp.StopReason != model.StopRefusal || !resp.Usage.CostKnown {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
}

func TestTruncatedToolCallAtMaxTokens(t *testing.T) {
	body := `{"model":"anthropic/claude-haiku-5.5","choices":[{"finish_reason":"length","message":{"content":"Checking",
"tool_calls":[{"id":"c1","type":"function","function":{"name":"query_events","arguments":"{\"signal\":\"su"}}]}}],
"usage":{"prompt_tokens":400,"completion_tokens":1024,"cost":0.0031}}`
	resp, err := parseResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StopReason != model.StopMaxTokens || len(resp.ToolCalls) != 0 || resp.Text != "Checking" {
		t.Errorf("resp = %+v, want max_tokens with the tool calls dropped", resp)
	}
	if resp.Usage.InputTokens != 400 || resp.Usage.OutputTokens != 1024 || !resp.Usage.CostKnown || resp.Usage.CostUSD != 0.0031 {
		t.Errorf("usage = %+v", resp.Usage)
	}
}

func TestUnusableReplyKeepsUsage(t *testing.T) {
	for name, calls := range map[string]string{
		"bad arguments": `[{"id":"c1","type":"function","function":{"name":"t","arguments":"{\"a\":"}}]`,
		"duplicate IDs": `[{"id":"c1","type":"function","function":{"name":"t","arguments":"{}"}},
{"id":"c1","type":"function","function":{"name":"t","arguments":"{}"}}]`,
	} {
		body := `{"model":"m","choices":[{"finish_reason":"tool_calls","message":{"tool_calls":` + calls + `}}],
"usage":{"prompt_tokens":50,"completion_tokens":20,"cost":0.0002}}`
		resp, err := parseResponse([]byte(body))
		if !errors.Is(err, model.ErrInvalidResponse) {
			t.Errorf("%s: err = %v, want ErrInvalidResponse", name, err)
		}
		if resp.Usage.OutputTokens != 20 || !resp.Usage.CostKnown || resp.Model != "m" || resp.StopReason != model.StopToolUse {
			t.Errorf("%s: resp = %+v, want usage, model and stop reason", name, resp)
		}
		if len(resp.ToolCalls) != 0 {
			t.Errorf("%s: an unusable reply must carry no tool calls", name)
		}
	}
}

func TestCompleteToolCallsMeanToolUse(t *testing.T) {
	body := `{"model":"m","choices":[{"finish_reason":"stop","message":{"tool_calls":[
{"id":"c1","type":"function","function":{"name":"t","arguments":"{}"}}]}}]}`
	resp, err := parseResponse([]byte(body))
	if err != nil || resp.StopReason != model.StopToolUse || len(resp.ToolCalls) != 1 {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
}

func TestRefusalCarriesCategory(t *testing.T) {
	body := `{"model":"m","choices":[{"finish_reason":"content_filter","native_finish_reason":"refusal",
"message":{"content":null,"refusal":"declined by policy"}}]}`
	_, err := parseResponse([]byte(body))
	var me *model.Error
	if !errors.As(err, &me) || me.Category != "refusal" || me.Message != "declined by policy" {
		t.Fatalf("err = %#v", err)
	}
}

func TestUsageAndCost(t *testing.T) {
	resp, err := parseResponse([]byte(okReply))
	if err != nil {
		t.Fatal(err)
	}
	u := resp.Usage
	if u.InputTokens != 120 || u.OutputTokens != 8 || !u.CostKnown || u.CostUSD != 0.00042 {
		t.Errorf("usage = %+v", u)
	}
	if resp.Model != "anthropic/claude-haiku-5.5" {
		t.Errorf("model = %q", resp.Model)
	}

	resp, err = parseResponse([]byte(`{"model":"m","choices":[{"finish_reason":"stop","message":{"content":"x"}}],
"usage":{"prompt_tokens":1,"completion_tokens":2}}`))
	if err != nil || resp.Usage.CostKnown {
		t.Errorf("usage without cost = %+v, %v", resp.Usage, err)
	}
}

func TestErrorInsideOKReply(t *testing.T) {
	tests := []struct {
		body string
		kind error
	}{
		{`{"error":{"code":502,"message":"upstream provider failed"}}`, model.ErrUnavailable},
		{`{"error":{"code":429,"message":"slow down"}}`, model.ErrRateLimited},
		{`{"error":{"code":"402","message":"no credit"}}`, model.ErrOutOfCredit},
		{`{"error":{"message":"something broke"}}`, model.ErrUnavailable},
		{`{"id":"gen-9","choices":[{"finish_reason":"error","error":{"code":500,"message":"stream died"},"message":{"content":"partial"}}]}`, model.ErrUnavailable},
	}
	for _, tt := range tests {
		_, c := gatewayServer(t, func(w http.ResponseWriter, _ map[string]any) { reply(w, 200, tt.body) })
		_, err := c.Complete(context.Background(), baseRequest())
		if !errors.Is(err, tt.kind) {
			t.Errorf("body %s: err = %v, want %v", tt.body, err, tt.kind)
		}
		var me *model.Error
		if errors.As(err, &me) && me.StatusCode != 200 {
			t.Errorf("body %s: status = %d, want 200", tt.body, me.StatusCode)
		}
	}
}

func TestHTTPErrors(t *testing.T) {
	tests := []struct {
		status int
		header map[string]string
		kind   error
		retry  time.Duration
	}{
		{429, map[string]string{"Retry-After": "17"}, model.ErrRateLimited, 17 * time.Second},
		{402, nil, model.ErrOutOfCredit, 0},
		{500, nil, model.ErrUnavailable, 0},
		{503, map[string]string{"Retry-After": "2"}, model.ErrUnavailable, 2 * time.Second},
		{408, nil, model.ErrTimeout, 0},
		{403, nil, model.ErrRejected, 0},
	}
	for _, tt := range tests {
		_, c := gatewayServer(t, func(w http.ResponseWriter, _ map[string]any) {
			for k, v := range tt.header {
				w.Header().Set(k, v)
			}
			reply(w, tt.status, fmt.Sprintf(`{"error":{"code":%d,"message":"provider said no"}}`, tt.status))
		})
		_, err := c.Complete(context.Background(), baseRequest())
		var me *model.Error
		if !errors.As(err, &me) || !errors.Is(err, tt.kind) {
			t.Fatalf("status %d: err = %v, want %v", tt.status, err, tt.kind)
		}
		if me.StatusCode != tt.status || me.RetryAfter != tt.retry || me.Message != "provider said no" {
			t.Errorf("status %d: error = %+v", tt.status, me)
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
	_, err = c.Complete(context.Background(), baseRequest())
	if !errors.Is(err, model.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
}

func TestCanceledContextIsNotAProviderFailure(t *testing.T) {
	_, c := gatewayServer(t, func(w http.ResponseWriter, _ map[string]any) { reply(w, 200, okReply) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Complete(ctx, baseRequest())
	var me *model.Error
	if !errors.Is(err, context.Canceled) || errors.As(err, &me) {
		t.Fatalf("err = %v, want a plain context.Canceled", err)
	}
}

func TestConnectionFailureIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, _ := w.(http.Hijacker)
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
	}))
	defer srv.Close()
	c, _ := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv)})
	if _, err := c.Complete(context.Background(), baseRequest()); !errors.Is(err, model.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestOversizedBody(t *testing.T) {
	// The JSON fits; the padding after it does not. Only the size check can
	// reject this body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, okReply+strings.Repeat(" ", 4096))
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv), MaxResponseBytes: int64(len(okReply) + 100)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), baseRequest()); !errors.Is(err, model.ErrInvalidResponse) {
		t.Fatalf("err = %v, want ErrInvalidResponse", err)
	}
}

func TestInvalidReplies(t *testing.T) {
	for name, body := range map[string]string{
		"not json":      `<html>bad gateway</html>`,
		"no choices":    `{"model":"m","choices":[]}`,
		"bad arguments": `{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"c","type":"function","function":{"name":"t","arguments":"{\"a\":"}}]}}]}`,
		"array args":    `{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"c","type":"function","function":{"name":"t","arguments":"[1]"}}]}}]}`,
		"no call ID":    `{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"type":"function","function":{"name":"t","arguments":"{}"}}]}}]}`,
	} {
		if _, err := parseResponse([]byte(body)); !errors.Is(err, model.ErrInvalidResponse) {
			t.Errorf("%s: err = %v, want ErrInvalidResponse", name, err)
		}
	}
}

func TestEmptyArgumentsBecomeEmptyObject(t *testing.T) {
	resp, err := parseResponse([]byte(`{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[
{"id":"c","type":"function","function":{"name":"t","arguments":""}}]}}]}`))
	if err != nil || string(resp.ToolCalls[0].Arguments) != "{}" {
		t.Fatalf("resp = %+v, %v", resp, err)
	}
}

func TestNonJSONReplyIsInvalid(t *testing.T) {
	_, c := gatewayServer(t, func(w http.ResponseWriter, _ map[string]any) { reply(w, 200, `<html>bad gateway</html>`) })
	if _, err := c.Complete(context.Background(), baseRequest()); !errors.Is(err, model.ErrInvalidResponse) {
		t.Fatalf("err = %v, want ErrInvalidResponse", err)
	}
}

// In gateway mode the client must reach sprite.internal directly, even when
// HTTP_PROXY names a proxy.
func TestGatewayModeIgnoresHTTPProxy(t *testing.T) {
	proxied := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = true
		reply(w, 200, okReply)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)

	c, err := New(Config{BaseURL: gatewayBase, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := c.http.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("gateway transport = %#v, want an *http.Transport without a proxy", c.http.Transport)
	}
	// sprite.internal does not resolve here, so the call fails. It must not
	// succeed through the proxy.
	if _, err := c.Complete(context.Background(), baseRequest()); err == nil || proxied {
		t.Fatalf("err = %v, proxied = %v", err, proxied)
	}

	custom := &http.Transport{Proxy: http.ProxyFromEnvironment}
	c, _ = New(Config{BaseURL: gatewayBase, HTTPClient: &http.Client{Transport: custom}})
	if tr := c.http.Transport.(*http.Transport); tr.Proxy != nil || custom.Proxy == nil {
		t.Error("a caller's transport must be copied without its proxy")
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			reply(w, 200, okReply)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(Config{BaseURL: gatewayBase, HTTPClient: gatewayClient(srv)})
	_, err := c.Complete(context.Background(), baseRequest())
	if followed || !errors.Is(err, model.ErrRejected) {
		t.Fatalf("followed = %v, err = %v", followed, err)
	}
}

func TestInvalidRequestIsNotSent(t *testing.T) {
	sent := false
	_, c := gatewayServer(t, func(w http.ResponseWriter, _ map[string]any) { sent = true })
	req := baseRequest()
	req.MaxOutputTokens = 0
	if _, err := c.Complete(context.Background(), req); !errors.Is(err, model.ErrInvalidRequest) || sent {
		t.Fatalf("err = %v, sent = %v", err, sent)
	}
}

func TestNewChecksModeAndURL(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"gateway", Config{BaseURL: gatewayBase}, true},
		{"gateway with key", Config{BaseURL: gatewayBase, APIKey: "sk-or-x"}, false},
		{"gateway with direct URL", Config{BaseURL: "https://openrouter.ai/api/v1"}, false},
		{"dev with direct URL", Config{BaseURL: "https://openrouter.ai/api/v1", Mode: connector.ModeDev, APIKey: "sk-or-x"}, true},
		{"dev with gateway URL", Config{BaseURL: gatewayBase, Mode: connector.ModeDev, APIKey: "sk-or-x"}, false},
		{"dev with plain http", Config{BaseURL: "http://openrouter.ai/api/v1", Mode: connector.ModeDev}, false},
	}
	for _, tt := range tests {
		_, err := New(tt.cfg)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok=%v", tt.name, err, tt.ok)
		}
		if err != nil && strings.Contains(err.Error(), "sk-or-x") {
			t.Errorf("%s: error text leaks the key: %v", tt.name, err)
		}
	}
}

func TestDevModeSendsBearerKey(t *testing.T) {
	var auth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/v1/chat/completions" {
			t.Errorf("path = %s", r.URL.Path)
		}
		reply(w, 200, okReply)
	}))
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL + "/api/v1/", Mode: connector.ModeDev, APIKey: "sk-or-dev", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), baseRequest()); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer sk-or-dev" {
		t.Errorf("Authorization = %q", auth)
	}
}
