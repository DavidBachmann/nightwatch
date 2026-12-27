package openrouter

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
)

// ProviderName names this adapter in errors and in model.Replay.
const ProviderName = "openrouter"

// DefaultMaxResponseBytes bounds the response body that the client reads.
const DefaultMaxResponseBytes = 4 << 20

// Config configures a Client.
type Config struct {
	// BaseURL is the API base that "/chat/completions" is appended to. In
	// gateway mode it is the connector's gateway_base_url followed by the
	// upstream API path, for example ".../conn_abc/v1" for the first-class
	// OpenRouter connector.
	BaseURL string
	// Mode is connector.ModeGateway in production.
	Mode connector.Mode
	// APIKey is sent as a bearer token in dev mode. It must be empty in
	// gateway mode.
	APIKey string
	// HTTPClient sends the requests. Nil means a new http.Client. The client
	// never follows redirects, whatever this client's policy is.
	HTTPClient *http.Client
	// Timeout bounds one call. Zero means model.DefaultCallTimeout.
	Timeout time.Duration
	// MaxResponseBytes bounds the response body. Zero means
	// DefaultMaxResponseBytes.
	MaxResponseBytes int64
}

// Client calls OpenRouter. It is safe for concurrent use.
type Client struct {
	endpoint string
	apiKey   string
	http     *http.Client
	timeout  time.Duration
	maxBody  int64
}

var _ model.Provider = (*Client)(nil)

// New checks cfg and returns a client.
func New(cfg Config) (*Client, error) {
	if err := connector.ValidateBaseURL(cfg.BaseURL, cfg.Mode); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	if cfg.Mode == connector.ModeGateway && cfg.APIKey != "" {
		return nil, errors.New("openrouter: an API key is not allowed in gateway mode; the gateway adds the credential")
	}
	hc := &http.Client{}
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		hc = &copied
	}
	// A redirect would resend the prompt to a host that nobody approved.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cfg.Mode == connector.ModeGateway {
		hc.Transport = connector.WithoutProxy(hc.Transport)
	}

	c := &Client{
		endpoint: strings.TrimSuffix(cfg.BaseURL, "/") + "/chat/completions",
		apiKey:   cfg.APIKey,
		http:     hc,
		timeout:  cfg.Timeout,
		maxBody:  cfg.MaxResponseBytes,
	}
	if c.timeout <= 0 {
		c.timeout = model.DefaultCallTimeout
	}
	if c.maxBody <= 0 {
		c.maxBody = DefaultMaxResponseBytes
	}
	return c, nil
}

// Complete sends one chat completion request. On a refusal, on a failure that
// OpenRouter reports inside a reply, and on a reply that cannot be used, it
// returns the usage, model and stop reason of the reply with the error.
func (c *Client) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	if err := req.Validate(); err != nil {
		return model.Response{}, err
	}
	body, err := json.Marshal(buildRequest(req))
	if err != nil {
		return model.Response{}, fmt.Errorf("openrouter: encode request: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return model.Response{}, fmt.Errorf("openrouter: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("X-Title", "Nightwatch")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return model.Response{}, transportError(ctx, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return model.Response{}, transportError(ctx, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return model.Response{}, model.StatusError(ProviderName, resp.StatusCode, resp.Header, errorText(raw))
	}
	if int64(len(raw)) > c.maxBody {
		return model.Response{}, &model.Error{Kind: model.ErrInvalidResponse, Provider: ProviderName,
			StatusCode: resp.StatusCode, Message: fmt.Sprintf("response body is larger than %d bytes", c.maxBody)}
	}
	return parseResponse(raw)
}

func transportError(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &model.Error{Kind: model.ErrTimeout, Provider: ProviderName, Err: err}
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("openrouter: %w", err)
	default:
		return &model.Error{Kind: model.ErrUnavailable, Provider: ProviderName, Err: err}
	}
}

func buildRequest(req model.Request) wireRequest {
	w := wireRequest{
		Model:     req.Model,
		Messages:  buildMessages(req.System, req.Messages),
		MaxTokens: req.MaxOutputTokens,
		Provider: wireProvider{
			AllowFallbacks:    false,
			DataCollection:    "deny",
			RequireParameters: true,
		},
	}
	if req.Effort != "" {
		w.Reasoning = &wireReasoning{Effort: string(req.Effort)}
	}
	for _, t := range req.Tools {
		w.Tools = append(w.Tools, wireTool{
			Type:     "function",
			Function: wireFunction{Name: t.Name, Description: t.Description, Parameters: t.Schema},
		})
	}
	if len(w.Tools) > 0 {
		w.ToolChoice = "auto"
	}
	return w
}

func buildMessages(system string, msgs []model.Message) []wireMessage {
	var out []wireMessage
	if system != "" {
		out = append(out, wireMessage{Role: "system", Content: &system})
	}
	for _, m := range msgs {
		var texts []string
		var calls []wireToolCall
		var results []wireMessage
		for _, p := range m.Parts {
			switch p := p.(type) {
			case model.Text:
				texts = append(texts, p.Text)
			case model.ToolCall:
				calls = append(calls, wireToolCall{
					ID:       p.ID,
					Type:     "function",
					Function: wireFunctionCall{Name: p.Name, Arguments: string(p.Arguments)},
				})
			case model.ToolResult:
				content := toolResultContent(p)
				results = append(results, wireMessage{Role: "tool", ToolCallID: p.CallID, Content: &content})
			}
		}
		var text *string
		if len(texts) > 0 {
			joined := strings.Join(texts, "\n\n")
			text = &joined
		}
		switch m.Role {
		case model.RoleUser:
			// Tool messages must follow the assistant turn that called the
			// tools, so they go before any user text.
			out = append(out, results...)
			if text != nil {
				out = append(out, wireMessage{Role: "user", Content: text})
			}
		case model.RoleAssistant:
			w := wireMessage{Role: "assistant", Content: text, ToolCalls: calls}
			if m.Replay.Provider == ProviderName {
				w.ReasoningDetails = m.Replay.Data
			}
			out = append(out, w)
		}
	}
	return out
}

// toolResultContent marks an error result in the content, because OpenAI tool
// messages have no error flag.
func toolResultContent(r model.ToolResult) string {
	if !r.IsError {
		return string(r.Content)
	}
	b, _ := json.Marshal(struct {
		IsError bool            `json:"is_error"`
		Result  json.RawMessage `json:"result"`
	}{true, r.Content})
	return string(b)
}

func parseResponse(raw []byte) (model.Response, error) {
	var w wireResponse
	if err := json.Unmarshal(raw, &w); err != nil {
		return model.Response{}, invalidResponse("decode body: %v", err)
	}
	out := model.Response{Model: w.Model}
	if w.Usage != nil {
		out.Usage = model.Usage{InputTokens: w.Usage.PromptTokens, OutputTokens: w.Usage.CompletionTokens}
		if w.Usage.Cost != nil {
			out.Usage.CostUSD, out.Usage.CostKnown = *w.Usage.Cost, true
		}
	}
	if w.Error != nil {
		return out, w.Error.toError()
	}
	if len(w.Choices) == 0 {
		return out, invalidResponse("no choices in the reply")
	}
	ch := w.Choices[0]
	if ch.FinishReason == "error" || ch.Error != nil {
		if ch.Error == nil {
			ch.Error = &wireError{Message: "generation failed"}
		}
		return out, ch.Error.toError()
	}
	refusal := ""
	if ch.Message.Refusal != nil {
		refusal = *ch.Message.Refusal
	}
	if ch.FinishReason == "content_filter" || ch.NativeFinishReason == "refusal" || refusal != "" {
		out.StopReason = model.StopRefusal
		category := cmp.Or(ch.NativeFinishReason, ch.FinishReason)
		return out, &model.Error{Kind: model.ErrRefused, Provider: ProviderName, Category: category, Message: refusal}
	}

	switch ch.FinishReason {
	case "stop":
		out.StopReason = model.StopEndTurn
	case "tool_calls":
		out.StopReason = model.StopToolUse
	case "length":
		out.StopReason = model.StopMaxTokens
	default:
		out.StopReason = model.StopOther
	}
	// A reply cut off at max_tokens can hold half-written tool calls, so
	// they are dropped. Complete tool calls under any other finish reason
	// still ask for tools.
	if len(ch.Message.ToolCalls) > 0 && out.StopReason != model.StopMaxTokens {
		out.StopReason = model.StopToolUse
	}
	if out.StopReason == model.StopToolUse {
		seen := map[string]bool{}
		for i, tc := range ch.Message.ToolCalls {
			call, err := parseToolCall(tc)
			if err == nil && seen[call.ID] {
				err = fmt.Errorf("ID %q is used twice", call.ID)
			}
			if err != nil {
				return usageOnly(out), invalidResponse("tool_calls[%d]: %v", i, err)
			}
			seen[call.ID] = true
			out.ToolCalls = append(out.ToolCalls, call)
		}
	}
	if ch.Message.Content != nil {
		out.Text = *ch.Message.Content
	}
	if d := bytes.TrimSpace(ch.Message.ReasoningDetails); len(d) > 0 && !bytes.Equal(d, []byte("null")) {
		out.Replay = model.Replay{Provider: ProviderName, Data: bytes.Clone(d)}
	}
	return out, nil
}

// usageOnly keeps what a caller needs to settle its budget from a reply that
// it cannot use.
func usageOnly(r model.Response) model.Response {
	return model.Response{Model: r.Model, Usage: r.Usage, StopReason: r.StopReason}
}

func parseToolCall(tc wireToolCall) (model.ToolCall, error) {
	if tc.Type != "" && tc.Type != "function" {
		return model.ToolCall{}, fmt.Errorf("unsupported type %q", tc.Type)
	}
	if tc.ID == "" || tc.Function.Name == "" {
		return model.ToolCall{}, errors.New("missing ID or name")
	}
	args := strings.TrimSpace(tc.Function.Arguments)
	if args == "" {
		args = "{}"
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(args), &obj); err != nil || obj == nil {
		return model.ToolCall{}, fmt.Errorf("arguments of %s are not a JSON object", tc.Function.Name)
	}
	return model.ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: json.RawMessage(args)}, nil
}

func invalidResponse(format string, args ...any) error {
	return &model.Error{Kind: model.ErrInvalidResponse, Provider: ProviderName, Message: fmt.Sprintf(format, args...)}
}

// errorText returns the message of an OpenRouter error body, or the body
// itself when it has another shape.
func errorText(raw []byte) string {
	var w struct {
		Error *wireError `json:"error"`
	}
	if json.Unmarshal(raw, &w) == nil && w.Error != nil && w.Error.Message != "" {
		return w.Error.Message
	}
	return string(raw)
}

// toError turns an error object inside a 200 reply into a model error. Its
// code is an HTTP status when OpenRouter knows one.
func (e *wireError) toError() error {
	code := e.code()
	msg := e.Message
	if code != 0 {
		msg = fmt.Sprintf("error code %d in reply: %s", code, e.Message)
	}
	if code >= 400 {
		me := model.StatusError(ProviderName, code, nil, msg)
		me.StatusCode = http.StatusOK
		return me
	}
	return &model.Error{Kind: model.ErrUnavailable, Provider: ProviderName, StatusCode: http.StatusOK, Message: msg}
}

func (e *wireError) code() int {
	s := strings.Trim(string(bytes.TrimSpace(e.Code)), `"`)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}
