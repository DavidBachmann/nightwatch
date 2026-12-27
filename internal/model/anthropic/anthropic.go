package anthropic

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
)

// ProviderName names this adapter in errors and in model.Replay.
const ProviderName = "anthropic"

// DefaultMaxResponseBytes bounds the response body that the client reads.
const DefaultMaxResponseBytes = 4 << 20

// Config configures a Client.
type Config struct {
	// BaseURL is the connector's gateway_base_url. The SDK appends
	// "/v1/messages".
	BaseURL string
	// Mode is connector.ModeGateway in production.
	Mode connector.Mode
	// APIKey is used in dev mode only. It must be empty in gateway mode.
	APIKey string
	// HTTPClient sends the requests. Nil means a new http.Client. The client
	// never follows redirects, whatever this client's policy is.
	HTTPClient *http.Client
	// Timeout bounds one call. Zero means model.DefaultCallTimeout.
	Timeout time.Duration
	// MaxResponseBytes bounds the response body. Zero means
	// DefaultMaxResponseBytes.
	MaxResponseBytes int64
	// Fallbacks maps a requested model to the one model that may serve the
	// request after a refusal. A model without an entry gets no fallback.
	// Leave out models that have no server-side fallback, such as
	// claude-haiku-5-5, which rejects the parameter.
	Fallbacks map[string]string
}

// Client calls the Claude Messages API. It is safe for concurrent use.
type Client struct {
	api       sdk.Client
	timeout   time.Duration
	fallbacks map[string]string
}

var _ model.Provider = (*Client)(nil)

// New checks cfg and returns a client.
func New(cfg Config) (*Client, error) {
	return newClient(cfg)
}

// newClient is New with extra SDK options, which tests use to show that the
// gateway guard holds whatever the SDK adds.
func newClient(cfg Config, extra ...option.RequestOption) (*Client, error) {
	if err := connector.ValidateBaseURL(cfg.BaseURL, cfg.Mode); err != nil {
		return nil, fmt.Errorf("anthropic: %w", err)
	}
	if cfg.Mode == connector.ModeGateway && cfg.APIKey != "" {
		return nil, errors.New("anthropic: an API key is not allowed in gateway mode; the gateway adds the credential")
	}
	for from, to := range cfg.Fallbacks {
		if from == "" || to == "" || from == to {
			return nil, fmt.Errorf("anthropic: fallback %q -> %q must name two different models", from, to)
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = model.DefaultCallTimeout
	}
	maxBody := cfg.MaxResponseBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxResponseBytes
	}

	hc := &http.Client{}
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		hc = &copied
	}
	base := hc.Transport
	if cfg.Mode == connector.ModeGateway {
		base = connector.WithoutProxy(base)
	} else if base == nil {
		base = http.DefaultTransport
	}
	hc.Transport = &guardTransport{
		base:             base,
		stripCredentials: cfg.Mode == connector.ModeGateway,
		maxBody:          maxBody,
	}

	return &Client{
		api:       sdk.NewClient(append(sdkOptions(cfg, hc, timeout), extra...)...),
		timeout:   timeout,
		fallbacks: maps.Clone(cfg.Fallbacks),
	}, nil
}

// sdkOptions returns the SDK client options. WithoutEnvironmentDefaults keeps
// the SDK from reading ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN,
// ANTHROPIC_PROFILE, federation variables, profile files, ANTHROPIC_BASE_URL
// and ANTHROPIC_CUSTOM_HEADERS. The caller owns retries, because each attempt
// needs its own budget reservation.
func sdkOptions(cfg Config, hc *http.Client, timeout time.Duration) []option.RequestOption {
	opts := []option.RequestOption{
		option.WithoutEnvironmentDefaults(),
		option.WithBaseURL(cfg.BaseURL),
		option.WithHTTPClient(hc),
		option.WithMaxRetries(0),
		option.WithRequestTimeout(timeout),
		// Spans could carry prompt content to a tracing backend.
		option.WithoutOpenTelemetry(),
	}
	if cfg.Mode == connector.ModeDev && cfg.APIKey != "" {
		opts = append(opts, option.WithAPIKey(cfg.APIKey))
	}
	return opts
}

// Complete sends one Messages API request. On a refusal, and on a reply that
// cannot be used, it returns the usage, model and stop reason of the reply
// with the error.
func (c *Client) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	if err := req.Validate(); err != nil {
		return model.Response{}, err
	}
	params, err := c.buildParams(req)
	if err != nil {
		return model.Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	msg, err := c.api.Beta.Messages.New(ctx, params)
	if err != nil {
		return model.Response{}, classify(ctx, err)
	}
	return parseMessage(msg)
}

func (c *Client) buildParams(req model.Request) (sdk.BetaMessageNewParams, error) {
	p := sdk.BetaMessageNewParams{
		Model:     req.Model,
		MaxTokens: int64(req.MaxOutputTokens),
	}
	if req.System != "" {
		p.System = []sdk.BetaTextBlockParam{{Text: req.System}}
	}
	for i, m := range req.Messages {
		mp, err := buildMessage(m)
		if err != nil {
			return p, fmt.Errorf("%w: messages[%d]: %v", model.ErrInvalidRequest, i, err)
		}
		p.Messages = append(p.Messages, mp)
	}
	for _, t := range req.Tools {
		tp := sdk.BetaToolParam{
			Name: t.Name,
			// The schema goes out as the caller wrote it. Rebuilding it from
			// typed fields could reorder keys, and a changed tools prefix
			// invalidates earlier thinking blocks.
			InputSchema: param.Override[sdk.BetaToolInputSchemaParam](t.Schema),
		}
		if t.Description != "" {
			tp.Description = sdk.String(t.Description)
		}
		p.Tools = append(p.Tools, sdk.BetaToolUnionParam{OfTool: &tp})
	}
	if len(p.Tools) > 0 {
		p.ToolChoice = sdk.BetaToolChoiceUnionParam{OfAuto: &sdk.BetaToolChoiceAutoParam{}}
	}
	if req.Effort != "" {
		p.OutputConfig = sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(req.Effort)}
	}
	if fb := c.fallbacks[req.Model]; fb != "" {
		p.Fallbacks = sdk.BetaFallbacksParamUnion{OfBetaFallbackArray: []sdk.BetaFallbackParam{{Model: fb}}}
		p.Betas = []sdk.AnthropicBeta{sdk.AnthropicBetaServerSideFallback2026_07_01}
	}
	return p, nil
}

func buildMessage(m model.Message) (sdk.BetaMessageParam, error) {
	if m.Role == model.RoleAssistant && m.Replay.Provider == ProviderName && len(m.Replay.Data) > 0 {
		if err := checkReplayCalls(m); err != nil {
			return sdk.BetaMessageParam{}, err
		}
		raw, err := json.Marshal(struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}{"assistant", m.Replay.Data})
		if err != nil {
			return sdk.BetaMessageParam{}, fmt.Errorf("replay data: %w", err)
		}
		a := param.Override[sdk.BetaAssistantMessageParam](json.RawMessage(raw))
		return sdk.BetaMessageParam{OfAssistant: &a}, nil
	}

	var results, others []sdk.BetaContentBlockParamUnion
	for _, part := range m.Parts {
		switch v := part.(type) {
		case model.Text:
			others = append(others, sdk.NewBetaTextBlock(v.Text))
		case model.ToolCall:
			others = append(others, sdk.NewBetaToolUseBlock(v.ID, v.Arguments, v.Name))
		case model.ToolResult:
			results = append(results, sdk.NewBetaToolResultBlock(v.CallID, string(v.Content), v.IsError))
		}
	}
	if m.Role == model.RoleAssistant {
		return sdk.BetaMessageParam{OfAssistant: &sdk.BetaAssistantMessageParam{Content: others}}, nil
	}
	// The API wants tool results before any other content in a user turn.
	return sdk.NewBetaUserMessage(append(results, others...)...), nil
}

// checkReplayCalls makes sure that the replay, which goes out in place of
// Parts, calls the same tools as Parts. Otherwise the tool results that the
// caller sends would not match the calls that the API sees.
func checkReplayCalls(m model.Message) error {
	var blocks []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(m.Replay.Data, &blocks); err != nil {
		return fmt.Errorf("replay data is not a list of content blocks: %w", err)
	}
	var replayIDs, partIDs []string
	for _, b := range blocks {
		if b.Type == "tool_use" {
			replayIDs = append(replayIDs, b.ID)
		}
	}
	for _, p := range m.Parts {
		if c, ok := p.(model.ToolCall); ok {
			partIDs = append(partIDs, c.ID)
		}
	}
	if !slices.Equal(replayIDs, partIDs) {
		return fmt.Errorf("replay calls tools %v but the message parts call %v", replayIDs, partIDs)
	}
	return nil
}

func parseMessage(msg *sdk.BetaMessage) (model.Response, error) {
	out := model.Response{Model: msg.Model, Usage: usageOf(msg.Usage)}
	switch msg.StopReason {
	case sdk.BetaStopReasonRefusal:
		out.StopReason = model.StopRefusal
		return out, &model.Error{
			Kind:     model.ErrRefused,
			Provider: ProviderName,
			Category: string(msg.StopDetails.Category),
			Message:  msg.StopDetails.Explanation,
		}
	case sdk.BetaStopReasonEndTurn:
		out.StopReason = model.StopEndTurn
	case sdk.BetaStopReasonToolUse:
		out.StopReason = model.StopToolUse
	case sdk.BetaStopReasonMaxTokens:
		out.StopReason = model.StopMaxTokens
	default:
		out.StopReason = model.StopOther
	}

	// After a fallback, only text from before the last fallback block may go
	// back to the API, and it is not part of the served model's answer. The
	// fallback block itself stays where it was.
	boundary := -1
	for i, b := range msg.Content {
		if b.Type == "fallback" {
			boundary = i
		}
	}
	var texts []string
	var replay []sdk.BetaContentBlockParamUnion
	seen := map[string]bool{}
	for i, b := range msg.Content {
		if i < boundary && b.Type != "text" {
			continue
		}
		// A tool call outside a tool_use stop, such as one cut off at
		// max_tokens, gets no result, so it must not go back either.
		if b.Type == "tool_use" && out.StopReason != model.StopToolUse {
			continue
		}
		p := b.ToParam()
		switch v := b.AsAny().(type) {
		case sdk.BetaTextBlock:
			if i > boundary {
				texts = append(texts, v.Text)
			}
		case sdk.BetaToolUseBlock:
			call, err := parseToolUse(v)
			if err == nil && seen[call.ID] {
				err = invalidResponse("tool_use ID %q is used twice", call.ID)
			}
			if err != nil {
				return usageOnly(out), err
			}
			seen[call.ID] = true
			out.ToolCalls = append(out.ToolCalls, call)
			// ToParam decodes the input into Go values, which loses digits
			// of large numbers. The raw input goes back instead.
			if p.OfToolUse != nil {
				p.OfToolUse.Input = call.Arguments
			}
		}
		replay = append(replay, p)
	}
	out.Text = strings.Join(texts, "\n\n")
	if len(replay) > 0 {
		data, err := json.Marshal(replay)
		if err != nil {
			return usageOnly(out), &model.Error{Kind: model.ErrInvalidResponse, Provider: ProviderName,
				Message: "encode replay blocks", Err: err}
		}
		out.Replay = model.Replay{Provider: ProviderName, Data: data}
	}
	return out, nil
}

// usageOnly keeps what a caller needs to settle its budget from a reply that
// it cannot use.
func usageOnly(r model.Response) model.Response {
	return model.Response{Model: r.Model, Usage: r.Usage, StopReason: r.StopReason}
}

func invalidResponse(format string, args ...any) error {
	return &model.Error{Kind: model.ErrInvalidResponse, Provider: ProviderName, Message: fmt.Sprintf(format, args...)}
}

func parseToolUse(v sdk.BetaToolUseBlock) (model.ToolCall, error) {
	raw := []byte(v.JSON.Input.Raw())
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil || v.ID == "" || v.Name == "" {
		return model.ToolCall{}, invalidResponse("tool_use %q has no ID, no name or input that is not a JSON object", v.Name)
	}
	return model.ToolCall{ID: v.ID, Name: v.Name, Arguments: raw}, nil
}

// usageOf sums every attempt of the call. With a fallback, the top-level
// usage covers only the attempt that produced the reply.
func usageOf(u sdk.BetaUsage) model.Usage {
	if len(u.Iterations) == 0 {
		return model.Usage{
			InputTokens:  u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens,
			OutputTokens: u.OutputTokens,
		}
	}
	var total model.Usage
	for _, it := range u.Iterations {
		total.InputTokens += it.InputTokens + it.CacheCreationInputTokens + it.CacheReadInputTokens
		total.OutputTokens += it.OutputTokens
	}
	return total
}

func classify(ctx context.Context, err error) error {
	var apiErr *sdk.Error
	if errors.As(err, &apiErr) {
		var h http.Header
		if apiErr.Response != nil {
			h = apiErr.Response.Header
		}
		msg := cmp.Or(apiErr.Message, apiErr.RawJSON())
		e := model.StatusError(ProviderName, apiErr.StatusCode, h, msg)
		// The API reports an empty prepaid balance as a 400.
		if apiErr.Type() == "billing_error" ||
			(apiErr.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(msg), "credit balance is too low")) {
			e.Kind = model.ErrOutOfCredit
		}
		return e
	}
	var redirect *redirectError
	if errors.As(err, &redirect) {
		return &model.Error{Kind: model.ErrRejected, Provider: ProviderName, StatusCode: redirect.status, Err: redirect}
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.Is(err, errBodyTooLarge), errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		return &model.Error{Kind: model.ErrInvalidResponse, Provider: ProviderName, Err: err}
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return &model.Error{Kind: model.ErrTimeout, Provider: ProviderName, Err: err}
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("anthropic: %w", err)
	default:
		return &model.Error{Kind: model.ErrUnavailable, Provider: ProviderName, Err: err}
	}
}

var errBodyTooLarge = errors.New("response body is too large")

// redirectError reports a 3xx reply. The SDK would read it as a success and
// fail to decode it.
type redirectError struct{ status int }

func (e *redirectError) Error() string {
	return fmt.Sprintf("the server answered HTTP %d, and the client follows no redirects", e.status)
}

// guardTransport is the last step before the network. In gateway mode it
// removes credential headers, whatever the SDK set. It turns every redirect
// into an error, because following one would resend the prompt to a host that
// nobody approved. It also bounds the response body.
type guardTransport struct {
	base             http.RoundTripper
	stripCredentials bool
	maxBody          int64
}

func (t *guardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.stripCredentials && (req.Header.Get("Authorization") != "" || req.Header.Get("X-Api-Key") != "") {
		req = req.Clone(req.Context())
		req.Header.Del("Authorization")
		req.Header.Del("X-Api-Key")
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, &redirectError{status: resp.StatusCode}
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, left: t.maxBody}
	return resp, nil
}

type limitedBody struct {
	io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errBodyTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return 0, errBodyTooLarge
	}
	return n, err
}
