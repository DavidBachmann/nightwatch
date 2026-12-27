package model

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

func validRequest() Request {
	return Request{
		Model:  "anthropic/claude-opus-5.5",
		System: "You investigate one case.",
		Messages: []Message{
			{Role: RoleUser, Parts: []Part{Text{Text: "Case NW-42."}}},
			{Role: RoleAssistant, Parts: []Part{
				Text{Text: "Checking activity."},
				ToolCall{ID: "call_1", Name: "compare_activity", Arguments: json.RawMessage(`{"window":"w1"}`)},
			}},
			{Role: RoleUser, Parts: []Part{ToolResult{CallID: "call_1", Content: json.RawMessage(`{"status":"ok"}`)}}},
		},
		Tools: []Tool{{
			Name:        "compare_activity",
			Description: "Compare observed and expected counts.",
			Schema:      json.RawMessage(`{"type":"object","properties":{"window":{"type":"string"}}}`),
		}},
		MaxOutputTokens: 4096,
		Effort:          EffortMedium,
	}
}

func TestValidateAcceptsAToolLoop(t *testing.T) {
	if err := validRequest().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := map[string]func(r *Request){
		"no model":       func(r *Request) { r.Model = "" },
		"no max tokens":  func(r *Request) { r.MaxOutputTokens = 0 },
		"unknown effort": func(r *Request) { r.Effort = "minimal" },
		"no messages":    func(r *Request) { r.Messages = nil },
		"unknown role":   func(r *Request) { r.Messages[0].Role = "system" },
		"empty message":  func(r *Request) { r.Messages[0].Parts = nil },
		"empty text":     func(r *Request) { r.Messages[0].Parts = []Part{Text{}} },
		"user tool call": func(r *Request) {
			r.Messages[0].Parts = []Part{ToolCall{ID: "a", Name: "b", Arguments: json.RawMessage(`{}`)}}
		},
		"bad arguments": func(r *Request) {
			r.Messages[1].Parts[1] = ToolCall{ID: "a", Name: "b", Arguments: json.RawMessage(`[1]`)}
		},
		"assistant result": func(r *Request) {
			r.Messages[1].Parts = []Part{ToolResult{CallID: "a", Content: json.RawMessage(`{}`)}}
		},
		"bad result":      func(r *Request) { r.Messages[2].Parts = []Part{ToolResult{CallID: "a", Content: json.RawMessage(`{`)}} },
		"no result ID":    func(r *Request) { r.Messages[2].Parts = []Part{ToolResult{Content: json.RawMessage(`{}`)}} },
		"tool no name":    func(r *Request) { r.Tools[0].Name = "" },
		"tool bad schema": func(r *Request) { r.Tools[0].Schema = json.RawMessage(`"object"`) },
		"duplicate tool":  func(r *Request) { r.Tools = append(r.Tools, r.Tools[0]) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			r := validRequest()
			mutate(&r)
			if err := r.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate() = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestValidateAcceptsReplayWithoutParts(t *testing.T) {
	r := validRequest()
	r.Messages[1] = Message{Role: RoleAssistant, Replay: Replay{Provider: "anthropic", Data: json.RawMessage(`[]`)}}
	r.Messages[2] = Message{Role: RoleUser, Parts: []Part{Text{Text: "Go on."}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateChecksTheConversation(t *testing.T) {
	call := func(id string) Part {
		return ToolCall{ID: id, Name: "compare_activity", Arguments: json.RawMessage(`{}`)}
	}
	result := func(id string) Part { return ToolResult{CallID: id, Content: json.RawMessage(`{}`)} }
	user := func(parts ...Part) Message { return Message{Role: RoleUser, Parts: parts} }
	asst := func(parts ...Part) Message { return Message{Role: RoleAssistant, Parts: parts} }
	text := Text{Text: "x"}

	tests := map[string][]Message{
		"starts with assistant":   {asst(text), user(text)},
		"two user turns":          {user(text), user(text)},
		"two assistant turns":     {user(text), asst(text), asst(text)},
		"call without result":     {user(text), asst(call("a"), call("b")), user(result("a"))},
		"result for no call":      {user(text), asst(call("a")), user(result("a"), result("z"))},
		"result for an old call":  {user(text), asst(call("a")), user(result("a")), asst(text), user(result("a"))},
		"two results for a call":  {user(text), asst(call("a")), user(result("a"), result("a"))},
		"result in first turn":    {user(result("a"))},
		"duplicate call ID":       {user(text), asst(call("a")), user(result("a")), asst(call("a")), user(result("a"))},
		"same ID twice in a turn": {user(text), asst(call("a"), call("a")), user(result("a"))},
		"ends with open calls":    {user(text), asst(call("a"))},
		"bad replay JSON": {user(text), {Role: RoleAssistant, Replay: Replay{Provider: "anthropic", Data: json.RawMessage(`[{`)}},
			user(text)},
	}
	for name, msgs := range tests {
		t.Run(name, func(t *testing.T) {
			r := validRequest()
			r.Messages = msgs
			if err := r.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate() = %v, want ErrInvalidRequest", err)
			}
		})
	}

	ok := validRequest()
	ok.Messages = []Message{user(text), asst(text, call("a"), call("b")), user(result("b"), text, result("a")), asst(text)}
	if err := ok.Validate(); err != nil {
		t.Errorf("a valid loop that ends with an assistant turn: %v", err)
	}
}

func TestAssistantMessage(t *testing.T) {
	resp := Response{
		Text:      "Looking.",
		ToolCalls: []ToolCall{{ID: "c1", Name: "match_jobs", Arguments: json.RawMessage(`{}`)}},
		Replay:    Replay{Provider: "p", Data: json.RawMessage(`[1]`)},
	}
	resp.Usage.OutputTokens = 900
	m, err := resp.AssistantMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m.Role != RoleAssistant || len(m.Parts) != 2 || m.Replay.Provider != "p" || m.Replay.OutputTokens != 900 {
		t.Fatalf("message = %+v", m)
	}
	if _, ok := m.Parts[0].(Text); !ok {
		t.Errorf("first part = %T, want Text", m.Parts[0])
	}
	if c, ok := m.Parts[1].(ToolCall); !ok || c.ID != "c1" {
		t.Errorf("second part = %#v", m.Parts[1])
	}
	if _, err := (Response{StopReason: StopRefusal}).AssistantMessage(); !errors.Is(err, ErrInvalidResponse) {
		t.Errorf("empty reply: err = %v, want ErrInvalidResponse", err)
	}
	thinkingOnly := Response{StopReason: StopMaxTokens, Replay: Replay{Provider: "p", Data: json.RawMessage(`[]`)}}
	if _, err := thinkingOnly.AssistantMessage(); err != nil {
		t.Errorf("a reply with only replay data must be usable: %v", err)
	}
	noReplay, _ := Response{Text: "x", Usage: Usage{OutputTokens: 5}}.AssistantMessage()
	if noReplay.Replay.OutputTokens != 0 {
		t.Error("output tokens belong on the replay only when there is replay data")
	}
}

func TestErrorWithoutKind(t *testing.T) {
	err := &Error{Provider: "anthropic"}
	if got := err.Error(); got != "anthropic: model call failed" {
		t.Errorf("Error() = %q", got)
	}
	if errors.Is(err, ErrUnavailable) || len(err.Unwrap()) != 0 {
		t.Error("an error without a kind or cause must unwrap to nothing")
	}
}

func TestStatusError(t *testing.T) {
	tests := []struct {
		status int
		retry  string
		kind   error
		after  time.Duration
	}{
		{429, "20", ErrRateLimited, 20 * time.Second},
		{429, "Wed, 21 Oct 2026 07:28:00 GMT", ErrRateLimited, 0},
		{429, "-3", ErrRateLimited, 0},
		{402, "", ErrOutOfCredit, 0},
		{408, "", ErrTimeout, 0},
		{500, "", ErrUnavailable, 0},
		{503, "5", ErrUnavailable, 5 * time.Second},
		{529, "", ErrUnavailable, 0},
		{400, "", ErrRejected, 0},
		{401, "", ErrRejected, 0},
		{403, "", ErrRejected, 0},
		{404, "", ErrRejected, 0},
	}
	for _, tt := range tests {
		h := http.Header{}
		if tt.retry != "" {
			h.Set("Retry-After", tt.retry)
		}
		err := StatusError("openrouter", tt.status, h, "upstream says no")
		if !errors.Is(err, tt.kind) {
			t.Errorf("status %d: kind = %v, want %v", tt.status, err.Kind, tt.kind)
		}
		if err.RetryAfter != tt.after {
			t.Errorf("status %d: retry after = %v, want %v", tt.status, err.RetryAfter, tt.after)
		}
	}
}

func TestErrorText(t *testing.T) {
	cause := errors.New("connection reset")
	err := &Error{Kind: ErrRateLimited, Provider: "openrouter", StatusCode: 429, RetryAfter: 3 * time.Second,
		Message: strings.Repeat("x", 2000), Err: cause}
	got := err.Error()
	if !strings.HasPrefix(got, "openrouter: rate limited (HTTP 429, retry after 3s): xxx") {
		t.Errorf("Error() = %.80q", got)
	}
	if len(got) > 700 {
		t.Errorf("Error() is %d bytes; the message must be shortened", len(got))
	}
	if !errors.Is(err, cause) || !errors.Is(err, ErrRateLimited) {
		t.Error("errors.Is must match both the kind and the cause")
	}
}

func TestShortenKeepsUTF8(t *testing.T) {
	s := strings.Repeat("é", maxErrorMessage)
	got := shorten(s)
	if !strings.HasSuffix(got, "...") || !json.Valid([]byte(`"`+got+`"`)) {
		t.Errorf("shorten broke a rune: %q", got[len(got)-8:])
	}
}

func TestPriceTable(t *testing.T) {
	table := PriceTable{
		"claude-opus-5-5": {InputPerMTok: 4, OutputPerMTok: 20},
		"broken":          {InputPerMTok: math.NaN(), OutputPerMTok: 1},
	}
	p, err := table.Lookup("claude-opus-5-5")
	if err != nil || p.OutputPerMTok != 20 {
		t.Fatalf("Lookup = %+v, %v", p, err)
	}
	if _, err := table.Lookup("claude-fable-5-2"); !errors.Is(err, ErrUnknownPrice) {
		t.Errorf("unknown model: err = %v", err)
	}
	if _, err := table.Lookup("broken"); err == nil {
		t.Error("NaN price: want an error")
	}
	if got := p.Cost(1_000_000, 500_000); got != 14 {
		t.Errorf("Cost = %v, want 14", got)
	}
}

func TestEstimateMaxCost(t *testing.T) {
	price := Price{InputPerMTok: 4, OutputPerMTok: 20}
	req := Request{
		Model:           "m",
		Messages:        []Message{{Role: RoleUser, Parts: []Part{Text{Text: strings.Repeat("a", 10_000)}}}},
		MaxOutputTokens: 4096,
	}
	in := int64(requestOverheadTokens + partOverheadTokens + 10_000)
	want := (float64(in)*4 + 4096*20) / 1e6
	if got := EstimateMaxCost(req, price); math.Abs(got-want) > 1e-12 {
		t.Errorf("EstimateMaxCost = %v, want %v", got, want)
	}

	// The estimate grows with every input that reaches the model.
	full := validRequest()
	base := EstimateMaxCost(full, price)
	full.Messages[1].Replay = Replay{Provider: "anthropic", Data: json.RawMessage(strings.Repeat("s", 5000))}
	if EstimateMaxCost(full, price) <= base {
		t.Error("replay data must count toward the estimate")
	}
	// Hidden reasoning can bill more than the replay's size.
	withReplay := EstimateMaxCost(full, price)
	full.Messages[1].Replay.OutputTokens = 20_000
	if got, want := EstimateMaxCost(full, price)-withReplay, float64(20_000-5000)*4/1e6; math.Abs(got-want) > 1e-12 {
		t.Errorf("replay output tokens added %v, want %v", got, want)
	}
	full.Tools[0].Description += strings.Repeat("d", 100)
	full.MaxOutputTokens = 8192
	if EstimateMaxCost(full, price) <= base {
		t.Error("tools and max output must count toward the estimate")
	}
}
