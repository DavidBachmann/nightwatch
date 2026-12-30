package investigator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/anthropic"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/model/openrouter"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// cutOffMark is in every part of a cut-off reply. No later request may
// carry it.
const cutOffMark = "CUTOFFMARK"

// cutOffTurn is a reply that reached the output limit. The adapters have
// already dropped its half-written tool call.
func cutOffTurn() fake.Step {
	return fake.Step{Response: model.Response{
		Text:       cutOffMark + " The report follows.",
		StopReason: model.StopMaxTokens,
		Model:      expertModel,
		Usage:      model.Usage{InputTokens: 1000, OutputTokens: 4096},
		Replay:     model.Replay{Provider: "fake", Data: json.RawMessage(`{"reasoning":"` + cutOffMark + `"}`)},
	}}
}

func cutOffNote(terminal string) string {
	return "Your last answer was cut off at the output limit. Call " + terminal + " now, and keep every text short."
}

func endTurn() fake.Step {
	return fake.Step{Response: model.Response{Text: "I have enough evidence.", StopReason: model.StopEndTurn, Model: expertModel}}
}

// The model is cut off while it writes the sign-in report. The job leaves
// the cut-off reply out, asks once for the report, and reports with the
// model's second try.
func TestCutOffGetsOneMoreCall(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", 14), follow("c3", 15), follow("c4", exportSession))),
		fixed(cutOffTurn()),
		submitFrom("c5", nil),
	}

	res, raw := e.run(e.signInJob("job-cut-off"))

	if res.Status != StatusReported || res.SignInReport == nil || res.SignInReport.Source != report.SourceModel ||
		len(entries(res, TraceFallback)) != 0 {
		t.Fatalf("result = %s, want the model's report and no fallback", raw)
	}
	wantModelTrace(t, res, "tool_use", "tool_use", "max_tokens", "cut_off", "tool_use")
	if cut := entries(res, TraceModel)[3]; cut.Name != expertModel || cut.Detail != "max_output_tokens=8192" {
		t.Errorf("cut-off entry = %+v", cut)
	}
	if res.Usage.ModelCalls != 4 {
		t.Errorf("model calls = %d, want 4", res.Usage.ModelCalls)
	}

	seen := p.seen()
	if len(seen) != 4 {
		t.Fatalf("model got %d requests, want 4", len(seen))
	}
	before, after := seen[2].Messages, seen[3].Messages
	if len(after) != len(before) {
		t.Fatalf("the request after the cut-off has %d messages, want the %d of the request before it", len(after), len(before))
	}
	last := after[len(after)-1]
	wantParts := append(slices.Clone(before[len(before)-1].Parts), model.Text{Text: cutOffNote(toolSubmitSignInReport)})
	if last.Role != model.RoleUser || !partsEqual(last.Parts, wantParts) {
		t.Errorf("last message = %+v, want the tool results and then the note", last)
	}
	if b, _ := json.Marshal(after); bytes.Contains(b, []byte(cutOffMark)) {
		t.Errorf("the request after the cut-off carries the cut-off reply: %s", b)
	}
}

func partsEqual(a, b []model.Part) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return len(a) == len(b) && bytes.Equal(x, y)
}

// The extra call after a cut-off happens once per job and stays within
// the recipe's model calls.
func TestCutOffLimits(t *testing.T) {
	for name, tt := range map[string]struct {
		steps     func(e *env) []fake.Step
		calls     int
		reason    string
		wantTrace []string
	}{
		"second cut-off": {
			steps:     func(e *env) []fake.Step { return e.gather(cutOffTurn(), cutOffTurn()) },
			calls:     4,
			reason:    reasonModelStopped,
			wantTrace: []string{"tool_use", "tool_use", "max_tokens", "cut_off", "max_tokens"},
		},
		"no model call left": {
			steps: func(e *env) []fake.Step {
				return e.gather(endTurn(), endTurn(), cutOffTurn(), submit("s1", attackSubmission()))
			},
			calls:     5,
			reason:    reasonModelCallLimit,
			wantTrace: []string{"tool_use", "tool_use", "end_turn", "end_turn", "max_tokens", "cut_off"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := fake.New()
			e := newEnv(t, setup{provider: p})
			e.seedAttack()
			p.Push(tt.steps(e)...)

			res, _ := e.run(e.job("job-cut-off-limits", RoleExpert))

			wantFallback(t, res, tt.reason)
			wantModelTrace(t, res, tt.wantTrace...)
			if n := len(p.Requests()); n != tt.calls || res.Usage.ModelCalls != tt.calls {
				t.Errorf("model got %d requests, usage %+v; want %d calls", n, res.Usage, tt.calls)
			}
		})
	}
}

// The sign-in recipe sends the larger output limit. The other Expert
// recipe keeps 4,096 tokens.
func TestOutputLimitPerRecipe(t *testing.T) {
	signIn, activity := fake.New(), fake.New()
	e := newEnv(t, setup{provider: signIn})
	e.seedSignIn()
	e.run(e.signInJob("job-limit-sign-in"))
	a := newEnv(t, setup{provider: activity})
	a.seedAttack()
	a.run(a.job("job-limit-activity", RoleExpert))

	for name, tt := range map[string]struct {
		p    *fake.Provider
		want int
	}{"sign-in": {signIn, 8192}, "activity": {activity, 4096}} {
		reqs := tt.p.Requests()
		if len(reqs) == 0 || reqs[0].MaxOutputTokens != tt.want {
			t.Errorf("%s: requests = %+v, want max output tokens %d", name, reqs, tt.want)
		}
	}
}

// scriptedAPI answers each request with the next scripted body and keeps
// every request body.
type scriptedAPI struct {
	mu      sync.Mutex
	replies []string
	bodies  [][]byte
}

func (s *scriptedAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, body)
	var reply string
	if len(s.replies) > 0 {
		reply, s.replies = s.replies[0], s.replies[1:]
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if reply == "" {
		// Neither adapter retries a 400, so a short script fails plainly.
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"type":"error","error":{"type":"invalid_request_error","message":"no scripted reply left"}}`)
		return
	}
	fmt.Fprint(w, reply)
}

func (s *scriptedAPI) requests() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.bodies)
}

func encodeJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// anthropicReply encodes a scripted tool turn as a Messages API reply with
// a signed thinking block.
func anthropicReply(n int, r model.Response) string {
	content := []any{map[string]any{"type": "thinking", "thinking": "", "signature": fmt.Sprintf("sig-%d", n)}}
	for _, c := range r.ToolCalls {
		content = append(content, map[string]any{"type": "tool_use", "id": c.ID, "name": c.Name, "input": c.Arguments})
	}
	return encodeJSON(map[string]any{
		"id": fmt.Sprintf("msg_%d", n), "type": "message", "role": "assistant", "model": r.Model,
		"content": content, "stop_reason": "tool_use", "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": r.Usage.InputTokens, "output_tokens": r.Usage.OutputTokens},
	})
}

// The cut-off replies hold text, reasoning and a half-written report call.
var (
	routerCutOff = encodeJSON(map[string]any{
		"model": expertModel,
		"choices": []any{map[string]any{"finish_reason": "length", "message": map[string]any{
			"content":           cutOffMark + " Writing the report.",
			"tool_calls":        []any{map[string]any{"id": "call_cut", "type": "function", "function": map[string]any{"name": toolSubmitReport, "arguments": `{"assessment":"susp`}}},
			"reasoning_details": []any{map[string]any{"type": "reasoning.text", "text": cutOffMark + " thinking"}},
		}}},
		"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 4096},
	})
	anthropicCutOff = encodeJSON(map[string]any{
		"id": "msg_cut", "type": "message", "role": "assistant", "model": expertModel,
		"content": []any{
			map[string]any{"type": "thinking", "thinking": cutOffMark, "signature": "sig-cut"},
			map[string]any{"type": "text", "text": cutOffMark + " Writing the report."},
			map[string]any{"type": "tool_use", "id": "toolu_cut", "name": toolSubmitReport, "input": map[string]any{}},
		},
		"stop_reason": "max_tokens", "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1000, "output_tokens": 4096},
	})
)

// The request after a cut-off is the request before it with the note
// added to its last user turn, in the body that each adapter sends. Each
// body passes the adapter's conversation rules.
func TestCutOffRequestSuitsBothAdapters(t *testing.T) {
	for name, tt := range map[string]struct {
		provider func(*httptest.Server) (model.Provider, error)
		turn     func(n int, s fake.Step) string
		cutOff   string
		check    func(t *testing.T, bodies [][]byte)
	}{
		"openrouter": {
			provider: func(srv *httptest.Server) (model.Provider, error) {
				return openrouter.New(openrouter.Config{BaseURL: srv.URL, Mode: connector.ModeDev, APIKey: "test-key", HTTPClient: srv.Client()})
			},
			turn:   func(_ int, s fake.Step) string { return encodeJSON(routerReply(s.Response)) },
			cutOff: routerCutOff,
			check:  checkRouterBodies,
		},
		"anthropic": {
			provider: func(srv *httptest.Server) (model.Provider, error) {
				return anthropic.New(anthropic.Config{BaseURL: srv.URL, Mode: connector.ModeDev, APIKey: "test-key", HTTPClient: srv.Client()})
			},
			turn:   func(n int, s fake.Step) string { return anthropicReply(n, s.Response) },
			cutOff: anthropicCutOff,
			check:  checkAnthropicBodies,
		},
	} {
		t.Run(name, func(t *testing.T) {
			api := &scriptedAPI{}
			srv := httptest.NewTLSServer(api)
			t.Cleanup(srv.Close)
			p, err := tt.provider(srv)
			if err != nil {
				t.Fatal(err)
			}
			e := newEnv(t, setup{provider: p})
			e.seedAttack()
			for i, s := range e.gather() {
				api.replies = append(api.replies, tt.turn(i+1, s))
			}
			api.replies = append(api.replies, tt.cutOff, tt.turn(4, submit("s1", attackSubmission())))

			res, raw := e.run(e.job("job-cut-off-"+name, RoleExpert))

			wantModelReport(t, res, raw)
			wantModelTrace(t, res, "tool_use", "tool_use", "max_tokens", "cut_off", "tool_use")
			bodies := api.requests()
			if len(bodies) != 4 {
				t.Fatalf("the API got %d requests, want 4", len(bodies))
			}
			for _, marker := range []string{cutOffMark, "call_cut", "toolu_cut", "sig-cut"} {
				if bytes.Contains(bodies[3], []byte(marker)) {
					t.Errorf("the request after the cut-off carries %q: %s", marker, bodies[3])
				}
			}
			tt.check(t, bodies)
		})
	}
}

func bodyMessages(t *testing.T, body []byte) []json.RawMessage {
	t.Helper()
	var b struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &b); err != nil || len(b.Messages) == 0 {
		t.Fatalf("request body %s: %v", body, err)
	}
	return b.Messages
}

type routerMessage struct {
	Role       string  `json:"role"`
	Content    *string `json:"content"`
	ToolCallID string  `json:"tool_call_id"`
	ToolCalls  []struct {
		ID string `json:"id"`
	} `json:"tool_calls"`
}

// checkRouterBodies checks OpenAI chat rules: the system message first, tool
// messages right after the assistant message that called them, one for
// each call, no empty assistant message, and no assistant message last.
// After the cut-off, the request repeats the one before it and adds one
// user message with the note.
func checkRouterBodies(t *testing.T, bodies [][]byte) {
	t.Helper()
	for k, body := range bodies {
		raw := bodyMessages(t, body)
		msgs := make([]routerMessage, len(raw))
		for i := range raw {
			if err := json.Unmarshal(raw[i], &msgs[i]); err != nil {
				t.Fatalf("request %d message %d: %v", k+1, i, err)
			}
		}
		var pending []string
		for i, m := range msgs {
			if i == 0 {
				if m.Role != "system" {
					t.Errorf("request %d: message 0 is %s, want system", k+1, m.Role)
				}
				continue
			}
			if m.Role == "tool" {
				if !slices.Contains(pending, m.ToolCallID) {
					t.Errorf("request %d message %d: tool message %q answers no pending call", k+1, i, m.ToolCallID)
				}
				pending = slices.DeleteFunc(pending, func(id string) bool { return id == m.ToolCallID })
				continue
			}
			if len(pending) > 0 {
				t.Errorf("request %d message %d: calls %v have no tool message", k+1, i, pending)
			}
			switch {
			case m.Role == "assistant" && m.Content == nil && len(m.ToolCalls) == 0:
				t.Errorf("request %d message %d: assistant message without content or tool calls", k+1, i)
			case m.Role == "assistant":
				for _, c := range m.ToolCalls {
					pending = append(pending, c.ID)
				}
			case m.Role != "user" || m.Content == nil:
				t.Errorf("request %d message %d: %s message without content", k+1, i, m.Role)
			}
		}
		if len(pending) > 0 || msgs[len(msgs)-1].Role == "assistant" {
			t.Errorf("request %d ends with an assistant message or with unanswered calls %v", k+1, pending)
		}
	}

	before, after := bodyMessages(t, bodies[2]), bodyMessages(t, bodies[3])
	if len(after) != len(before)+1 {
		t.Fatalf("the request after the cut-off has %d messages, want %d", len(after), len(before)+1)
	}
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			t.Errorf("message %d changed after the cut-off:\n%s\n%s", i, before[i], after[i])
		}
	}
	var note routerMessage
	if json.Unmarshal(after[len(after)-1], &note) != nil || note.Role != "user" || note.Content == nil || *note.Content != cutOffNote(toolSubmitReport) {
		t.Errorf("last message = %s, want the note as a user message", after[len(after)-1])
	}
}

type anthropicMessage struct {
	Role    string            `json:"role"`
	Content []json.RawMessage `json:"content"`
}

type anthropicBlock struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	ToolUseID string `json:"tool_use_id"`
	Text      string `json:"text"`
}

// checkAnthropicBodies checks Messages API rules: roles alternate from the
// user, no message is empty, a user turn starts with one tool result for
// each call of the assistant turn before it, and a user turn comes last.
// After the cut-off, the request repeats the one before it and adds the
// note as a text block after the tool results.
func checkAnthropicBodies(t *testing.T, bodies [][]byte) {
	t.Helper()
	decode := func(k int, raw []json.RawMessage) ([]anthropicMessage, [][]anthropicBlock) {
		msgs := make([]anthropicMessage, len(raw))
		blocks := make([][]anthropicBlock, len(raw))
		for i := range raw {
			if err := json.Unmarshal(raw[i], &msgs[i]); err != nil {
				t.Fatalf("request %d message %d: %v", k+1, i, err)
			}
			blocks[i] = make([]anthropicBlock, len(msgs[i].Content))
			for j := range msgs[i].Content {
				if err := json.Unmarshal(msgs[i].Content[j], &blocks[i][j]); err != nil {
					t.Fatalf("request %d message %d block %d: %v", k+1, i, j, err)
				}
			}
		}
		return msgs, blocks
	}
	for k, body := range bodies {
		msgs, blocks := decode(k, bodyMessages(t, body))
		var pending []string
		for i, m := range msgs {
			want := "user"
			if i%2 == 1 {
				want = "assistant"
			}
			if m.Role != want || len(blocks[i]) == 0 {
				t.Errorf("request %d message %d: role %s with %d blocks, want %s with content", k+1, i, m.Role, len(blocks[i]), want)
				continue
			}
			if m.Role == "assistant" {
				for _, b := range blocks[i] {
					if b.Type == "tool_use" {
						pending = append(pending, b.ID)
					}
				}
				continue
			}
			var answered []string
			for j, b := range blocks[i] {
				if b.Type != "tool_result" {
					continue
				}
				if j != len(answered) {
					t.Errorf("request %d message %d: a tool result comes after other content", k+1, i)
				}
				answered = append(answered, b.ToolUseID)
			}
			slices.Sort(answered)
			slices.Sort(pending)
			if !slices.Equal(answered, pending) {
				t.Errorf("request %d message %d: results for %v, want %v", k+1, i, answered, pending)
			}
			pending = nil
		}
		if len(msgs)%2 == 0 {
			t.Errorf("request %d ends with an assistant message", k+1)
		}
	}

	before, after := bodyMessages(t, bodies[2]), bodyMessages(t, bodies[3])
	if len(after) != len(before) {
		t.Fatalf("the request after the cut-off has %d messages, want %d", len(after), len(before))
	}
	n := len(before) - 1
	for i := range n {
		if !bytes.Equal(before[i], after[i]) {
			t.Errorf("message %d changed after the cut-off:\n%s\n%s", i, before[i], after[i])
		}
	}
	lastBefore, _ := decode(2, before[n:])
	lastAfter, blocksAfter := decode(3, after[n:])
	got, want := lastAfter[0].Content, lastBefore[0].Content
	if len(got) != len(want)+1 {
		t.Fatalf("last message has %d blocks, want %d", len(got), len(want)+1)
	}
	for j := range want {
		if !bytes.Equal(got[j], want[j]) {
			t.Errorf("block %d of the last message changed: %s, want %s", j, got[j], want[j])
		}
	}
	if note := blocksAfter[0][len(want)]; note.Type != "text" || note.Text != cutOffNote(toolSubmitReport) {
		t.Errorf("last block = %s, want the note", got[len(want)])
	}
}
