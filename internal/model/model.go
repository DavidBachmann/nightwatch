package model

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// DefaultCallTimeout bounds one model call. The connector gateway closes a
// request after 120 seconds, so a call must end well before that.
const DefaultCallTimeout = 100 * time.Second

// Provider sends one request to a model and returns its reply. When the
// model refuses, or a reply arrives but cannot be used, Complete returns the
// reply's usage, model and stop reason together with the error, so that the
// caller can settle its budget reservation.
type Provider interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// Request is one call to a model.
type Request struct {
	Model  string
	System string
	// Messages alternate between the user and the assistant, starting with
	// the user.
	Messages []Message
	Tools    []Tool
	// MaxOutputTokens bounds the reply, including any hidden reasoning.
	MaxOutputTokens int
	// Effort is empty for the provider's default.
	Effort Effort
}

// Effort sets how much the model reasons before it answers.
type Effort string

// The effort levels that both adapters accept.
const (
	EffortLow    Effort = "low"
	EffortMedium Effort = "medium"
	EffortHigh   Effort = "high"
	EffortXHigh  Effort = "xhigh"
	EffortMax    Effort = "max"
)

// Role is the author of a message.
type Role string

// The roles of a conversation. The system prompt is Request.System.
const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// Message is one turn of the conversation.
type Message struct {
	Role  Role
	Parts []Part
	// Replay is set on an assistant turn that Response.AssistantMessage
	// built. The provider that wrote it may send it back in place of Parts,
	// so do not edit Parts on such a turn, and answer every tool call in it.
	Replay Replay
}

// Replay is a provider's own encoding of an assistant turn. Some providers
// need parts of a turn back exactly as they sent them, such as signed
// reasoning blocks in a tool loop. Other providers ignore it.
//
// Data can hold readable model reasoning. Never write it to logs or to the
// case timeline.
type Replay struct {
	Provider string
	Data     json.RawMessage
	// OutputTokens is the output that produced Data. Hidden reasoning can
	// bill more input on replay than Data's size shows, so EstimateMaxCost
	// counts the larger of the two.
	OutputTokens int64
}

// Part is one piece of a message: Text, ToolCall or ToolResult.
type Part interface {
	isPart()
}

// Text is plain text from the user or the assistant.
type Text struct {
	Text string
}

// ToolCall is the assistant's request to run a tool.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// ToolResult is the outcome of a tool call, sent in a user message.
type ToolResult struct {
	CallID  string
	Content json.RawMessage
	IsError bool
}

func (Text) isPart()       {}
func (ToolCall) isPart()   {}
func (ToolResult) isPart() {}

// Tool is a tool that the model may call.
type Tool struct {
	Name        string
	Description string
	// Schema is the JSON schema of the tool's arguments.
	Schema json.RawMessage
}

// StopReason says why the model stopped.
type StopReason string

// The stop reasons that adapters report.
const (
	StopEndTurn   StopReason = "end_turn"
	StopToolUse   StopReason = "tool_use"
	StopMaxTokens StopReason = "max_tokens"
	StopRefusal   StopReason = "refusal"
	StopOther     StopReason = "other"
)

// Response is a model's reply.
type Response struct {
	Text string
	// ToolCalls is set only when StopReason is StopToolUse. Run tool calls
	// only in that case.
	ToolCalls  []ToolCall
	StopReason StopReason
	Usage      Usage
	// Model is the model that served the request. It differs from the
	// requested model when a fallback model answered.
	Model  string
	Replay Replay
}

// Usage is what one call consumed. It covers every attempt that the provider
// made for the call, including a refused attempt before a fallback. After a
// fallback the token counts add up two models with different prices, so a
// cost from one model's price is only an estimate.
type Usage struct {
	InputTokens  int64
	OutputTokens int64
	// CostUSD is the provider's reported charge. It is valid only when
	// CostKnown is true.
	CostUSD   float64
	CostKnown bool
}

// AssistantMessage returns the reply as an assistant turn to append to the
// conversation. Text comes first, then the tool calls in order. It returns an
// error that matches ErrInvalidResponse when the reply holds nothing to
// append, as after a refusal.
func (r Response) AssistantMessage() (Message, error) {
	m := Message{Role: RoleAssistant, Replay: r.Replay}
	if len(m.Replay.Data) > 0 {
		m.Replay.OutputTokens = r.Usage.OutputTokens
	}
	if r.Text != "" {
		m.Parts = append(m.Parts, Text{Text: r.Text})
	}
	for _, c := range r.ToolCalls {
		m.Parts = append(m.Parts, c)
	}
	if len(m.Parts) == 0 && len(m.Replay.Data) == 0 {
		return Message{}, fmt.Errorf("%w: the reply has no text, tool calls or replay data", ErrInvalidResponse)
	}
	return m, nil
}

// Validate checks the request before it leaves the process. Adapters call it
// first, so that a malformed request costs no money.
func (r Request) Validate() error {
	if r.Model == "" {
		return invalid("model is empty")
	}
	if r.MaxOutputTokens <= 0 {
		return invalid("max output tokens must be positive")
	}
	switch r.Effort {
	case "", EffortLow, EffortMedium, EffortHigh, EffortXHigh, EffortMax:
	default:
		return invalid("unknown effort %q", r.Effort)
	}
	if len(r.Messages) == 0 {
		return invalid("no messages")
	}
	if err := validateConversation(r.Messages); err != nil {
		return err
	}
	names := make(map[string]bool, len(r.Tools))
	for i, t := range r.Tools {
		switch {
		case t.Name == "":
			return invalid("tools[%d]: name is empty", i)
		case names[t.Name]:
			return invalid("tools[%d]: duplicate name %q", i, t.Name)
		case !isJSONObject(t.Schema):
			return invalid("tools[%d] %s: schema is not a JSON object", i, t.Name)
		}
		names[t.Name] = true
	}
	return nil
}

// validateConversation checks each message, that roles alternate starting
// with the user, that tool call IDs are unique, and that each user turn
// answers exactly the tool calls of the assistant turn before it.
func validateConversation(msgs []Message) error {
	calls := map[string]bool{}
	var pending []string
	for i, m := range msgs {
		if err := m.validate(); err != nil {
			return invalid("messages[%d]: %v", i, err)
		}
		want := RoleUser
		if i%2 == 1 {
			want = RoleAssistant
		}
		if m.Role != want {
			return invalid("messages[%d]: role is %s, want %s; roles alternate starting with the user", i, m.Role, want)
		}
		if m.Role == RoleAssistant {
			for _, p := range m.Parts {
				if c, ok := p.(ToolCall); ok {
					if calls[c.ID] {
						return invalid("messages[%d]: tool call ID %q is used twice", i, c.ID)
					}
					calls[c.ID] = true
					pending = append(pending, c.ID)
				}
			}
			continue
		}
		answered := map[string]bool{}
		for _, p := range m.Parts {
			res, ok := p.(ToolResult)
			if !ok {
				continue
			}
			if !slices.Contains(pending, res.CallID) {
				return invalid("messages[%d]: tool result %q answers no call in the previous assistant turn", i, res.CallID)
			}
			if answered[res.CallID] {
				return invalid("messages[%d]: tool call %q has two results", i, res.CallID)
			}
			answered[res.CallID] = true
		}
		for _, id := range pending {
			if !answered[id] {
				return invalid("messages[%d]: tool call %q has no result", i, id)
			}
		}
		pending = nil
	}
	if len(pending) > 0 {
		return invalid("the last assistant turn has tool calls without results")
	}
	return nil
}

func (m Message) validate() error {
	if m.Role != RoleUser && m.Role != RoleAssistant {
		return fmt.Errorf("unknown role %q", m.Role)
	}
	if len(m.Parts) == 0 && len(m.Replay.Data) == 0 {
		return fmt.Errorf("no parts")
	}
	if len(m.Replay.Data) > 0 && !json.Valid(m.Replay.Data) {
		return fmt.Errorf("replay data is not valid JSON")
	}
	for j, p := range m.Parts {
		var err error
		switch p := p.(type) {
		case Text:
			if p.Text == "" {
				err = fmt.Errorf("text is empty")
			}
		case ToolCall:
			switch {
			case m.Role != RoleAssistant:
				err = fmt.Errorf("a tool call must be in an assistant message")
			case p.ID == "" || p.Name == "":
				err = fmt.Errorf("tool call needs an ID and a name")
			case !isJSONObject(p.Arguments):
				err = fmt.Errorf("tool call %s: arguments are not a JSON object", p.ID)
			}
		case ToolResult:
			switch {
			case m.Role != RoleUser:
				err = fmt.Errorf("a tool result must be in a user message")
			case p.CallID == "":
				err = fmt.Errorf("tool result needs a call ID")
			case !json.Valid(p.Content):
				err = fmt.Errorf("tool result %s: content is not valid JSON", p.CallID)
			}
		default:
			err = fmt.Errorf("unknown part type %T", p)
		}
		if err != nil {
			return fmt.Errorf("parts[%d]: %w", j, err)
		}
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(format, args...))
}

func isJSONObject(b json.RawMessage) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == '{' && json.Valid(b)
}
