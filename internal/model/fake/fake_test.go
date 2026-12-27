package fake

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/model"
)

func request(text string) model.Request {
	return model.Request{
		Model:           "guard-model",
		Messages:        []model.Message{{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: text}}}},
		MaxOutputTokens: 1024,
	}
}

func TestRecordsRequestsAndReplaysSteps(t *testing.T) {
	refused := &model.Error{Kind: model.ErrRefused, Category: "cyber"}
	p := New(
		Step{Response: model.Response{Text: "observe", StopReason: model.StopEndTurn}},
		Step{Response: model.Response{StopReason: model.StopRefusal}, Err: refused},
	)
	p.Push(Step{Err: &model.Error{Kind: model.ErrRateLimited}})
	ctx := context.Background()

	resp, err := p.Complete(ctx, request("first"))
	if err != nil || resp.Text != "observe" {
		t.Fatalf("call 1 = %+v, %v", resp, err)
	}
	resp, err = p.Complete(ctx, request("second"))
	if !errors.Is(err, model.ErrRefused) || resp.StopReason != model.StopRefusal {
		t.Fatalf("call 2 = %+v, %v", resp, err)
	}
	if _, err := p.Complete(ctx, request("third")); !errors.Is(err, model.ErrRateLimited) {
		t.Fatalf("call 3 err = %v", err)
	}
	if _, err := p.Complete(ctx, request("fourth")); !errors.Is(err, ErrExhausted) {
		t.Fatalf("call 4 err = %v", err)
	}

	got := p.Requests()
	if len(got) != 4 {
		t.Fatalf("recorded %d requests, want 4", len(got))
	}
	for i, want := range []string{"first", "second", "third", "fourth"} {
		if txt := got[i].Messages[0].Parts[0].(model.Text).Text; txt != want {
			t.Errorf("request %d text = %q, want %q", i, txt, want)
		}
	}
	if p.Remaining() != 0 {
		t.Errorf("Remaining = %d", p.Remaining())
	}
}

func TestRecordingIsACopy(t *testing.T) {
	p := New(Step{})
	args := json.RawMessage(`{"window":"w1"}`)
	req := request("hello")
	req.Messages = append(req.Messages,
		model.Message{Role: model.RoleAssistant, Parts: []model.Part{model.ToolCall{ID: "c", Name: "t", Arguments: args}}},
		model.Message{Role: model.RoleUser, Parts: []model.Part{model.ToolResult{CallID: "c", Content: json.RawMessage(`{}`)}}})
	if _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	copy(args, `{"window":"XX"}`)
	req.Messages[0].Parts[0] = model.Text{Text: "changed"}

	rec := p.Requests()[0]
	if txt := rec.Messages[0].Parts[0].(model.Text).Text; txt != "hello" {
		t.Errorf("recorded text changed to %q", txt)
	}
	if a := string(rec.Messages[1].Parts[0].(model.ToolCall).Arguments); a != `{"window":"w1"}` {
		t.Errorf("recorded arguments changed to %s", a)
	}
}

func TestRejectsInvalidRequestWithoutUsingAStep(t *testing.T) {
	p := New(Step{Response: model.Response{Text: "ok"}})
	if _, err := p.Complete(context.Background(), model.Request{}); !errors.Is(err, model.ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
	if p.Remaining() != 1 || len(p.Requests()) != 1 {
		t.Errorf("remaining = %d, recorded = %d", p.Remaining(), len(p.Requests()))
	}
}

func TestRejectsUnansweredToolCall(t *testing.T) {
	p := New(Step{})
	req := request("hello")
	req.Messages = append(req.Messages,
		model.Message{Role: model.RoleAssistant, Parts: []model.Part{model.ToolCall{ID: "c", Name: "t", Arguments: json.RawMessage(`{}`)}}},
		model.Message{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: "no result"}}})
	if _, err := p.Complete(context.Background(), req); !errors.Is(err, model.ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
}

func TestHonorsCanceledContext(t *testing.T) {
	p := New(Step{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Complete(ctx, request("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if p.Remaining() != 1 {
		t.Error("a canceled call must not use a step")
	}
}

var _ model.Provider = (*Provider)(nil)
