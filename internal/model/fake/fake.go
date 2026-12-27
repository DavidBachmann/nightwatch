package fake

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/DavidBachmann/nightwatch/internal/model"
)

// ErrExhausted means the provider received more calls than the script holds.
var ErrExhausted = errors.New("fake model: no scripted step left")

// Step is one scripted reply. When Err is set, Complete returns Response and
// Err together, as a real adapter does for a refusal.
type Step struct {
	Response model.Response
	Err      error
}

// Provider is a scripted model.Provider. It is safe for concurrent use.
type Provider struct {
	mu       sync.Mutex
	steps    []Step
	requests []model.Request
}

// New returns a provider that replays steps in order.
func New(steps ...Step) *Provider {
	return &Provider{steps: steps}
}

// Push appends steps to the script.
func (p *Provider) Push(steps ...Step) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steps = append(p.steps, steps...)
}

// Complete records the request and returns the next step. It validates the
// request as a real adapter does, so a test cannot pass with a request that
// a provider would refuse.
func (p *Provider) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, cloneRequest(req))
	if err := req.Validate(); err != nil {
		return model.Response{}, err
	}
	if err := ctx.Err(); err != nil {
		return model.Response{}, err
	}
	if len(p.steps) == 0 {
		return model.Response{}, ErrExhausted
	}
	s := p.steps[0]
	p.steps = p.steps[1:]
	return s.Response, s.Err
}

// Requests returns copies of the requests received so far, in order.
func (p *Provider) Requests() []model.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]model.Request, len(p.requests))
	for i, r := range p.requests {
		out[i] = cloneRequest(r)
	}
	return out
}

// Remaining returns how many scripted steps are left.
func (p *Provider) Remaining() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.steps)
}

// cloneRequest copies every slice, so that a caller who reuses its buffers
// cannot change what the fake recorded.
func cloneRequest(r model.Request) model.Request {
	r.Tools = slices.Clone(r.Tools)
	for i := range r.Tools {
		r.Tools[i].Schema = bytes.Clone(r.Tools[i].Schema)
	}
	r.Messages = slices.Clone(r.Messages)
	for i := range r.Messages {
		m := &r.Messages[i]
		m.Replay.Data = bytes.Clone(m.Replay.Data)
		m.Parts = slices.Clone(m.Parts)
		for j, part := range m.Parts {
			switch v := part.(type) {
			case model.ToolCall:
				v.Arguments = bytes.Clone(v.Arguments)
				m.Parts[j] = v
			case model.ToolResult:
				v.Content = bytes.Clone(v.Content)
				m.Parts[j] = v
			}
		}
	}
	return r
}
