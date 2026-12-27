package model

import (
	"errors"
	"fmt"
	"math"
)

// ErrUnknownPrice means the price table has no entry for a model. A route
// without a price must not run, because its cost cannot be reserved.
var ErrUnknownPrice = errors.New("no pinned price for model")

// Price is what a model costs in USD per million tokens.
type Price struct {
	InputPerMTok  float64 `json:"input_per_mtok"`
	OutputPerMTok float64 `json:"output_per_mtok"`
}

// Cost returns the USD cost of the given token counts.
func (p Price) Cost(inputTokens, outputTokens int64) float64 {
	return (float64(inputTokens)*p.InputPerMTok + float64(outputTokens)*p.OutputPerMTok) / 1e6
}

// PriceTable maps a model ID to its pinned price.
type PriceTable map[string]Price

// Lookup returns the price of a model. It returns an error that matches
// ErrUnknownPrice when the table has no entry.
func (t PriceTable) Lookup(model string) (Price, error) {
	p, ok := t[model]
	if !ok {
		return Price{}, fmt.Errorf("%w %q", ErrUnknownPrice, model)
	}
	if !validPrice(p.InputPerMTok) || !validPrice(p.OutputPerMTok) {
		return Price{}, fmt.Errorf("price of model %q must be a finite number of zero or more", model)
	}
	return p, nil
}

func validPrice(v float64) bool {
	return v >= 0 && !math.IsInf(v, 0) && !math.IsNaN(v)
}

// Provider framing (role markers, tool-use instructions, schema layout) adds
// tokens that the request text does not show. These allowances cover it.
const (
	requestOverheadTokens = 1024
	partOverheadTokens    = 16
)

// EstimateMaxCost returns an upper estimate of one call's cost in USD, for a
// budget reservation before the call. It assumes the reply uses all of
// MaxOutputTokens. It counts one input token per byte of text, which bounds
// byte-level tokenizers from above. For a replayed turn it counts the larger
// of the replay's size and the output tokens that produced it, because hidden
// reasoning can bill more than its encoding shows. Callers still reconcile
// the reservation with Response.Usage.
func EstimateMaxCost(req Request, price Price) float64 {
	return price.Cost(estimateInputTokens(req), int64(max(req.MaxOutputTokens, 0)))
}

func estimateInputTokens(req Request) int64 {
	n := int64(requestOverheadTokens + len(req.System))
	for _, t := range req.Tools {
		n += partOverheadTokens + int64(len(t.Name)+len(t.Description)+len(t.Schema))
	}
	for _, m := range req.Messages {
		n += max(int64(len(m.Replay.Data)), m.Replay.OutputTokens)
		for _, p := range m.Parts {
			n += partOverheadTokens
			switch p := p.(type) {
			case Text:
				n += int64(len(p.Text))
			case ToolCall:
				n += int64(len(p.ID) + len(p.Name) + len(p.Arguments))
			case ToolResult:
				n += int64(len(p.CallID) + len(p.Content))
			}
		}
	}
	return n
}
