package setup

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/model"
)

// OpenRouterModels is OpenRouter's public model list. It needs no key.
const OpenRouterModels = "https://openrouter.ai/api/v1/models"

const (
	modelsTimeout  = 30 * time.Second
	maxModelsBytes = 32 << 20
)

// openRouterModel is the part of a model list entry that setup reads.
// Prices are per token, as decimal strings.
type openRouterModel struct {
	ID      string `json:"id"`
	Pricing struct {
		Prompt     string `json:"prompt"`
		Completion string `json:"completion"`
	} `json:"pricing"`
	SupportedParameters []string `json:"supported_parameters"`
}

// fetchPrices reads OpenRouter's model list and returns the price of each
// model, per million tokens. It refuses a model that is not in the list or
// that cannot call tools, because the Expert works through tool calls.
func fetchPrices(ctx context.Context, client *http.Client, ids []string) (model.PriceTable, error) {
	ctx, cancel := context.WithTimeout(ctx, modelsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OpenRouterModels, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the OpenRouter model list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read the OpenRouter model list: GET %s answered HTTP %d", OpenRouterModels, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsBytes))
	if err != nil {
		return nil, fmt.Errorf("read the OpenRouter model list: %w", err)
	}
	var list struct {
		Data []openRouterModel `json:"data"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("read the OpenRouter model list: the answer is not the expected JSON")
	}
	prices := model.PriceTable{}
	for _, id := range ids {
		i := slices.IndexFunc(list.Data, func(m openRouterModel) bool { return m.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("model %s is not in OpenRouter's model list; pick one from https://openrouter.ai/models", id)
		}
		m := list.Data[i]
		if !slices.Contains(m.SupportedParameters, "tools") {
			return nil, fmt.Errorf("model %s cannot call tools on OpenRouter, and the Expert needs tool calls; pick another model", id)
		}
		in, errIn := perMillion(m.Pricing.Prompt)
		out, errOut := perMillion(m.Pricing.Completion)
		if errIn != nil || errOut != nil {
			return nil, fmt.Errorf("model %s has no fixed price on OpenRouter, so its cost cannot be capped; pick another model", id)
		}
		prices[id] = model.Price{InputPerMTok: in, OutputPerMTok: out}
	}
	return prices, nil
}

// perMillion turns a price per token, a decimal string such as "0.000004",
// into a price per million tokens without float rounding on the way.
func perMillion(perToken string) (float64, error) {
	r, ok := new(big.Rat).SetString(perToken)
	if !ok || r.Sign() < 0 {
		return 0, fmt.Errorf("price %q is not a number of zero or more", perToken)
	}
	f, _ := r.Mul(r, big.NewRat(1_000_000, 1)).Float64()
	return f, nil
}
