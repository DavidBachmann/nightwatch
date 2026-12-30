package investigator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// The model providers.
const (
	ProviderOpenRouter = "openrouter"
	ProviderAnthropic  = "anthropic"
)

// DefaultStateDir is the state directory on the investigator Sprite.
const DefaultStateDir = "/home/sprite/nightwatch/state"

// DefaultCostCapUSD bounds the model spend of one job when the config sets
// no cap.
const DefaultCostCapUSD = 1.00

// DefaultActivityPrompt is the surge recipe's prompt when the config names
// none.
const DefaultActivityPrompt = PromptExpertV5

// ActivityPrompts lists the prompt versions that Config.ActivityPrompt may
// select.
func ActivityPrompts() []string { return []string{PromptExpertV5, PromptExpertV6, PromptExpertV7} }

// Config is the investigator configuration. It holds no secrets: the
// connector gateway adds the model credential, each job brings its own case
// grant, and checking a wake signature needs only the detector's public key.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	// EvidenceBaseURL is the evidence service on the Fly private network.
	EvidenceBaseURL string      `json:"evidence_base_url"`
	WakeSigning     WakeSigning `json:"wake_signing"`
	Model           ModelConfig `json:"model"`
	// ActivityPrompt selects the prompt of the surge recipe. "expert.v5"
	// names every evidence call in a fixed order. "expert.v6" enforces the
	// required calls and lets the model choose get_deployment and
	// get_identity_history. "expert.v7" is expert.v6 for an installation
	// without job history, and adds compare_response_shape to the model's
	// choices. Empty means DefaultActivityPrompt.
	ActivityPrompt string `json:"activity_prompt"`
	// CostCapUSD bounds the model spend of one job. It is not a monthly
	// cap. Zero means DefaultCostCapUSD.
	CostCapUSD float64 `json:"cost_cap_usd"`
	// StateDir holds the accepted wake nonces and the finished job results,
	// so that a restart neither accepts a replayed request nor runs a
	// finished job again. It must be on the Sprite's disk. Empty means
	// DefaultStateDir.
	StateDir string `json:"state_dir"`
}

// WakeSigning holds the detector's public key, which checks request signatures.
type WakeSigning struct {
	KeyID string `json:"key_id"`
	// PublicKey is the standard base64 Ed25519 public key.
	PublicKey string `json:"public_key"`
}

// ModelConfig selects the model provider and the models of each role.
type ModelConfig struct {
	// Provider is "openrouter" or "anthropic". Empty means openrouter.
	Provider string `json:"provider"`
	// Connector is the lookup name for `sprite-env connectors find`. Empty
	// means the provider name.
	Connector string `json:"connector"`
	// PathPrefix is appended to the connector's gateway base URL. The
	// first-class OpenRouter connector maps to https://openrouter.ai/api, so
	// it needs "/v1". A Custom API connector whose base URL already ends in
	// /api/v1 needs none.
	PathPrefix  string `json:"path_prefix"`
	ExpertModel string `json:"expert_model"`
	GuardModel  string `json:"guard_model"`
	// Prices must name every model above and every fallback model. A model
	// without a price must not run, because its cost cannot be reserved.
	Prices model.PriceTable `json:"prices"`
	// Fallbacks maps a model to the one model that may answer after a
	// refusal. Only the anthropic provider uses it. A call to a model with
	// a fallback reserves the cost of both models, because the refused
	// attempt and the fallback attempt can both bill.
	Fallbacks map[string]string `json:"fallbacks,omitempty"`
}

var pathPrefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

func (c Config) withDefaults() Config {
	if c.ListenAddr == "" {
		c.ListenAddr = "0.0.0.0:8080"
	}
	if c.Model.Provider == "" {
		c.Model.Provider = ProviderOpenRouter
	}
	if c.Model.Connector == "" {
		c.Model.Connector = c.Model.Provider
	}
	if c.CostCapUSD == 0 {
		c.CostCapUSD = DefaultCostCapUSD
	}
	if c.ActivityPrompt == "" {
		c.ActivityPrompt = DefaultActivityPrompt
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	return c
}

// LoadConfig reads the config file at path, fills defaults and validates the
// result. The error lists every problem found.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parseConfig(data []byte) (Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode: %w", err)
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if c.ListenAddr == "" {
		add("listen_addr is required")
	}
	if _, err := client.New(client.Config{BaseURL: c.EvidenceBaseURL}); err != nil {
		add("evidence_base_url: %w", err)
	}

	if err := wakesig.CheckKeyID(c.WakeSigning.KeyID); err != nil {
		add("wake_signing.key_id: %w", err)
	}
	if c.WakeSigning.PublicKey == "" {
		add("wake_signing.public_key is required")
	} else if _, err := wakesig.ParsePublicKey(c.WakeSigning.PublicKey); err != nil {
		add("wake_signing.public_key: %w", err)
	}

	m := c.Model
	switch m.Provider {
	case ProviderOpenRouter, ProviderAnthropic:
	default:
		add("model.provider %q is unknown: use openrouter or anthropic", m.Provider)
	}
	switch {
	case strings.TrimSpace(m.Connector) == "":
		add("model.connector is required")
	case strings.HasPrefix(m.Connector, "-"):
		add("model.connector must not start with '-'")
	}
	if m.PathPrefix != "" && !pathPrefixPattern.MatchString(m.PathPrefix) {
		add("model.path_prefix must be empty or an absolute path of letters, digits and ._~- such as /api/v1")
	}
	for _, seg := range strings.Split(m.PathPrefix, "/") {
		if seg == "." || seg == ".." {
			add("model.path_prefix must not contain . or .. segments")
			break
		}
	}
	checkModel := func(field, id string) {
		if id == "" {
			add("model.%s is required", field)
			return
		}
		if _, err := m.Prices.Lookup(id); err != nil {
			add("model.%s: %w; add it to model.prices", field, err)
		}
	}
	checkModel("expert_model", m.ExpertModel)
	checkModel("guard_model", m.GuardModel)
	if len(m.Fallbacks) > 0 && m.Provider != ProviderAnthropic {
		add("model.fallbacks works only with the anthropic provider")
	}
	for from, to := range m.Fallbacks {
		if from == "" || to == "" || from == to {
			add("model.fallbacks: %q -> %q must name two different models", from, to)
			continue
		}
		checkModel("fallbacks["+from+"]", to)
	}

	if !slices.Contains(ActivityPrompts(), c.ActivityPrompt) {
		add("activity_prompt %q is unknown: use %s", c.ActivityPrompt, strings.Join(ActivityPrompts(), ", "))
	}
	if c.CostCapUSD < 0 || math.IsNaN(c.CostCapUSD) || math.IsInf(c.CostCapUSD, 0) {
		add("cost_cap_usd must be a finite number of zero or more")
	}
	if !filepath.IsAbs(c.StateDir) {
		add("state_dir must be an absolute path")
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid config:\n%w", errors.Join(problems...))
	}
	return nil
}
