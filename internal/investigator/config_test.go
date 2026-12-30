package investigator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigReadsTheExample(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", "deploy", "investigator.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EvidenceBaseURL != "http://nightwatch-evidence.internal:8080" || cfg.Model.Provider != ProviderOpenRouter ||
		cfg.Model.Connector != "openrouter" || cfg.Model.ExpertModel != "anthropic/claude-opus-5.5" ||
		cfg.Model.GuardModel != "anthropic/claude-haiku-5.5" || cfg.CostCapUSD != 1.0 || cfg.StateDir != DefaultStateDir ||
		cfg.ActivityPrompt != PromptExpertV7 {
		t.Errorf("config = %+v", cfg)
	}
	for _, m := range []string{cfg.Model.ExpertModel, cfg.Model.GuardModel} {
		if _, err := cfg.Model.Prices.Lookup(m); err != nil {
			t.Errorf("price of %s: %v", m, err)
		}
	}
}

func TestParseConfigFillsDefaults(t *testing.T) {
	cfg, err := parseConfig([]byte(`{
		"evidence_base_url": "http://nightwatch-evidence.internal:8080",
		"wake_signing": {"key_id": "detector-1", "public_key": "lIosm5o1NAPKQiOo6cOQPvv+QoYw8c5jTz7HCimXiiI="},
		"model": {"expert_model": "e", "guard_model": "g",
			"prices": {"e": {"input_per_mtok": 4, "output_per_mtok": 20}, "g": {"input_per_mtok": 0.1, "output_per_mtok": 0.5}}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "0.0.0.0:8080" || cfg.Model.Provider != ProviderOpenRouter || cfg.Model.Connector != ProviderOpenRouter ||
		cfg.CostCapUSD != DefaultCostCapUSD || cfg.StateDir != DefaultStateDir || cfg.ActivityPrompt != PromptExpertV7 {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestParseConfigListsEveryProblem(t *testing.T) {
	_, err := parseConfig([]byte(`{
		"evidence_base_url": "nightwatch-evidence.internal:8080",
		"wake_signing": {"key_id": "detector 1", "public_key": "not base64"},
		"model": {"provider": "gemini", "connector": "-x", "path_prefix": "/api/../v1",
			"expert_model": "e", "prices": {}, "fallbacks": {"e": "f"}},
		"activity_prompt": "expert.v4",
		"cost_cap_usd": -1,
		"state_dir": "state"
	}`))
	if err == nil {
		t.Fatal("parseConfig accepted a broken config")
	}
	for _, want := range []string{
		"evidence_base_url", "wake_signing.key_id", "wake_signing.public_key", "model.provider",
		"model.connector must not start", "model.path_prefix must not contain", "model.expert_model: no pinned price",
		"model.guard_model is required", "model.fallbacks works only with the anthropic provider",
		`activity_prompt "expert.v4" is unknown: use expert.v5, expert.v6, expert.v7`, "cost_cap_usd",
		"state_dir must be an absolute path",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestParseConfigRejectsUnknownFields(t *testing.T) {
	if _, err := parseConfig([]byte(`{"listen_addr": ":8080", "api_key": "secret"}`)); err == nil ||
		!strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadConfigNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "investigator.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("err = %v", err)
	}
}
