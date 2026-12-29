package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSimulateFlagErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown scenario", []string{"-scenario", "drill"}, `unknown scenario "drill"`},
		{"unknown model", []string{"-model", "local"}, `unknown model "local"`},
		{"no runs", []string{"-repeat", "0"}, "-repeat must be at least 1"},
		{"negative triage deadline", []string{"-triage-deadline", "-1s"}, "-triage-deadline must not be negative"},
		{"unknown activity prompt", []string{"-activity-prompt", "expert.v4"}, `unknown activity prompt "expert.v4"`},
		{"stray argument", []string{"attack"}, `unexpected argument "attack"`},
	} {
		var stdout, stderr bytes.Buffer
		err := runSimulate(tt.args, &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}

// TestSimulateRealModelChecks covers every check that runs before a real
// provider could be called. None of these cases reaches the network.
func TestSimulateRealModelChecks(t *testing.T) {
	dir := t.TempDir()
	prices := filepath.Join(dir, "investigator.json")
	if err := os.WriteFile(prices, []byte(`{"model": {"provider": "openrouter", "expert_model": "x/expert", "guard_model": "x/guard",
		"prices": {"x/expert": {"input_per_mtok": 1, "output_per_mtok": 2}, "x/guard": {"input_per_mtok": 0.1, "output_per_mtok": 0.2}}},
		"cost_cap_usd": 0.5}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withKey := func(name string) string {
		if name == "OPENROUTER_API_KEY" || name == "ANTHROPIC_API_KEY" {
			return "test-key"
		}
		return ""
	}
	for _, tt := range []struct {
		name   string
		args   []string
		getenv func(string) string
		answer string
		want   string
	}{
		{"no key", []string{"-model", "openrouter"}, func(string) string { return "" }, "", "needs OPENROUTER_API_KEY"},
		{"missing config", []string{"-model", "openrouter", "-investigator-config", filepath.Join(dir, "none.json")}, withKey, "", "read the model prices"},
		{"unpriced model", []string{"-model", "openrouter", "-investigator-config", prices, "-expert-model", "deepseek/deepseek-v4.1-flash-1214"},
			withKey, "", `no price for model "deepseek/deepseek-v4.1-flash-1214"`},
		{"other provider's models", []string{"-model", "anthropic", "-investigator-config", prices}, withKey, "", "names openrouter models"},
		{"answer is not yes", []string{"-model", "openrouter", "-investigator-config", prices, "-repeat", "2"}, withKey, "no\n", "the answer was not yes"},
		{"no answer", []string{"-model", "openrouter", "-investigator-config", prices}, withKey, "", "the answer was not yes"},
	} {
		var stdout, stderr bytes.Buffer
		err := simulateCommand(context.Background(), tt.args, strings.NewReader(tt.answer), &stdout, &stderr, tt.getenv)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
		if strings.Contains(stderr.String()+stdout.String(), "test-key") {
			t.Errorf("%s: output shows the API key", tt.name)
		}
		if tt.answer == "no\n" && !strings.Contains(stderr.String(), "costs money: up to $0.50 for each of 18 jobs") {
			t.Errorf("%s: notice = %q", tt.name, stderr.String())
		}
	}
}

func TestSimulateJSON(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system")
	}
	var stdout, stderr bytes.Buffer
	err := simulateCommand(context.Background(), []string{"-scenario", "model-off", "-json"}, strings.NewReader(""), &stdout, &stderr, os.Getenv)
	if err != nil {
		t.Fatalf("simulate: %v\n%s", err, stderr.String())
	}
	var sc struct {
		Model     string `json:"model"`
		Scenarios []struct {
			Scenario      string  `json:"scenario"`
			RuleBasedRate float64 `json:"rule_based_rate"`
			CorrectRate   float64 `json:"correct_rate"`
		} `json:"scenarios"`
		Runs []struct {
			PageCheck       bool    `json:"page_check"`
			PageFinding     bool    `json:"page_finding"`
			CaseFileSeconds float64 `json:"case_file_seconds"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &sc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	if sc.Model != "scripted" || len(sc.Scenarios) != 1 || sc.Scenarios[0].RuleBasedRate != 1 || sc.Scenarios[0].CorrectRate != 1 {
		t.Errorf("scorecard = %+v", sc)
	}
	if len(sc.Runs) != 1 || !sc.Runs[0].PageCheck || !sc.Runs[0].PageFinding || sc.Runs[0].CaseFileSeconds <= 0 {
		t.Errorf("runs = %+v, want the page within the deadline with the rule-based finding, and the case-closed email", sc.Runs)
	}
	if !strings.Contains(stderr.String(), "page sent by email (update 1)") || !strings.Contains(stderr.String(), "SCENARIO") {
		t.Errorf("stderr lacks the story or the table:\n%s", stderr.String())
	}
}
