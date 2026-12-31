package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/simulate"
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
		{"sign-in without a model", []string{"-scenario", "sign-in-variants", "-model", "off"}, "runs the rule-based investigator beside a model"},
		{"watch without a model", []string{"-scenario", "watch-variants", "-model", "off"}, "watch-variants runs the rule-based investigator beside a model"},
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

// One -expert-model sets every model, unless the config names another one
// for the triage.
func TestRealModelTriageFollowsTheModel(t *testing.T) {
	key := func(string) string { return "test-key" }
	for _, tt := range []struct{ name, provider, models, expert, guard, wantExpert, wantGuard string }{
		{"no guard model", "openrouter", `"expert_model": "a"`, "", "", "a", "a"},
		{"no guard model, new model", "openrouter", `"expert_model": "a"`, "b", "", "b", "b"},
		{"an equal pair, new model", "openrouter", `"expert_model": "a", "guard_model": "a"`, "b", "", "b", "b"},
		{"a pair that differs, new model", "openrouter", `"expert_model": "a", "guard_model": "c"`, "b", "", "b", "c"},
		{"a guard flag", "openrouter", `"expert_model": "a"`, "", "c", "a", "c"},
		{"another provider's pair", "anthropic", `"expert_model": "a", "guard_model": "c"`, "b", "", "b", "b"},
	} {
		path := filepath.Join(t.TempDir(), "investigator.json")
		if err := os.WriteFile(path, []byte(`{"model": {"provider": "`+tt.provider+`", `+tt.models+`, "prices": {"a": {}, "b": {}, "c": {}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := simulate.Config{Model: simulate.OpenRouter}
		if err := realModel(&cfg, path, tt.expert, tt.guard, key); err != nil || cfg.ExpertModel != tt.wantExpert || cfg.GuardModel != tt.wantGuard {
			t.Errorf("%s: models %q and %q, err = %v; want %q and %q", tt.name, cfg.ExpertModel, cfg.GuardModel, err, tt.wantExpert, tt.wantGuard)
		}
	}
}

// A real model in the sign-in experiment runs one job per variant and
// repeat; the rule-based runs cost nothing.
func TestSimulateSignInSpendNotice(t *testing.T) {
	prices := filepath.Join(t.TempDir(), "investigator.json")
	if err := os.WriteFile(prices, []byte(`{"model": {"provider": "anthropic", "expert_model": "x-expert", "guard_model": "x-guard",
		"prices": {"x-expert": {"input_per_mtok": 1, "output_per_mtok": 2}, "x-guard": {"input_per_mtok": 0.1, "output_per_mtok": 0.2}}},
		"cost_cap_usd": 0.25}`), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(name string) string {
		if name == "ANTHROPIC_API_KEY" {
			return "test-key"
		}
		return ""
	}
	var stdout, stderr bytes.Buffer
	err := simulateCommand(context.Background(), []string{"-scenario", "sign-in-variants", "-model", "anthropic", "-investigator-config", prices, "-repeat", "3"},
		strings.NewReader("no\n"), &stdout, &stderr, getenv)
	if err == nil || !strings.Contains(err.Error(), "the answer was not yes") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(stderr.String(), "costs money: up to $0.25 for each of 21 jobs") || strings.Contains(stderr.String(), "test-key") {
		t.Errorf("notice = %q", stderr.String())
	}
}

// The sign-in experiment prints the run lines and the tables on stderr and
// the scorecard as JSON on stdout. Every expected outcome holds with the
// scripted model, so the command exits without an error.
func TestSimulateSignInJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := simulateCommand(context.Background(), []string{"-scenario", "sign-in-variants", "-json"}, strings.NewReader(""), &stdout, &stderr, os.Getenv)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, stderr.String())
	}
	var sc struct {
		Model    string `json:"model"`
		Variants []struct {
			Variant string         `json:"variant"`
			Credit  map[string]int `json:"credit"`
		} `json:"variants"`
		Runs []struct {
			Investigator string `json:"investigator"`
			Source       string `json:"source"`
			Right        bool   `json:"right"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &sc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	if sc.Model != "scripted" || len(sc.Variants) != 7 || len(sc.Runs) != 14 || sc.Runs[0].Investigator != "rule" || sc.Runs[1].Source != "model" {
		t.Errorf("scorecard = %+v", sc)
	}
	for _, want := range []string{"V1 rule run 1: rule E2 list 16/16", "VARIANT  INVESTIGATOR", "Credit, with a tie to the rule"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
		}
	}
}

// The watch experiment tells the operator what a real provider gets, and
// asks before it spends.
func TestSimulateWatchSpendNotice(t *testing.T) {
	prices := filepath.Join(t.TempDir(), "investigator.json")
	if err := os.WriteFile(prices, []byte(`{"model": {"provider": "anthropic", "expert_model": "x-expert", "guard_model": "x-guard",
		"prices": {"x-expert": {"input_per_mtok": 1, "output_per_mtok": 2}, "x-guard": {"input_per_mtok": 0.1, "output_per_mtok": 0.2}}},
		"cost_cap_usd": 0.25}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := simulateCommand(context.Background(), []string{"-scenario", "watch-variants", "-model", "anthropic", "-investigator-config", prices, "-repeat", "2"},
		strings.NewReader("no\n"), &stdout, &stderr, func(string) string { return "test-key" })
	if err == nil || !strings.Contains(err.Error(), "the answer was not yes") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(stderr.String(), "synthetic questions") || !strings.Contains(stderr.String(), "for each of 18 jobs") {
		t.Errorf("notice = %q", stderr.String())
	}
}
