package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/simulate"
)

const simulateUsage = `usage: nightwatch simulate [flags]

Runs the whole system on this machine: the evidence service, the detector, the
investigator, the notifier and a stand-in for Resend, on loopback with fresh
keys. Each scenario sends one minute of demo traffic, waits for the case and
prints it. -scenario sign-in-variants instead seeds the evidence service with
session records and runs the sign-in investigation of each variant twice: with
the rule-based investigator and with the model. -scenario watch-variants does
the same for a watch: each variant asks a question about one match over a
fixed copy of requests, and the scorecard counts missed concerns. Nothing
leaves this machine unless -model names a real provider.

flags:
`

// The environment variables that hold a real provider's API key.
var apiKeyEnv = map[simulate.ModelMode]string{
	simulate.OpenRouter: "OPENROUTER_API_KEY",
	simulate.Anthropic:  "ANTHROPIC_API_KEY",
}

func runSimulate(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signalContext()
	defer stop()
	return simulateCommand(ctx, args, os.Stdin, stdout, stderr, os.Getenv)
}

func simulateCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlagSet("simulate", stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, simulateUsage)
		fs.PrintDefaults()
	}
	scenario := fs.String("scenario", "all", simulate.ScenarioNames()+", surge, variants, "+signInScenario+", "+watchScenario+" or all")
	activityPrompt := fs.String("activity-prompt", investigator.DefaultActivityPrompt,
		"the investigator's prompt for a surge: "+strings.Join(investigator.ActivityPrompts(), ", "))
	modelMode := fs.String("model", string(simulate.Scripted), "who plays the investigator's model: scripted, off, openrouter or anthropic")
	expert := fs.String("expert-model", "", "expert model ID for a real provider (default from -investigator-config)")
	guard := fs.String("guard-model", "", "guard model ID for a real provider (default from -investigator-config)")
	investigatorConfig := fs.String("investigator-config", "deploy/investigator.example.json",
		"investigator config with the model prices, for a real provider")
	repeat := fs.Int("repeat", 1, "runs of each scenario; more than 1 prints one line per run")
	triageDeadline := fs.Duration("triage-deadline", 0,
		"how long the detector holds the first page of a critical case (default 20s, or 2m with a real model)")
	asJSON := fs.Bool("json", false, "print the scorecard as JSON on stdout, and the rest on stderr")
	outDir := fs.String("out", "", "directory for the Markdown case file of every run")
	verbose := fs.Bool("v", false, "print the logs of every role on stderr")
	yes := fs.Bool("yes", false, "do not ask before a real provider runs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("simulate: unexpected argument %q", fs.Arg(0))
	}
	if *repeat < 1 {
		return errors.New("simulate: -repeat must be at least 1")
	}

	if *triageDeadline < 0 {
		return errors.New("simulate: -triage-deadline must not be negative")
	}
	cfg := simulate.Config{Model: simulate.ModelMode(*modelMode), Repeat: *repeat, OutDir: *outDir, ActivityPrompt: *activityPrompt,
		TriageDeadline: *triageDeadline}
	if !slices.Contains(investigator.ActivityPrompts(), *activityPrompt) {
		return fmt.Errorf("simulate: unknown activity prompt %q: use %s", *activityPrompt, strings.Join(investigator.ActivityPrompts(), ", "))
	}
	experiment := *scenario == signInScenario || *scenario == watchScenario
	switch {
	case experiment:
		if cfg.Model == simulate.Off {
			return errors.New("simulate: " + *scenario + " runs the rule-based investigator beside a model: use -model scripted, openrouter or anthropic")
		}
	case *scenario == "all":
	case *scenario == "variants":
		cfg.Scenarios = simulate.Variants()
	case *scenario == "surge":
		cfg.Scenarios = simulate.SurgeScenarios()
	case simulate.KnownScenario(simulate.Scenario(*scenario)):
		cfg.Scenarios = []simulate.Scenario{simulate.Scenario(*scenario)}
	default:
		return fmt.Errorf("simulate: unknown scenario %q: use %s, surge, variants, %s, %s or all", *scenario, simulate.ScenarioNames(), signInScenario, watchScenario)
	}
	switch cfg.Model {
	case simulate.Scripted, simulate.Off:
	case simulate.OpenRouter, simulate.Anthropic:
		if err := realModel(&cfg, *investigatorConfig, *expert, *guard, getenv); err != nil {
			return err
		}
		jobs, sends := modelJobs(cfg), "strict-projection evidence (counts, refs and times, no records)"
		switch *scenario {
		case signInScenario:
			jobs = len(simulate.SignInVariantIDs()) * cfg.Repeat
		case watchScenario:
			jobs = len(simulate.WatchVariantIDs()) * cfg.Repeat
			sends = "synthetic questions and strict-projection evidence (counts, refs, times, routes and regions, no records)"
		}
		if err := confirmSpend(cfg, jobs, sends, *yes, stdin, stderr); err != nil {
			return err
		}
	default:
		return fmt.Errorf("simulate: unknown model %q: use scripted, off, openrouter or anthropic", cfg.Model)
	}

	human := stdout
	if *asJSON {
		human = stderr
	}
	cfg.Out = human
	if *verbose {
		cfg.Log = slog.New(slog.NewTextHandler(stderr, nil))
	}
	var (
		sc   scorecard
		runs int
	)
	switch *scenario {
	case signInScenario:
		s, err := simulate.RunSignIn(ctx, cfg)
		if err != nil {
			return fmt.Errorf("simulate: %w", err)
		}
		sc, runs = s, len(s.Runs)
	case watchScenario:
		s, err := simulate.RunWatch(ctx, cfg)
		if err != nil {
			return fmt.Errorf("simulate: %w", err)
		}
		sc, runs = s, len(s.Runs)
	default:
		s, err := simulate.Run(ctx, cfg)
		if err != nil {
			return fmt.Errorf("simulate: %w", err)
		}
		sc, runs = s, len(s.Runs)
	}
	if *repeat > 1 || experiment {
		fmt.Fprintln(human)
	}
	if err := sc.WriteTable(human); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sc); err != nil {
			return err
		}
	}
	if n := sc.Wrong(); n > 0 {
		return fmt.Errorf("simulate: %d of %d runs did not end as expected", n, runs)
	}
	return nil
}

// signInScenario runs the sign-in experiment: every variant with the
// rule-based investigator and with the model.
const signInScenario = "sign-in-variants"

// watchScenario runs the watch experiment in the same way.
const watchScenario = "watch-variants"

// scorecard is the outcome of simulate.Run, RunSignIn or RunWatch.
type scorecard interface {
	WriteTable(io.Writer) error
	Wrong() int
}

// realModel fills the key, the models and their prices for a real provider.
// The prices come from the investigator config, so the cost cap holds.
func realModel(cfg *simulate.Config, configPath, expert, guard string, getenv func(string) string) error {
	env := apiKeyEnv[cfg.Model]
	if cfg.APIKey = getenv(env); cfg.APIKey == "" {
		return fmt.Errorf("simulate: -model %s needs %s in the environment", cfg.Model, env)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("simulate: read the model prices: %w", err)
	}
	// Only the model section and the cost cap matter here, so the rest of
	// the file is not checked.
	var file investigator.Config
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("simulate: %s: %w", configPath, err)
	}
	provider := file.Model.Provider
	if provider == "" {
		provider = investigator.ProviderOpenRouter
	}
	if (expert == "" || guard == "") && provider != string(cfg.Model) {
		return fmt.Errorf("simulate: %s names %s models; pass -expert-model and -guard-model for %s", configPath, provider, cfg.Model)
	}
	cfg.ExpertModel, cfg.GuardModel = expert, guard
	if cfg.ExpertModel == "" {
		cfg.ExpertModel = file.Model.ExpertModel
	}
	if cfg.GuardModel == "" {
		cfg.GuardModel = file.Model.GuardModel
	}
	for _, id := range []string{cfg.ExpertModel, cfg.GuardModel} {
		if _, err := file.Model.Prices.Lookup(id); err != nil {
			return fmt.Errorf("simulate: %s has no price for model %q; add it under model.prices, so the cost cap can hold", configPath, id)
		}
	}
	cfg.Prices, cfg.CostCapUSD = file.Model.Prices, file.CostCapUSD
	return nil
}

// modelJobs counts the jobs of the chosen scenarios that call the model.
func modelJobs(cfg simulate.Config) int {
	scenarios := cfg.Scenarios
	if len(scenarios) == 0 {
		scenarios = simulate.Scenarios()
	}
	jobs := 0
	for _, s := range scenarios {
		if simulate.UsesModel(s) {
			jobs += cfg.Repeat
		}
	}
	return jobs
}

// confirmSpend prints what a real provider run sends and may cost, and asks
// for a yes unless yes is set. It returns nil at once when no job calls the
// model.
func confirmSpend(cfg simulate.Config, jobs int, sends string, yes bool, stdin io.Reader, stderr io.Writer) error {
	if jobs == 0 {
		return nil
	}
	costCap := cfg.CostCapUSD
	if costCap == 0 {
		costCap = investigator.DefaultCostCapUSD
	}
	fmt.Fprintf(stderr, "simulate: this sends %s to %s and costs money: up to $%.2f for each of %d jobs.\n",
		sends, cfg.Model, costCap, jobs)
	if yes {
		return nil
	}
	fmt.Fprint(stderr, "Type yes to continue: ")
	answer, err := bufio.NewReader(stdin).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("simulate: read the answer: %w", err)
		}
		return errors.New("simulate: stopped, because the answer was not yes")
	}
	return nil
}
