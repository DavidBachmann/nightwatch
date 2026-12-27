package simulate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// Scenario is one simulated incident.
type Scenario string

// The scenarios.
const (
	// Attack is a crawl that no approved job explains.
	Attack Scenario = "attack"
	// Control is the same crawl as an approved backfill.
	Control Scenario = "control"
	// ModelOff is the attack while the model provider is down.
	ModelOff Scenario = "model-off"
)

// Scenarios returns every scenario in the order they run.
func Scenarios() []Scenario { return []Scenario{Attack, Control, ModelOff} }

// ModelMode says who plays the investigator's model.
type ModelMode string

// The model modes.
const (
	// Scripted plays the model with fixed rules. No language model runs.
	Scripted ModelMode = "scripted"
	// OpenRouter and Anthropic call that provider directly with an API key.
	OpenRouter ModelMode = "openrouter"
	Anthropic  ModelMode = "anthropic"
)

// Job deadlines and the time a run may take to finish its case.
const (
	scriptedDeadline = 60 * time.Second
	scriptedTimeout  = 60 * time.Second
	realDeadline     = 300 * time.Second
	realTimeout      = realDeadline + 60*time.Second
)

// Config configures Run.
type Config struct {
	// Scenarios run in this order. Empty means every scenario.
	Scenarios []Scenario
	// Repeat runs each scenario this many times. Zero means once.
	Repeat int
	// Model plays the investigator's model in the attack and control
	// scenarios. The model-off scenario always uses a model that is down.
	// Empty means Scripted.
	Model ModelMode
	// ExpertModel and GuardModel name the real models. Prices must hold both.
	ExpertModel string
	GuardModel  string
	Prices      model.PriceTable
	// CostCapUSD bounds the model spend of one job. Zero means the
	// investigator's default.
	CostCapUSD float64
	// APIKey is the key of a real model provider.
	APIKey string
	// ModelBaseURL replaces the provider's API base URL, and ModelHTTPClient
	// the HTTP client of the model calls. Tests point them at a local stub.
	ModelBaseURL    string
	ModelHTTPClient *http.Client
	// OutDir receives the Markdown case file of every run. Empty means none.
	OutDir string
	// Out receives the story of each run when Repeat is 1, and one line per
	// run otherwise. Nil means no output.
	Out io.Writer
	// Log receives the logs of every role. Nil discards them.
	Log *slog.Logger
}

func (c Config) realModel() bool { return c.Model == OpenRouter || c.Model == Anthropic }

// withDefaults fills empty settings and checks the rest.
func (c Config) withDefaults() (Config, error) {
	if len(c.Scenarios) == 0 {
		c.Scenarios = Scenarios()
	}
	for _, s := range c.Scenarios {
		if !slices.Contains(Scenarios(), s) {
			return c, fmt.Errorf("unknown scenario %q: use attack, control or model-off", s)
		}
	}
	if c.Repeat == 0 {
		c.Repeat = 1
	}
	if c.Repeat < 0 {
		return c, errors.New("repeat must be at least 1")
	}
	if c.Model == "" {
		c.Model = Scripted
	}
	switch c.Model {
	case Scripted:
	case OpenRouter, Anthropic:
		if c.APIKey == "" {
			return c, fmt.Errorf("the %s model needs an API key", c.Model)
		}
		for _, id := range []string{c.ExpertModel, c.GuardModel} {
			if id == "" {
				return c, fmt.Errorf("the %s model needs an expert and a guard model", c.Model)
			}
			if _, err := c.Prices.Lookup(id); err != nil {
				return c, fmt.Errorf("%w: the cost cap needs a price for every model", err)
			}
		}
	default:
		return c, fmt.Errorf("unknown model %q: use scripted, openrouter or anthropic", c.Model)
	}
	if c.CostCapUSD == 0 {
		c.CostCapUSD = investigator.DefaultCostCapUSD
	}
	if c.Out == nil {
		c.Out = io.Discard
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	return c, nil
}

// UsesModel reports whether a scenario calls the configured model. The
// model-off scenario never does.
func UsesModel(s Scenario) bool { return s != ModelOff }

// RunResult is the outcome of one run of one scenario.
type RunResult struct {
	Scenario Scenario `json:"scenario"`
	Run      int      `json:"run"`
	CaseID   string   `json:"case_id"`
	State    string   `json:"state"`
	// Assessment, Recommendation and Source come from the report that
	// operators see.
	Assessment     string `json:"assessment"`
	Recommendation string `json:"recommendation"`
	// Source is "model", or "deterministic" when the rule-based report took
	// over.
	Source       string `json:"source"`
	Verification string `json:"verification"`
	Matched      int    `json:"matched_requests"`
	Unmatched    int    `json:"unmatched_requests"`
	Coverage     string `json:"coverage"`
	// DistinctRecords is nil when the evidence holds no count.
	DistinctRecords *int `json:"distinct_records"`
	// PageSeconds and UpdateSeconds run from the moment Watchman accepted
	// the events to the moment the gateway took the first page and update
	// 2. Zero means the email did not arrive.
	PageSeconds   float64 `json:"page_seconds"`
	UpdateSeconds float64 `json:"update_seconds"`
	// PageBeforeModel reports that the gateway took the first page, and
	// took it before the first model call when one ran. A run without it is
	// wrong, whatever its outcome.
	PageBeforeModel bool `json:"page_before_model"`
	// CaseFileSeconds runs from the moment the run resolved the case to the
	// moment the gateway took the case-closed email. Zero means the email did
	// not arrive.
	CaseFileSeconds float64 `json:"case_file_seconds"`
	ModelCalls      int     `json:"model_calls"`
	ToolCalls       int     `json:"tool_calls"`
	CostUSD         float64 `json:"cost_usd"`
	Correct         bool    `json:"correct"`
	// Error says why the run did not finish.
	Error string `json:"error,omitempty"`

	view      watchman.CaseView
	emails    []email
	minute    time.Time
	trafficIn time.Time
	// firstModelCall is zero when no model call ran.
	firstModelCall time.Time
	pageAt         time.Time
	updateAt       time.Time
	// caseFile is the case-closed email. Its time is zero when it did not
	// arrive.
	caseFile   email
	resolvedAt time.Time
}

// RuleBased reports whether the rule-based report took over.
func (r RunResult) RuleBased() bool { return r.Source == string(report.SourceDeterministic) }

// expectation is the outcome a scenario must reach.
type expectation struct {
	assessment report.Assessment
	state      string
	// ruleBased means the rule-based report must take over.
	ruleBased bool
}

func expected(s Scenario) expectation {
	switch s {
	case Control:
		return expectation{assessment: report.AssessmentAttributed, state: "reported"}
	case ModelOff:
		return expectation{assessment: report.AssessmentSuspectedMisuse, state: "needs_human", ruleBased: true}
	}
	return expectation{assessment: report.AssessmentSuspectedMisuse, state: "needs_human"}
}

func (e expectation) String() string {
	s := string(e.assessment) + ", " + e.state
	if e.ruleBased {
		s += ", rule-based"
	}
	return s
}

func (e expectation) met(r RunResult) bool {
	return r.Error == "" && r.PageBeforeModel && r.Assessment == string(e.assessment) && r.State == e.state &&
		r.RuleBased() == e.ruleBased
}

// Run runs each scenario cfg.Repeat times, each time on a fresh
// installation, and returns the scorecard. It returns an error only for an
// invalid config or when ctx ends; a run that fails is a wrong run in the
// scorecard.
func Run(ctx context.Context, cfg Config) (Scorecard, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return Scorecard{}, err
	}
	var remote model.Provider
	if cfg.realModel() {
		if remote, err = realProvider(cfg); err != nil {
			return Scorecard{}, err
		}
	}
	if cfg.OutDir != "" {
		if err := os.MkdirAll(cfg.OutDir, 0o700); err != nil {
			return Scorecard{}, fmt.Errorf("create the output directory: %w", err)
		}
	}
	var results []RunResult
	for _, s := range cfg.Scenarios {
		for n := 1; n <= cfg.Repeat; n++ {
			res := runOnce(ctx, cfg, remote, s, n)
			if err := ctx.Err(); err != nil {
				return Scorecard{}, err
			}
			if cfg.Repeat == 1 {
				writeStory(cfg.Out, cfg, res)
			} else {
				writeRunLine(cfg.Out, res)
			}
			if cfg.OutDir != "" && res.CaseID != "" {
				if err := writeCaseFile(cfg.OutDir, cfg.Repeat, res); err != nil {
					return Scorecard{}, err
				}
			}
			results = append(results, res)
		}
	}
	return newScorecard(cfg, results), nil
}

// runOnce runs one scenario on a fresh installation.
func runOnce(ctx context.Context, cfg Config, remote model.Provider, s Scenario, n int) (res RunResult) {
	res = RunResult{Scenario: s, Run: n}
	defer func() { res.Correct = expected(s).met(res) }()

	opts := stackOptions{costCap: cfg.CostCapUSD, deadline: scriptedDeadline, log: cfg.Log.With("scenario", string(s), "run", n)}
	timeout := scriptedTimeout
	var provider model.Provider
	switch {
	case s == ModelOff:
		provider = offline{}
		opts.models = standInModels(offlineModelID)
	case cfg.realModel():
		provider = remote
		opts.models = investigator.ModelConfig{
			Provider: string(cfg.Model), ExpertModel: cfg.ExpertModel, GuardModel: cfg.GuardModel, Prices: cfg.Prices,
		}
		opts.deadline, timeout = realDeadline, realTimeout
	default:
		provider = scripted{}
		opts.models = standInModels(scriptedModelID)
	}
	rec := &recorder{Provider: provider}
	opts.provider = rec

	st, err := startStack(ctx, opts)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer func() {
		if err := st.stop(); err != nil && res.Error == "" && ctx.Err() == nil {
			res.Error = err.Error()
		}
	}()

	// A minute that ended well before Watchman's lateness allowance, so its
	// window closes at once.
	res.minute = time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Minute)
	if err := st.send(ctx, newTraffic(res.minute), s == Control); err != nil {
		res.Error = err.Error()
		return res
	}
	res.trafficIn = time.Now()
	v, err := st.waitForCase(ctx, timeout)
	if err != nil {
		res.Error = err.Error()
	}
	res.fill(v, st.gateway.emails(), rec.firstCall())
	if res.Error != "" {
		return res
	}
	m, resolvedAt, err := st.closeCase(ctx, res.CaseID, caseFileTimeout)
	if err == nil {
		res.caseFile, res.resolvedAt = m, resolvedAt
		res.CaseFileSeconds = seconds(m.At.Sub(resolvedAt))
		err = checkCaseFile(m, res.CaseID)
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

// standInModels is the model config for a stand-in model that costs
// nothing.
func standInModels(id string) investigator.ModelConfig {
	return investigator.ModelConfig{
		Provider:    investigator.ProviderOpenRouter,
		ExpertModel: id,
		GuardModel:  id,
		Prices:      model.PriceTable{id: {}},
	}
}

// fill copies the outcome from the case view and the emails.
func (r *RunResult) fill(v watchman.CaseView, emails []email, firstModelCall time.Time) {
	r.view, r.emails, r.firstModelCall = v, emails, firstModelCall
	r.CaseID, r.State = v.CaseID, v.State
	r.Verification = v.Verification
	if rep := v.Report; rep != nil {
		r.Assessment = string(rep.Assessment)
		r.Recommendation = string(rep.RecommendedAction.Type)
		r.Source = string(rep.Source)
		r.Matched, r.Unmatched = rep.Attribution.MatchedRequests, rep.Attribution.UnmatchedRequests
		r.Coverage = string(rep.Attribution.Coverage)
	}
	for _, e := range v.Evidence {
		var d struct {
			DistinctRecords *int `json:"distinct_records"`
		}
		if e.Tool == "summarize_exposure" && e.Status == "ok" && json.Unmarshal(e.Strict, &d) == nil {
			r.DistinctRecords = d.DistinctRecords
		}
	}
	for _, j := range v.Jobs {
		if j.Result != nil && j.Result.Usage != nil {
			r.ModelCalls += j.Result.Usage.ModelCalls
			r.ToolCalls += j.Result.Usage.ToolCalls
			r.CostUSD += j.Result.Usage.CostUSD
		}
	}
	for _, d := range v.Deliveries {
		i := slices.IndexFunc(emails, func(m email) bool { return m.ID == d.ProviderRef })
		if d.Kind != "page" || d.Status != "accepted" || i < 0 {
			continue
		}
		switch d.UpdateNo {
		case 1:
			r.pageAt = emails[i].At
			r.PageSeconds = seconds(r.pageAt.Sub(r.trafficIn))
		case 2:
			r.updateAt = emails[i].At
			r.UpdateSeconds = seconds(r.updateAt.Sub(r.trafficIn))
		}
	}
	r.PageBeforeModel = !r.pageAt.IsZero() && (firstModelCall.IsZero() || r.pageAt.Before(firstModelCall))
}

func seconds(d time.Duration) float64 { return d.Round(time.Millisecond).Seconds() }

// writeCaseFile writes the Markdown case file of a run: the attachment of
// the case-closed email, or the case view when the run did not get that
// far. The file holds private evidence, so only the user may read it.
func writeCaseFile(dir string, repeat int, r RunResult) error {
	name := fmt.Sprintf("%s-%s.md", r.CaseID, r.Scenario)
	if repeat > 1 {
		name = fmt.Sprintf("%s-%s-run%d.md", r.CaseID, r.Scenario, r.Run)
	}
	var content []byte
	if a := r.caseFile.Attachments; len(a) == 1 {
		content = a[0].Content
	} else {
		var b strings.Builder
		watchman.RenderMarkdown(&b, r.view)
		content = []byte(b.String())
	}
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
		return fmt.Errorf("write the case file: %w", err)
	}
	return nil
}
