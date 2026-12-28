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

	"github.com/DavidBachmann/nightwatch/internal/config"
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
	// InvestigatorDown is the attack while the investigator Sprite cannot
	// be woken.
	InvestigatorDown Scenario = "investigator-down"
	// LateReceipt is the approved backfill whose signed receipt reaches
	// the evidence service only after Watchman recorded the investigator's
	// answer, and lateReceiptDelay after detection at the earliest.
	LateReceipt Scenario = "late-receipt"
	// LateReceiptRulesOnly is the same traffic with Watchman in rules-only
	// mode: the fixed rule decides the page, and no Expert runs. The
	// receipt arrives after the rule's check at detection, and
	// lateReceiptDelay after detection at the earliest.
	LateReceiptRulesOnly Scenario = "late-receipt-rules-only"
	// UploadWorker is one guest read by the thumbnail worker's credential
	// that gateway and signed job records link to upload 2.
	UploadWorker Scenario = "upload-worker"
	// UploadWorkerUnlinked is the same read after the gateway lost its
	// record of it.
	UploadWorkerUnlinked Scenario = "upload-worker-unlinked"
)

// Scenarios returns every scenario in the order they run.
func Scenarios() []Scenario {
	return []Scenario{Attack, Control, ModelOff, InvestigatorDown, LateReceipt, LateReceiptRulesOnly, UploadWorker, UploadWorkerUnlinked}
}

// ScenarioNames lists the scenario names for a usage text.
func ScenarioNames() string {
	names := make([]string, 0, len(Scenarios()))
	for _, s := range Scenarios() {
		names = append(names, string(s))
	}
	return strings.Join(names, ", ")
}

// The triage deadline of every run, and how long after detection the late
// receipt arrives at the earliest. The event in lateReady decides the
// order; the delay only paces the story for a person.
const (
	triageDeadline   = time.Duration(config.DefaultTriageDeadline)
	lateReceiptDelay = 30 * time.Second
)

func lateReceipt(s Scenario) bool { return s == LateReceipt || s == LateReceiptRulesOnly }

// lateReady is the event after which the late receipt arrives: Watchman
// recorded the investigator's answer, or, in rules-only mode, the fixed
// rule's check at detection. So the agent always decides without the
// receipt, and the rule always sees it at a later check.
func lateReady(s Scenario) func(watchman.CaseView) bool {
	if s == LateReceiptRulesOnly {
		return func(v watchman.CaseView) bool { return v.RuleComparison != nil && v.RuleComparison.AtDetection != nil }
	}
	return func(v watchman.CaseView) bool {
		return slices.ContainsFunc(v.Jobs, func(j watchman.JobView) bool { return j.Result != nil })
	}
}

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
	// lateDelay replaces lateReceiptDelay in tests.
	lateDelay time.Duration
}

func (c Config) realModel() bool { return c.Model == OpenRouter || c.Model == Anthropic }

// withDefaults fills empty settings and checks the rest.
func (c Config) withDefaults() (Config, error) {
	if len(c.Scenarios) == 0 {
		c.Scenarios = Scenarios()
	}
	for _, s := range c.Scenarios {
		if !slices.Contains(Scenarios(), s) {
			return c, fmt.Errorf("unknown scenario %q: use %s", s, ScenarioNames())
		}
	}
	if c.lateDelay == 0 {
		c.lateDelay = lateReceiptDelay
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
// model-off, investigator-down and rules-only scenarios never do.
func UsesModel(s Scenario) bool {
	return s != ModelOff && s != InvestigatorDown && s != LateReceiptRulesOnly
}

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
	// Paged reports that the gateway took the first page, and PageFinding
	// that the page carried a checked finding.
	Paged       bool `json:"paged"`
	PageFinding bool `json:"page_finding"`
	// Explained reports that Watchman dropped the first page as explained.
	// ExplainedSeconds runs from the events to that decision.
	Explained        bool    `json:"explained"`
	ExplainedSeconds float64 `json:"explained_seconds"`
	// PageCheck reports that the run paged within the triage deadline, or
	// sent no page for a checked explanation. A run without it is wrong,
	// whatever its outcome.
	PageCheck bool `json:"page_check"`
	// Agent is what Watchman did with the first page: page or no_page.
	// RuleAtDetection and RuleAtDecision are what a fixed rule would have
	// done at detection and after the same wait as Watchman.
	Agent           string `json:"agent"`
	RuleAtDetection string `json:"rule_at_detection"`
	RuleAtDecision  string `json:"rule_at_decision"`
	// CaseFileSeconds runs from the moment the run resolved the case to the
	// moment the gateway took the case-closed email. Zero means the email did
	// not arrive.
	CaseFileSeconds float64 `json:"case_file_seconds"`
	// AccessCalls lists the evidence calls of an access case in order,
	// LinkCheck is the link status that Watchman's own link check found,
	// and MissingEvidence the codes that the report lists. PageText is the
	// text of the first page.
	AccessCalls     []string `json:"access_calls,omitempty"`
	LinkCheck       string   `json:"link_check,omitempty"`
	MissingEvidence []string `json:"missing_evidence,omitempty"`
	PageText        string   `json:"page_text,omitempty"`
	ModelCalls      int      `json:"model_calls"`
	ToolCalls       int      `json:"tool_calls"`
	CostUSD         float64  `json:"cost_usd"`
	Correct         bool     `json:"correct"`
	// Error says why the run did not finish.
	Error string `json:"error,omitempty"`

	view        watchman.CaseView
	emails      []email
	minute      time.Time
	trafficIn   time.Time
	pageAt      time.Time
	updateAt    time.Time
	explainedAt time.Time
	// lateAt is when the late receipt reached the evidence service, or zero.
	lateAt time.Time
	// caseFile is the case-closed email. Its time is zero when it did not
	// arrive.
	caseFile   email
	resolvedAt time.Time
}

// RuleBased reports whether the rule-based report took over.
func (r RunResult) RuleBased() bool { return r.Source == string(report.SourceDeterministic) }

// expectation is the outcome a scenario must reach. An empty assessment
// means no report. page means the first page goes out, and finding that it
// carries a checked finding. The rule fields are what a fixed rule must say
// at detection and at the decision.
type expectation struct {
	assessment report.Assessment
	state      string
	// ruleBased means the rule-based report must take over.
	ruleBased       bool
	page, finding   bool
	ruleAtDetection string
	ruleAtDecision  string
	// For an access case: the evidence calls in order, the link status of
	// Watchman's own link check, and a text that the first page holds.
	calls     []string
	linkCheck string
	pageText  string
}

func expected(s Scenario) expectation {
	page, noPage := watchman.OutcomePage, watchman.OutcomeNoPage
	misuse := expectation{assessment: report.AssessmentSuspectedMisuse, state: "needs_human", page: true, finding: true,
		ruleAtDetection: page, ruleAtDecision: page}
	switch s {
	case Control:
		return expectation{assessment: report.AssessmentAttributed, state: "resolved", ruleAtDetection: noPage, ruleAtDecision: noPage}
	case ModelOff:
		misuse.ruleBased = true
	case InvestigatorDown:
		return expectation{state: "investigating", page: true, ruleAtDetection: page, ruleAtDecision: page}
	case LateReceipt:
		// The scripted investigator answers before the receipt arrives, so
		// it flags approved work as misuse and pages: a false alarm that the
		// rule, which waits, avoids.
		return expectation{assessment: report.AssessmentSuspectedMisuse, state: "needs_human", page: true, finding: true,
			ruleAtDetection: page, ruleAtDecision: page}
	case LateReceiptRulesOnly:
		return expectation{state: "resolved", ruleAtDetection: page, ruleAtDecision: noPage}
	case UploadWorker:
		return expectation{assessment: report.AssessmentLinkedAccess, state: "needs_human", page: true, finding: true,
			calls: []string{report.ToolLinkRequest, report.ToolJobActivity}, linkCheck: report.LinkLinked, pageText: "linked to a job"}
	case UploadWorkerUnlinked:
		return expectation{assessment: report.AssessmentUnlinkedAccess, state: "needs_human", page: true, finding: true,
			calls: []string{report.ToolLinkRequest, report.ToolCompareActivity}, pageText: "Missing evidence: " + report.LinkMissing}
	}
	return misuse
}

// approvedWork reports the scenarios whose traffic is approved, signed work:
// a page there is a false alarm.
func approvedWork(s Scenario) bool {
	return s == Control || s == LateReceipt || s == LateReceiptRulesOnly
}

func (e expectation) String() string {
	s := "no report"
	if e.assessment != "" {
		s = string(e.assessment)
	}
	s += ", " + e.state
	if e.ruleBased {
		s += ", rule-based"
	}
	switch {
	case e.page && e.finding:
		s += ", page with the finding"
	case e.page:
		s += ", page"
	default:
		s += ", no page"
	}
	return s
}

func (e expectation) met(r RunResult) bool {
	return r.Error == "" && r.PageCheck && r.Assessment == string(e.assessment) && r.State == e.state &&
		r.RuleBased() == e.ruleBased && r.Paged == e.page && r.PageFinding == e.finding &&
		r.RuleAtDetection == e.ruleAtDetection && r.RuleAtDecision == e.ruleAtDecision &&
		slices.Equal(r.AccessCalls, e.calls) && r.LinkCheck == e.linkCheck && strings.Contains(r.PageText, e.pageText)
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

	opts := stackOptions{costCap: cfg.CostCapUSD, deadline: scriptedDeadline, log: cfg.Log.With("scenario", string(s), "run", n),
		investigatorDown: s == InvestigatorDown, rulesOnly: s == LateReceiptRulesOnly}
	timeout := scriptedTimeout
	switch {
	case !UsesModel(s):
		opts.provider = offline{}
		opts.models = standInModels(offlineModelID)
	case cfg.realModel():
		opts.provider = remote
		opts.models = investigator.ModelConfig{
			Provider: string(cfg.Model), ExpertModel: cfg.ExpertModel, GuardModel: cfg.GuardModel, Prices: cfg.Prices,
		}
		opts.deadline, timeout = realDeadline, realTimeout
	default:
		opts.provider = scripted{}
		opts.models = standInModels(scriptedModelID)
	}
	if lateReceipt(s) {
		timeout += cfg.lateDelay
	}

	st, err := startStack(ctx, opts)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	runCtx, stopRun := context.WithCancel(ctx)
	late := make(chan time.Time, 1)
	lateDone := make(chan struct{})
	defer func() {
		stopRun()
		<-lateDone
		if err := st.stop(); err != nil && res.Error == "" && ctx.Err() == nil {
			res.Error = err.Error()
		}
	}()

	// A minute that ended well before Watchman's lateness allowance, so its
	// window closes at once.
	res.minute = time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Minute)
	t := newTraffic(res.minute)
	send := func() error { return st.send(ctx, t, s == Control) }
	if accessScenario(s) {
		send = func() error { return st.sendAccess(ctx, res.minute, s == UploadWorker) }
	}
	if err := send(); err != nil {
		res.Error = err.Error()
		close(lateDone)
		return res
	}
	res.trafficIn = time.Now()
	go func() {
		defer close(lateDone)
		if lateReceipt(s) {
			st.sendLateBackfill(runCtx, t, cfg.lateDelay, lateReady(s), late)
		}
	}()
	v, err := st.waitForCase(ctx, timeout, func(v watchman.CaseView) bool {
		if lateReceipt(s) && len(late) == 0 {
			return false
		}
		if accessScenario(s) {
			return accessFinished(v)
		}
		return finished(v, expected(s))
	})
	if err != nil {
		res.Error = err.Error()
	}
	if len(late) > 0 {
		res.lateAt = <-late
	}
	res.fill(v, st.gateway.emails())
	if accessScenario(s) {
		res.fillAccess(v)
	}
	// Watchman resolves an explained case itself and sends no email, so
	// there is nothing left to close.
	if res.Error != "" || res.State == "resolved" {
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
func (r *RunResult) fill(v watchman.CaseView, emails []email) {
	r.view, r.emails = v, emails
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
			r.pageAt, r.Paged = emails[i].At, true
			r.PageSeconds = seconds(r.pageAt.Sub(r.trafficIn))
			r.PageFinding = strings.Contains(d.Symptom, "Investigation finished")
		case 2:
			r.updateAt = emails[i].At
			r.UpdateSeconds = seconds(r.updateAt.Sub(r.trafficIn))
		}
	}
	if ph := v.PageHold; ph != nil {
		r.Agent = ph.Outcome
		if ph.Outcome == watchman.OutcomeNoPage && ph.DecidedAt != nil {
			r.Explained, r.explainedAt = true, *ph.DecidedAt
			r.ExplainedSeconds = seconds(r.explainedAt.Sub(r.trafficIn))
		}
	}
	if rc := v.RuleComparison; rc != nil {
		if rc.AtDetection != nil {
			r.RuleAtDetection = rc.AtDetection.Outcome
		}
		if rc.AtDecision != nil {
			r.RuleAtDecision = rc.AtDecision.Outcome
		}
	}
	if r.Explained {
		r.PageCheck = !r.Paged
	} else {
		r.PageCheck = r.Paged && r.pageAt.Sub(r.trafficIn) <= triageDeadline
	}
}

// finished reports that the case reached the end that a run waits for:
// Watchman decided the first page, the page reached the gateway when it
// went out, both rule checks exist, and a report exists when one is
// expected. After a release at the deadline, update 2 carries the finding.
func finished(v watchman.CaseView, e expectation) bool {
	ph, rc := v.PageHold, v.RuleComparison
	if ph == nil || ph.Outcome == "" || rc == nil || rc.AtDetection == nil || rc.AtDecision == nil {
		return false
	}
	accepted := func(update int) bool {
		return slices.ContainsFunc(v.Deliveries, func(d watchman.DeliveryView) bool {
			return d.Kind == "page" && d.UpdateNo == update && d.Status == "accepted"
		})
	}
	if ph.Outcome == watchman.OutcomePage && !accepted(1) {
		return false
	}
	if e.assessment == "" {
		return true
	}
	if v.Report == nil || v.State != "reported" && v.State != "needs_human" && v.State != "resolved" {
		return false
	}
	return ph.Reason != "deadline" || accepted(2)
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
