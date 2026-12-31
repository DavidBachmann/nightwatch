package simulate

import (
	"cmp"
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
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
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
	// the evidence service only after the detector recorded the investigator's
	// answer, and lateReceiptDelay after detection at the earliest.
	LateReceipt Scenario = "late-receipt"
	// LateReceiptRulesOnly is the same traffic with the detector in rules-only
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
	return []Scenario{Attack, Control, ModelOff, InvestigatorDown, LateReceipt, LateReceiptRulesOnly, UploadWorker, UploadWorkerUnlinked,
		RecentDeployment, MissingDeploymentHistory, PartialCoverage, VendorNoReceipts, VendorNoReceiptsRulesOnly}
}

// ScenarioNames lists the scenario names for a usage text, the
// experiment's variants and the surge variants last.
func ScenarioNames() string {
	var names []string
	for _, s := range knownScenarios() {
		names = append(names, string(s))
	}
	return strings.Join(names, ", ")
}

// KnownScenario reports whether a run accepts the scenario.
func KnownScenario(s Scenario) bool { return slices.Contains(knownScenarios(), s) }

// knownScenarios lists every scenario that a run accepts.
func knownScenarios() []Scenario {
	out := Scenarios()
	for _, s := range append(Variants(), SurgeScenarios()...) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// The triage deadline of a run with the scripted or the off model, and how
// long after detection the late receipt arrives at the earliest. Every
// unexplained case waits for the deadline, so a short one keeps the
// default run within a few minutes. It must still leave the investigator a
// job deadline of several seconds before the detector cuts its call, also on a
// slow machine or under the race detector. A real model gets the detector's default
// deadline. The late receipt arrives a quarter of the deadline after
// detection at the earliest, and at most lateReceiptDelay: always before
// the fixed rule's final check. The event in lateReady decides the order;
// the delay only paces the story for a person.
const (
	scriptedTriageDeadline = 20 * time.Second
	lateReceiptDelay       = 30 * time.Second
	// pageSlack is how long after the triage deadline a page may reach the
	// email stand-in and still pass the page check: a delivery tick and the
	// notifier's call.
	pageSlack = 5 * time.Second
)

// handoverReleaseDelay is how long after the detector accepted the access event
// a timed change record reaches the evidence service.
const handoverReleaseDelay = 10 * time.Second

func lateReceipt(s Scenario) bool { return s == LateReceipt || s == LateReceiptRulesOnly }

// lateReady is the event after which the late receipt arrives: the detector
// recorded the investigator's answer, or, in rules-only mode, the fixed
// rule's check at detection. So the investigator always works without the
// receipt, and the rule always sees it at a later check.
func lateReady(s Scenario) func(detector.CaseView) bool {
	if s == LateReceiptRulesOnly {
		return func(v detector.CaseView) bool { return v.RuleComparison != nil && v.RuleComparison.AtDetection != nil }
	}
	return func(v detector.CaseView) bool {
		return slices.ContainsFunc(v.Jobs, func(j detector.JobView) bool { return j.Result != nil })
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
	// Off switches the model off, so the rule-based fallback answers every
	// case. It runs only the access and vendor scenarios.
	Off ModelMode = "off"
)

// Job deadlines and the time a run may take to finish its case. The
// investigator's model loop gets the deadline less 35 seconds for the
// fallback, and a held ownership_history call must fit in it.
const (
	scriptedDeadline = 120 * time.Second
	scriptedTimeout  = 60 * time.Second
	realDeadline     = 300 * time.Second
	realTimeout      = realDeadline + 60*time.Second
)

// Config configures Run.
type Config struct {
	// Scenarios run in this order. Empty means every scenario, or every
	// variant of the handover experiment with the Off model.
	Scenarios []Scenario
	// Repeat runs each scenario this many times. Zero means once.
	Repeat int
	// Model plays the investigator's model in the attack and control
	// scenarios. The model-off scenario always uses a model that is down.
	// Empty means Scripted.
	Model ModelMode
	// ExpertModel and GuardModel name the real models. Prices must hold
	// both. An empty GuardModel means ExpertModel.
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
	// TriageDeadline is how long the detector holds the first page of a
	// critical case. Zero means scriptedTriageDeadline, or the detector's
	// default for a real model.
	TriageDeadline time.Duration
	// lateDelay replaces the late receipt's delay in tests, releaseDelay
	// replaces handoverReleaseDelay, and historyWait the evidence service's
	// default history wait.
	lateDelay    time.Duration
	releaseDelay time.Duration
	historyWait  time.Duration
	// onlyVariants runs only these variants of the sign-in or the watch
	// experiment, and stubModel replaces the scripted model there. Tests
	// set them.
	onlyVariants []string
	stubModel    model.Provider
}

// parallelRuns is how many runs go on at once. A run with a stand-in model
// mostly waits for its deadlines. A real provider limits the request rate.
func (c Config) parallelRuns() int {
	if c.realModel() {
		return 1
	}
	return 4
}

// modelLabel names the model, and the triage model when it is another one.
func modelLabel(expert, guard string) string {
	if guard == "" || guard == expert {
		return expert
	}
	return expert + ", triage " + guard
}

func (c Config) realModel() bool { return c.Model == OpenRouter || c.Model == Anthropic }

// withDefaults fills empty settings and checks the rest.
func (c Config) withDefaults() (Config, error) {
	if c.Model == "" {
		c.Model = Scripted
	}
	if len(c.Scenarios) == 0 {
		c.Scenarios = Scenarios()
		if c.Model == Off {
			c.Scenarios = Variants()
		}
	}
	for _, s := range c.Scenarios {
		if !slices.Contains(knownScenarios(), s) {
			return c, fmt.Errorf("unknown scenario %q: use %s", s, ScenarioNames())
		}
		if c.Model == Off && !accessScenario(s) && !vendorScenario(s) {
			return c, fmt.Errorf("the off model runs only the access and vendor scenarios, not %q", s)
		}
	}
	if c.TriageDeadline == 0 {
		c.TriageDeadline = scriptedTriageDeadline
		if c.realModel() {
			c.TriageDeadline = time.Duration(config.DefaultTriageDeadline)
		}
	}
	if c.TriageDeadline < time.Second || c.TriageDeadline > 10*time.Minute {
		return c, errors.New("the triage deadline must be between 1s and 10m")
	}
	if c.lateDelay == 0 {
		c.lateDelay = min(lateReceiptDelay, c.TriageDeadline/4)
	}
	if c.releaseDelay == 0 {
		c.releaseDelay = handoverReleaseDelay
	}
	if c.historyWait == 0 {
		c.historyWait = time.Duration(evidence.DefaultHistoryWait)
	}
	if c.Repeat == 0 {
		c.Repeat = 1
	}
	if c.Repeat < 0 {
		return c, errors.New("repeat must be at least 1")
	}
	switch c.Model {
	case Scripted, Off:
	case OpenRouter, Anthropic:
		if c.APIKey == "" {
			return c, fmt.Errorf("the %s model needs an API key", c.Model)
		}
		c.GuardModel = cmp.Or(c.GuardModel, c.ExpertModel)
		for _, id := range []string{c.ExpertModel, c.GuardModel} {
			if id == "" {
				return c, fmt.Errorf("the %s model needs a model ID", c.Model)
			}
			if _, err := c.Prices.Lookup(id); err != nil {
				return c, fmt.Errorf("%w: the cost cap needs a price for every model", err)
			}
		}
	default:
		return c, fmt.Errorf("unknown model %q: use scripted, off, openrouter or anthropic", c.Model)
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
	return s != ModelOff && s != InvestigatorDown && !rulesOnly(s)
}

func rulesOnly(s Scenario) bool { return s == LateReceiptRulesOnly || s == VendorNoReceiptsRulesOnly }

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
	// PageSeconds and UpdateSeconds run from the moment the detector accepted
	// the events to the moment the gateway took the first page and update
	// 2. Zero means the email did not arrive.
	PageSeconds   float64 `json:"page_seconds"`
	UpdateSeconds float64 `json:"update_seconds"`
	// Paged reports that the gateway took the first page, and PageFinding
	// that the page carried a checked finding.
	Paged       bool `json:"paged"`
	PageFinding bool `json:"page_finding"`
	// Explained reports that the detector dropped the first page as explained.
	// ExplainedSeconds runs from the events to that decision.
	Explained        bool    `json:"explained"`
	ExplainedSeconds float64 `json:"explained_seconds"`
	// PageCheck reports that the first page reached the email stand-in by
	// the triage deadline and pageSlack, or that no page went out for an
	// explanation. A run without it is wrong, whatever its outcome.
	PageCheck bool `json:"page_check"`
	// Agent is what the detector did with the first page: page or no_page. The
	// fixed rule decides it, in agent mode as in rules-only mode.
	// RuleAtDetection is what a rule that never waits would have done, and
	// RuleAtDecision what the fixed rule's deciding check found.
	Agent           string `json:"agent"`
	RuleAtDetection string `json:"rule_at_detection"`
	RuleAtDecision  string `json:"rule_at_decision"`
	// CaseFileSeconds runs from the moment the run resolved the case to the
	// moment the gateway took the case-closed email. Zero means the email did
	// not arrive.
	CaseFileSeconds float64 `json:"case_file_seconds"`
	// AccessCalls lists the evidence calls of an access case in order,
	// LinkCheck is the link status that the detector's own link check found,
	// and MissingEvidence the codes that the report lists. PageText is the
	// text of the first page.
	AccessCalls     []string `json:"access_calls,omitempty"`
	LinkCheck       string   `json:"link_check,omitempty"`
	MissingEvidence []string `json:"missing_evidence,omitempty"`
	PageText        string   `json:"page_text,omitempty"`
	// Variant is the run's name in the handover experiment, such as V1.
	// Focus, ReviewMinutes, Settled, OwnerRef and SkipOwnerRef come from the
	// focus of the report that operators see, which the detector checked.
	// WastedCalls counts the evidence calls that no checked part of that
	// report uses, and RepeatedRefusals the refused calls that repeat an
	// earlier refusal of the same tool.
	Variant          string   `json:"variant,omitempty"`
	Focus            string   `json:"focus,omitempty"`
	ReviewMinutes    int      `json:"review_minutes,omitempty"`
	Settled          []string `json:"settled,omitempty"`
	OwnerRef         string   `json:"owner_ref,omitempty"`
	SkipOwnerRef     string   `json:"skip_owner_ref,omitempty"`
	WastedCalls      int      `json:"wasted_calls"`
	RepeatedRefusals int      `json:"repeated_refusals"`
	ModelCalls       int      `json:"model_calls"`
	ToolCalls        int      `json:"tool_calls"`
	CostUSD          float64  `json:"cost_usd"`
	// PromptVersion is the surge recipe's prompt of a surge run, and empty
	// for an access run. EvidenceCalls counts the evidence rows that carry
	// the investigator's origin, OptionalCalls those that the model chose,
	// by tool, and FallbackCalls those of the fallback report. Fallbacks
	// counts the jobs that ended with the fallback report. ReportSeconds
	// runs from the moment the detector accepted the events to the moment it
	// recorded the investigator's first answer; zero means no answer.
	PromptVersion string         `json:"prompt_version,omitempty"`
	EvidenceCalls int            `json:"evidence_calls"`
	OptionalCalls map[string]int `json:"optional_calls,omitempty"`
	FallbackCalls int            `json:"fallback_calls"`
	Fallbacks     int            `json:"fallbacks"`
	ReportSeconds float64        `json:"report_seconds"`
	// ReportSource is model, rule_based or none: who wrote the report that
	// operators see. ReportBeforePage reports that the detector recorded the
	// investigator's answer before it decided the first page, by a release
	// or a drop.
	ReportSource     string `json:"report_source"`
	ReportBeforePage bool   `json:"report_before_page"`
	// PageReason is the triage reason of the first page. For a run without
	// a job source, PagedAtDetection reports that the page left the hold at
	// detection, ApprovalUnknown that the case file says that approval is
	// unknown, and ExcessClaims counts the case file, report and email
	// texts that call the reads above the usual unexplained,
	// unapproved or the like.
	PageReason       string `json:"page_reason,omitempty"`
	PagedAtDetection bool   `json:"paged_at_detection,omitempty"`
	ApprovalUnknown  bool   `json:"approval_unknown,omitempty"`
	ExcessClaims     int    `json:"excess_claims,omitempty"`
	Correct          bool   `json:"correct"`
	// Error says why the run did not finish.
	Error string `json:"error,omitempty"`
	// Timing holds each evidence call of an access case. ChangeSeconds is
	// when the late or timed change record reached the evidence service,
	// and StoppedSeconds when the investigator stopped. Times run from the
	// moment the detector accepted the access event; zero means never.
	// HeldSeconds is how long the evidence service held calls, which keeps
	// the investigator's Sprite awake.
	Timing         []CallTiming `json:"timing,omitempty"`
	ChangeSeconds  float64      `json:"change_seconds,omitempty"`
	StoppedSeconds float64      `json:"stopped_seconds,omitempty"`
	HeldSeconds    float64      `json:"held_seconds,omitempty"`

	view   detector.CaseView
	emails []email
	// triage is the run's triage deadline.
	triage      time.Duration
	minute      time.Time
	trafficIn   time.Time
	pageAt      time.Time
	updateAt    time.Time
	explainedAt time.Time
	// lateAt is when the late receipt reached the evidence service, or zero,
	// and changeAt the same for a late or timed change record.
	lateAt   time.Time
	changeAt time.Time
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
	// the detector's own link check, a text that the first page holds, the
	// recommendation and the checked focus. checkCalls is false for a real
	// model, which may choose other calls: its outcome counts, not its path.
	calls          []string
	checkCalls     bool
	linkCheck      string
	pageText       string
	recommendation report.ActionType
	focus          accessOutcome
	// For a surge case with the scripted model: the optional calls it
	// makes, by the need table's order. A real model's choices count in the
	// scorecard, not in the outcome.
	choices      []string
	checkChoices bool
	// noJobSource means the page goes out at detection, every text says
	// that approval is unknown, and no text counts the reads above the
	// usual.
	noJobSource bool
}

func expected(s Scenario, cfg Config) expectation {
	e := expectedOutcome(s, cfg.Model)
	if choices, ok := scriptedChoices(s); ok && cfg.Model == Scripted {
		e.choices, e.checkChoices = choices, true
	}
	return e
}

func expectedOutcome(s Scenario, mode ModelMode) expectation {
	if v, ok := lookupVariant(s); ok {
		o := v.outcome(mode)
		action := report.ActionInvestigateCredentialUse
		if v.assessment == report.AssessmentLinkedAccess {
			action = report.ActionReviewJobAccess
		}
		return expectation{assessment: v.assessment, state: "needs_human", ruleBased: mode == Off, page: true, finding: true,
			calls: o.calls, checkCalls: mode == Scripted || mode == Off, linkCheck: v.linkCheck, pageText: v.pageText,
			recommendation: action, focus: o}
	}
	page, noPage := detector.OutcomePage, detector.OutcomeNoPage
	misuse := expectation{assessment: report.AssessmentSuspectedMisuse, state: "needs_human", page: true, finding: true,
		ruleAtDetection: page, ruleAtDecision: page}
	if v, ok := lookupSurgeVariant(s); ok {
		misuse.assessment = v.assessment
		return misuse
	}
	switch s {
	case Control:
		// The detector's own check explains every request at detection, so the
		// rule drops the page and no investigator runs.
		return expectation{state: "resolved", ruleAtDetection: noPage, ruleAtDecision: noPage}
	case ModelOff:
		misuse.ruleBased = true
	case InvestigatorDown:
		// The page goes out at the deadline with the detector's counts.
		return expectation{state: "needs_human", page: true, ruleAtDetection: page, ruleAtDecision: page}
	case LateReceipt:
		// The scripted investigator answers before the receipt arrives, so
		// its checked report says misuse. The rule's next check finds the
		// receipt and drops the page: the case shows the report beside the
		// drop, and no page goes out.
		return expectation{assessment: report.AssessmentSuspectedMisuse, state: "resolved", ruleAtDetection: page,
			ruleAtDecision: noPage}
	case LateReceiptRulesOnly:
		return expectation{state: "resolved", ruleAtDetection: page, ruleAtDecision: noPage}
	case VendorNoReceipts:
		// The page goes out at detection, before the investigation
		// finishes, so it carries no finding. The report follows as an
		// update and says that approval is unknown.
		return expectation{assessment: report.AssessmentInsufficientEvidence, state: "needs_human", ruleBased: mode == Off,
			page: true, ruleAtDetection: page, ruleAtDecision: page, noJobSource: true}
	case VendorNoReceiptsRulesOnly:
		return expectation{state: "needs_human", page: true, ruleAtDetection: page, ruleAtDecision: page, noJobSource: true}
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
	if f := e.focus; f.focus != "" {
		s += fmt.Sprintf(", focus %s for %d minutes", f.focus, f.reviewMinutes)
	}
	if len(e.choices) > 0 {
		s += ", optional " + strings.Join(e.choices, "+")
	}
	if e.noJobSource {
		s += " at detection, approval unknown"
	}
	return s
}

func (e expectation) met(r RunResult) bool {
	ok := r.Error == "" && r.PageCheck && r.Assessment == string(e.assessment) && r.State == e.state &&
		r.RuleBased() == e.ruleBased && r.Paged == e.page && r.PageFinding == e.finding &&
		r.RuleAtDetection == e.ruleAtDetection && r.RuleAtDecision == e.ruleAtDecision &&
		r.LinkCheck == e.linkCheck && strings.Contains(r.PageText, e.pageText) &&
		(!e.noJobSource || r.PagedAtDetection && r.ApprovalUnknown && r.ExcessClaims == 0)
	if e.focus.focus == "" {
		return ok && slices.Equal(r.AccessCalls, e.calls) && (!e.checkChoices || slices.Equal(r.optionalTools(), e.choices))
	}
	f := e.focus
	return ok && !r.firstHistoryWaited() && (!e.checkCalls || slices.Equal(r.AccessCalls, e.calls)) && r.Recommendation == string(e.recommendation) &&
		r.Verification == "verified" && r.Focus == string(f.focus) && r.ReviewMinutes == f.reviewMinutes &&
		slices.Equal(r.Settled, f.settled) && r.OwnerRef == f.owner && r.SkipOwnerRef == f.skip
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
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var pending []chan RunResult
	slots := make(chan struct{}, cfg.parallelRuns())
	for _, s := range cfg.Scenarios {
		for n := 1; n <= cfg.Repeat; n++ {
			done := make(chan RunResult, 1)
			pending = append(pending, done)
			go func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				done <- runOnce(ctx, cfg, remote, s, n)
			}()
		}
	}
	// The output keeps the order of the scenarios. After an error, the loop
	// still waits for every run, so that none outlives Run.
	var results []RunResult
	var failed error
	for _, done := range pending {
		res := <-done
		if failed = cmp.Or(failed, ctx.Err()); failed != nil {
			continue
		}
		if cfg.Repeat == 1 {
			writeStory(cfg.Out, cfg, res)
		} else {
			writeRunLine(cfg.Out, res)
		}
		if cfg.OutDir != "" && res.CaseID != "" {
			if failed = writeCaseFile(cfg.OutDir, cfg.Repeat, res); failed != nil {
				stop()
			}
		}
		results = append(results, res)
	}
	if failed != nil {
		return Scorecard{}, failed
	}
	return newScorecard(cfg, results), nil
}

// runOnce runs one scenario on a fresh installation.
func runOnce(ctx context.Context, cfg Config, remote model.Provider, s Scenario, n int) (res RunResult) {
	res = RunResult{Scenario: s, Run: n}
	defer func() { res.Correct = expected(s, cfg).met(res) }()

	// A minute that ended well before the detector's lateness allowance, so its
	// window closes at once. A surge variant's release falls inside it, so
	// the fixtures need it before the stack starts.
	res.minute = time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Minute)
	surge, _ := lookupSurgeVariant(s)
	res.triage = cfg.TriageDeadline
	opts := stackOptions{costCap: cfg.CostCapUSD, deadline: scriptedDeadline, triageDeadline: cfg.TriageDeadline,
		log:              cfg.Log.With("scenario", string(s), "run", n),
		investigatorDown: s == InvestigatorDown, rulesOnly: rulesOnly(s), noScheduler: vendorScenario(s),
		noDeployments: surge.noDeployments}
	if surge.releaseAt > 0 {
		opts.release = res.minute.Add(surge.releaseAt)
	}
	variant, access := lookupVariant(s)
	res.Variant = variant.id
	if !access {
		res.PromptVersion = investigator.PromptExpert
	}
	opts.workerRegions, opts.changes = variant.evidenceRegions, variant.history
	opts.historyWait = cfg.historyWait
	timeout := scriptedTimeout
	if variant.history {
		timeout += cfg.historyWait
	}
	switch {
	case !UsesModel(s) || cfg.Model == Off:
		opts.provider = offline{}
		opts.models = standInModels(offlineModelID)
	case cfg.realModel():
		opts.provider, opts.modelRetry = remote, true
		opts.models = investigator.ModelConfig{
			Provider: string(cfg.Model), ExpertModel: cfg.ExpertModel, GuardModel: cfg.GuardModel, Prices: cfg.Prices,
		}
		opts.deadline, timeout = realDeadline, realTimeout
	default:
		opts.provider = scripted{}
		opts.models = standInModels(scriptedModelID)
	}
	// Every unexplained case waits for the deadline.
	timeout += cfg.TriageDeadline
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
	changeAt := make(chan time.Time, 1)
	lateDone := make(chan struct{})
	defer func() {
		stopRun()
		<-lateDone
		if err := st.stop(); err != nil && res.Error == "" && ctx.Err() == nil {
			res.Error = err.Error()
		}
	}()

	t := newTraffic(res.minute)
	if vendorScenario(s) {
		t = newVendorTraffic(res.minute)
	}
	if surge.coverageThrough > 0 {
		t.coverageThrough = res.minute.Add(surge.coverageThrough)
	}
	var held heldChanges
	send := func() error { return st.send(ctx, t, s == Control) }
	if access {
		send = func() (err error) {
			held, err = st.sendAccess(ctx, res.minute, variant)
			return err
		}
	}
	if err := send(); err != nil {
		res.Error = err.Error()
		close(lateDone)
		return res
	}
	res.trafficIn = time.Now()
	go func() {
		defer close(lateDone)
		switch {
		case lateReceipt(s):
			st.sendLateBackfill(runCtx, t, cfg.lateDelay, lateReady(s), late)
		case len(held.late) > 0:
			st.sendLateChanges(runCtx, held.late, changeAt)
		case len(held.timed) > 0:
			st.sendTimedChanges(runCtx, held.timed, res.trafficIn.Add(cfg.releaseDelay), changeAt)
		}
	}()
	v, err := st.waitForCase(ctx, timeout, func(v detector.CaseView) bool {
		if lateReceipt(s) && len(late) == 0 {
			return false
		}
		if access {
			return accessFinished(v)
		}
		return finished(v, expected(s, cfg))
	})
	if err != nil {
		res.Error = err.Error()
	}
	if len(late) > 0 {
		res.lateAt = <-late
	}
	if len(changeAt) > 0 {
		res.changeAt = <-changeAt
	}
	res.fill(v, st.gateway.emails())
	if access {
		res.fillAccess(v)
	}
	if res.CaseID != "" {
		if err := res.fillCalls(ctx, st); err != nil && res.Error == "" {
			res.Error = err.Error()
		}
	}
	if res.CaseID != "" && vendorScenario(s) {
		res.fillJobSource()
	}
	// The detector resolves an explained case itself and sends no email, so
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
func (r *RunResult) fill(v detector.CaseView, emails []email) {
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
		if j.Result == nil {
			continue
		}
		if r.ReportSeconds == 0 {
			r.ReportSeconds = seconds(j.Result.ReceivedAt.Sub(r.trafficIn))
		}
		if slices.ContainsFunc(j.Result.Trace, func(t detector.TraceView) bool { return t.Kind == investigator.TraceFallback }) {
			r.Fallbacks++
		}
		if j.Result.Usage != nil {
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
		if ph.Outcome == detector.OutcomeNoPage && ph.DecidedAt != nil {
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
	// A page that never entered the hold, as for a case about one read,
	// must arrive within the deadline after the events.
	deadline := r.trafficIn.Add(r.triage)
	if ph := v.PageHold; ph != nil {
		deadline = ph.Deadline
	}
	r.PageCheck = !r.Paged
	if !r.Explained {
		r.PageCheck = r.Paged && !r.pageAt.After(deadline.Add(pageSlack))
	}
	r.fillReportTiming(v)
}

// fillReportTiming fills the report's source and whether the report was
// ready before the detector's decision about the first page: the release or
// the drop.
func (r *RunResult) fillReportTiming(v detector.CaseView) {
	r.ReportSource = reportNone
	var answered time.Time
	for _, j := range v.Jobs {
		if j.Result != nil && answered.IsZero() {
			answered = j.Result.ReceivedAt
		}
	}
	switch {
	case v.Report != nil && v.Report.Source == report.SourceModel:
		r.ReportSource = reportModel
	case v.Report != nil:
		r.ReportSource = reportRuleBased
	}
	if ph := v.PageHold; ph != nil && ph.DecidedAt != nil && !answered.IsZero() {
		r.ReportBeforePage = !answered.After(*ph.DecidedAt)
	}
}

// The sources of a run's report.
const (
	reportModel     = "model"
	reportRuleBased = "rule_based"
	reportNone      = "none"
)

// finished reports that the case reached the end that a run waits for:
// The detector decided the first page, the page reached the gateway when it
// went out, both rule checks exist, no investigation is under way, and a
// report exists when one is expected.
func finished(v detector.CaseView, e expectation) bool {
	ph, rc := v.PageHold, v.RuleComparison
	if ph == nil || ph.Outcome == "" || rc == nil || rc.AtDetection == nil || rc.AtDecision == nil {
		return false
	}
	accepted := func(update int) bool {
		return slices.ContainsFunc(v.Deliveries, func(d detector.DeliveryView) bool {
			return d.Kind == "page" && d.UpdateNo == update && d.Status == "accepted"
		})
	}
	if ph.Outcome == detector.OutcomePage && !accepted(1) {
		return false
	}
	settled := v.State == "reported" || v.State == "needs_human" || v.State == "resolved"
	return settled && (e.assessment == "" || v.Report != nil)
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
		detector.RenderMarkdown(&b, r.view)
		content = []byte(b.String())
	}
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
		return fmt.Errorf("write the case file: %w", err)
	}
	return nil
}
