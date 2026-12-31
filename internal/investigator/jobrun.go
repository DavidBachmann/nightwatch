package investigator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// maxConcurrentTools bounds the evidence calls of one turn that run at once.
const maxConcurrentTools = 4

// modelIDPattern keeps a served model ID from the provider plain before it
// enters the trace.
var modelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)

// jobRun is the state of one job. Only the job's own goroutine changes it;
// concurrent evidence calls return their answers to that goroutine.
type jobRun struct {
	s       *service
	job     Job
	recipe  recipe
	modelID string
	price   model.Price
	// fallbackPrice is set when a refusal may move the call to the
	// configured fallback model, which bills too.
	fallbackPrice *model.Price
	costCap       float64
	evidence      *client.Client

	trace []TraceEntry
	usage Usage
	spent float64
	// gathered holds every envelope the evidence service sent, in order.
	gathered []gatheredEvidence
	// modelToolCalls counts the model's tool calls against the recipe limit.
	modelToolCalls int
	// toolUses counts the calls of each tool that went to the evidence
	// service, against the recipe's tool limits.
	toolUses map[string]int
	// failures counts rejected submissions.
	failures int
	report   *report.Report
	triage   *report.Triage
	access   *report.AccessReport
	signIn   *report.SignInReport
	watch    *report.WatchReport
	answer   *report.Answer
	// responseModel is the served model of the turn whose submission was
	// accepted.
	responseModel string
}

type gatheredEvidence struct {
	tool string
	args json.RawMessage
	// window is the window the tool used. It is zero for a tool without a
	// window, and when the service clamped the requested window.
	window windowArgs
	env    client.Envelope
}

func (s *service) newJobRun(job Job) *jobRun {
	rec, modelID := activityRecipe(), s.cfg.Model.ExpertModel
	switch {
	case job.Role == RoleGuard:
		rec, modelID = triageRecipe(), s.cfg.Model.GuardModel
	case job.Recipe == RecipeAccess:
		rec = accessRecipe()
	case job.Recipe == RecipeSignIn:
		rec = signInRecipe()
	case job.Recipe == RecipeWatch:
		rec = watchRecipe()
		rec.system = ruleTexts(job.Signal.Rule).Replace(rec.system)
	case job.Recipe == RecipeAsk:
		rec = askRecipe()
	}
	// Config validation has checked that every model and every fallback
	// model has a price.
	price, _ := s.cfg.Model.Prices.Lookup(modelID)
	j := &jobRun{
		s:        s,
		job:      job,
		recipe:   rec,
		modelID:  modelID,
		price:    price,
		costCap:  s.cfg.CostCapUSD,
		evidence: s.evidence.WithToken(job.Grant),
		trace:    []TraceEntry{},
		toolUses: map[string]int{},
	}
	if fallback, ok := s.cfg.Model.Fallbacks[modelID]; ok {
		p, _ := s.cfg.Model.Prices.Lookup(fallback)
		j.fallbackPrice = &p
	}
	return j
}

// reserve returns the most one call can cost: the model's estimate, plus
// the fallback model's estimate when a refused attempt can be followed by a
// fallback attempt.
func (j *jobRun) reserve(req model.Request) float64 {
	est := model.EstimateMaxCost(req, j.price)
	if j.fallbackPrice != nil {
		est += model.EstimateMaxCost(req, *j.fallbackPrice)
	}
	return est
}

func (j *jobRun) addTrace(e TraceEntry) {
	if e.At.IsZero() {
		e.At = j.s.clock.Now()
	}
	j.trace = append(j.trace, e)
}

func (j *jobRun) accepted() bool {
	return j.report != nil || j.triage != nil || j.access != nil || j.signIn != nil || j.watch != nil || j.answer != nil
}

func (j *jobRun) result(status string) Result {
	r := Result{JobID: j.job.JobID, Status: status, Trace: j.trace, Usage: j.usage}
	if status != StatusFailed {
		r.Report, r.Triage, r.AccessReport, r.SignInReport = j.report, j.triage, j.access, j.signIn
		r.WatchReport, r.Answer = j.watch, j.answer
		r.ResponseModel = j.responseModel
	}
	return r
}

// fetched is the outcome of one evidence call.
type fetched struct {
	tool string
	args json.RawMessage
	env  client.Envelope
	err  error
}

// fetch calls one evidence tool. It changes no job state, so calls of one
// turn can run at once.
func (j *jobRun) fetch(ctx context.Context, tool string, args json.RawMessage, origin client.Origin) fetched {
	env, err := j.evidence.ToolWithOrigin(ctx, tool, j.job.CaseID, args, &origin)
	if err != nil {
		j.s.log.Warn("evidence call failed", "job_id", j.job.JobID, "case_id", j.job.CaseID, "tool", tool, "err", err)
	}
	return fetched{tool: tool, args: args, env: env, err: err}
}

type pendingCall struct {
	index  int
	callID string
	tool   string
	args   json.RawMessage
	origin client.Origin
}

// fetchAll runs the calls at once, at most maxConcurrentTools at a time, and
// returns the outcomes in call order.
func (j *jobRun) fetchAll(ctx context.Context, calls []pendingCall) []fetched {
	out := make([]fetched, len(calls))
	sem := make(chan struct{}, maxConcurrentTools)
	var wg sync.WaitGroup
	for i, c := range calls {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = j.fetch(ctx, c.tool, c.args, c.origin)
		})
	}
	wg.Wait()
	return out
}

// record adds an evidence call's outcome to the job.
func (j *jobRun) record(f fetched) {
	j.usage.ToolCalls++
	if f.err != nil {
		j.addTrace(TraceEntry{Kind: TraceTool, Name: f.tool, Status: "error", Detail: "the evidence service did not answer"})
		return
	}
	// The args are the investigator's own encoding, so they parse. A clamped
	// window is not the window the tool used, and the envelope does not say
	// which one it was.
	var w windowArgs
	_ = json.Unmarshal(f.args, &w)
	for _, g := range f.env.Gaps {
		if g.Code == "window_clamped" {
			w = windowArgs{}
		}
	}
	j.gathered = append(j.gathered, gatheredEvidence{tool: f.tool, args: f.args, window: w, env: f.env})
	status := oneOf(f.env.Status, envOK, envMissing, envDenied, envAmbiguous, envTimeout, envInvalid)
	if status == "" {
		status = envInvalid
	}
	j.addTrace(TraceEntry{
		Kind:       TraceTool,
		Name:       f.tool,
		Status:     status,
		EvidenceID: matchOrEmpty(evidenceIDPattern, f.env.EvidenceID),
		Detail:     matchOrEmpty(codePattern, f.env.ErrorCode),
	})
}

// facts decides what the gathered evidence establishes, with the same rules
// that the detector applies.
func (j *jobRun) facts() report.Facts {
	return report.BuildFacts(j.factsInput())
}

// accessFacts decides what the gathered evidence establishes about an
// access, with the same rules that the detector applies.
func (j *jobRun) accessFacts() report.AccessFacts {
	return report.BuildAccessFacts(j.factsInput())
}

// watchFacts decides what the gathered evidence establishes about a match
// of a watch, with the same rules that the detector applies.
func (j *jobRun) watchFacts() report.WatchFacts {
	return report.BuildWatchFacts(j.factsInput())
}

// factsInput returns the signal and the gathered evidence as report input.
func (j *jobRun) factsInput() (report.Signal, []report.EvidenceItem) {
	s := j.job.Signal
	signal := report.Signal{
		EvidenceID:        s.EvidenceID,
		IntegrationRef:    s.IntegrationRef,
		WindowStart:       s.WindowStart,
		WindowEnd:         s.WindowEnd,
		ObservedRequests:  s.ObservedRequests,
		ExpectedRequests:  s.ExpectedRequests,
		RegionsObserved:   s.RegionsObserved,
		RegionsExpected:   s.RegionsExpected,
		SuccessfulSignIns: s.SuccessfulSignIns,
		Operation:         s.Operation,
		CallerWatched:     (j.job.Recipe == RecipeWatch || j.job.Recipe == RecipeAsk) && s.CredentialRef != "",
		Rule:              s.Rule,
	}
	items := make([]report.EvidenceItem, len(j.gathered))
	for i, g := range j.gathered {
		items[i] = report.EvidenceItem{
			EvidenceID:  g.env.EvidenceID,
			Tool:        g.tool,
			WindowStart: g.window.WindowStart,
			WindowEnd:   g.window.WindowEnd,
			Status:      g.env.Status,
			Coverage:    g.env.Coverage,
			Truncated:   g.env.Truncated,
			ErrorCode:   g.env.ErrorCode,
			Args:        g.args,
			Data:        g.env.Data,
		}
	}
	return signal, items
}

// answeredForSignal reports whether a tool has answered for the signal
// window. A tool without a window of its own, such as sessions_started,
// answers for the signal window whenever it answers. A missing status
// counts as an answer: it records a gap, and asking again gives the same
// gap. A missing status with the code evidence_unavailable does not,
// because the store failed and asking again may work. A denied or failed
// call does not count either.
func (j *jobRun) answeredForSignal(tool string) bool {
	s := j.job.Signal
	window := windowed(tool)
	for _, g := range j.gathered {
		if g.tool != tool || (window && (!g.window.WindowStart.Equal(s.WindowStart) || !g.window.WindowEnd.Equal(s.WindowEnd))) {
			continue
		}
		if answered(g.env.Status) || (g.env.Status == envMissing && g.env.ErrorCode != "evidence_unavailable") {
			return true
		}
	}
	return false
}

// openingAnswered reports whether every opening tool of the recipe has
// answered for the signal window. A recipe without an opening is open.
func (j *jobRun) openingAnswered() bool {
	for _, tool := range j.recipe.opening {
		if !j.answeredForSignal(tool) {
			return false
		}
	}
	return true
}

// missingRequired lists the recipe's required tools that have not answered
// for the signal window.
func (j *jobRun) missingRequired() []string {
	var out []string
	for _, tool := range j.recipe.required {
		if !j.answeredForSignal(tool) {
			out = append(out, tool)
		}
	}
	return out
}

// settle charges one model call to the job budget. A provider-reported cost
// wins over a cost from token counts, which uses the higher price when a
// fallback model may have answered. A failed call without usage keeps its
// whole reservation, because the provider may still bill it, unless the
// request never left the process or the reply was HTTP 429: a rate limit
// means that the provider did not run the request.
func (j *jobRun) settle(resp model.Response, err error, reserved float64) {
	var me *model.Error
	rateLimited := errors.As(err, &me) && me.StatusCode == http.StatusTooManyRequests
	u := resp.Usage
	j.usage.InputTokens += u.InputTokens
	j.usage.OutputTokens += u.OutputTokens
	if modelIDPattern.MatchString(resp.Model) {
		j.usage.Model = resp.Model
	} else if j.usage.Model == "" {
		j.usage.Model = j.modelID
	}
	var cost float64
	switch {
	case u.CostKnown && u.CostUSD >= 0 && !math.IsInf(u.CostUSD, 0) && !math.IsNaN(u.CostUSD):
		cost = u.CostUSD
	case u.InputTokens > 0 || u.OutputTokens > 0:
		cost = j.price.Cost(u.InputTokens, u.OutputTokens)
		if j.fallbackPrice != nil {
			cost = max(cost, j.fallbackPrice.Cost(u.InputTokens, u.OutputTokens))
		}
	case err != nil && !errors.Is(err, model.ErrInvalidRequest) && !rateLimited:
		cost = reserved
	}
	j.spent += cost
	j.usage.CostUSD = j.spent
}

func (j *jobRun) traceModel(resp model.Response, err error) {
	name := j.modelID
	if modelIDPattern.MatchString(resp.Model) {
		name = resp.Model
	}
	status := string(resp.StopReason)
	if err != nil {
		status = errorKind(err)
	}
	if status == "" {
		status = "unknown"
	}
	j.addTrace(TraceEntry{
		Kind:   TraceModel,
		Name:   name,
		Status: status,
		Detail: fmt.Sprintf("input_tokens=%d output_tokens=%d", resp.Usage.InputTokens, resp.Usage.OutputTokens),
	})
}

// errorKind names a model failure for the trace.
func errorKind(err error) string {
	switch {
	case errors.Is(err, model.ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, model.ErrOutOfCredit):
		return "out_of_credit"
	case errors.Is(err, model.ErrRefused):
		return "refused"
	case errors.Is(err, model.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, model.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, model.ErrInvalidResponse):
		return "invalid_response"
	case errors.Is(err, model.ErrRejected):
		return "rejected"
	case errors.Is(err, model.ErrInvalidRequest):
		return "invalid_request"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "error"
}

// problemSummary names the fields of the problems for the trace, without
// their messages.
func problemSummary(ps []report.Problem) string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Field
	}
	s := fmt.Sprintf("%d problems: %s", len(ps), strings.Join(names, ", "))
	if len(s) > report.MaxTextChars {
		s = s[:report.MaxTextChars-3] + "..."
	}
	return s
}
