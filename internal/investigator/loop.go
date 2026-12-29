package investigator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The reasons a job falls back, as the trace names them.
const (
	reasonNotConnected   = "model_not_connected"
	reasonModelError     = "model_error"
	reasonModelStopped   = "model_stopped"
	reasonBudget         = "budget"
	reasonModelCallLimit = "model_call_limit"
	reasonToolCallLimit  = "tool_call_limit"
	reasonDeadline       = "deadline"
	reasonValidation     = "validation_failed"
)

const (
	// maxModelRetries bounds the retries of one model call that the
	// provider rate-limited or found unavailable.
	maxModelRetries = 2
	// maxRetryWait caps a wait that the provider asked for.
	maxRetryWait = 20 * time.Second
)

// retryBackoff is the wait before each retry when the provider did not say
// how long to wait.
var retryBackoff = [maxModelRetries]time.Duration{2 * time.Second, 5 * time.Second}

// modelLoop lets the model gather evidence and submit its answer within the
// recipe's limits. It returns "" when a submission was accepted, and
// otherwise the reason it stopped.
func (j *jobRun) modelLoop(ctx context.Context) string {
	if j.s.provider == nil {
		return reasonNotConnected
	}
	signal, err := j.signalMessage()
	if err != nil {
		return reasonModelError
	}
	msgs := []model.Message{{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: string(signal)}}}}
	tools := j.recipe.modelTools()
	cutOff := false

	for {
		if ctx.Err() != nil {
			return reasonDeadline
		}
		if j.usage.ModelCalls >= j.recipe.maxModelCalls {
			return reasonModelCallLimit
		}
		req := model.Request{
			Model:           j.modelID,
			System:          j.recipe.system,
			Messages:        msgs,
			Tools:           tools,
			MaxOutputTokens: j.recipe.maxOutputTokens,
		}
		reserved := j.reserve(req)
		if j.spent+reserved > j.costCap {
			return reasonBudget
		}
		j.usage.ModelCalls++
		resp, err := j.complete(ctx, req, reserved)
		if err != nil {
			if ctx.Err() != nil {
				return reasonDeadline
			}
			j.s.log.Warn("model call failed", j.failureAttrs(err)...)
			return reasonModelError
		}
		// A reply cut off at the output limit has no tool call that can run,
		// and its reasoning can end part-way. The loop leaves the reply out
		// and adds a note to the last user turn, so the provider gets a
		// request that it accepted before, plus the note.
		if resp.StopReason == model.StopMaxTokens {
			if cutOff {
				return reasonModelStopped
			}
			cutOff = true
			j.addTrace(TraceEntry{Kind: TraceModel, Name: j.modelID, Status: "cut_off",
				Detail: fmt.Sprintf("max_output_tokens=%d", req.MaxOutputTokens)})
			msgs = withNote(msgs, fmt.Sprintf("Your last answer was cut off at the output limit. Call %s now, and keep every text short.",
				j.recipe.terminal.Name))
			continue
		}
		// Replay goes back unchanged inside this turn, so a provider can
		// check its signed reasoning blocks.
		turn, err := resp.AssistantMessage()
		if err != nil {
			return reasonModelError
		}
		msgs = append(msgs, turn)

		switch {
		case resp.StopReason == model.StopEndTurn && len(resp.ToolCalls) == 0:
			msgs = append(msgs, model.Message{Role: model.RoleUser, Parts: []model.Part{
				model.Text{Text: fmt.Sprintf("Call %s now.", j.recipe.terminal.Name)},
			}})
			continue
		case resp.StopReason != model.StopToolUse || len(resp.ToolCalls) == 0:
			return reasonModelStopped
		}

		parts, stop := j.runTurn(ctx, j.usage.ModelCalls, resp.ToolCalls)
		if j.accepted() {
			if modelIDPattern.MatchString(resp.Model) {
				j.responseModel = resp.Model
			}
			return ""
		}
		if stop != "" {
			return stop
		}
		msgs = append(msgs, model.Message{Role: model.RoleUser, Parts: parts})
	}
}

// withNote returns msgs with text added to the last message, which is a
// user turn. It copies what it changes, so a request that already went out
// keeps its messages.
func withNote(msgs []model.Message, text string) []model.Message {
	out := slices.Clone(msgs)
	last := &out[len(out)-1]
	last.Parts = append(slices.Clone(last.Parts), model.Text{Text: text})
	return out
}

// complete sends one model call and settles each attempt. It retries a call
// that the provider rate-limited or found unavailable, while the budget
// covers another attempt and the wait ends before ctx's deadline, which
// keeps the time for the fallback. A retry is not another model call of the
// recipe.
func (j *jobRun) complete(ctx context.Context, req model.Request, reserved float64) (model.Response, error) {
	for retry := 0; ; retry++ {
		resp, err := j.s.provider.Complete(ctx, req)
		j.settle(resp, err, reserved)
		j.traceModel(resp, err)
		if err == nil || ctx.Err() != nil || retry >= j.s.modelRetries {
			return resp, err
		}
		wait, ok := retryWait(err, retry)
		if !ok || !endsBefore(ctx, wait) || j.spent+reserved > j.costCap {
			return resp, err
		}
		j.s.log.Warn("retrying model call", append(j.failureAttrs(err), "wait_ms", wait.Milliseconds())...)
		if j.s.sleep(ctx, wait) != nil {
			return resp, err
		}
		j.addTrace(TraceEntry{Kind: TraceModel, Name: j.modelID, Status: "retry",
			Detail: fmt.Sprintf("wait_ms=%d", wait.Milliseconds())})
	}
}

// retryWait returns how long to wait before retry n of a model call, from
// 0. It returns false for a failure that a retry cannot fix.
func retryWait(err error, n int) (time.Duration, bool) {
	if !errors.Is(err, model.ErrRateLimited) && !errors.Is(err, model.ErrUnavailable) {
		return 0, false
	}
	var me *model.Error
	if errors.As(err, &me) && me.RetryAfter > 0 {
		return min(me.RetryAfter, maxRetryWait), true
	}
	return retryBackoff[n], true
}

// endsBefore reports whether a wait of d ends before ctx's deadline.
func endsBefore(ctx context.Context, d time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) > d
}

// sleepContext waits for d, or until ctx ends.
func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// failureAttrs returns the log attributes of a failed model call. Only the
// kind and the status reach the log: a provider message can quote a refusal
// or the prompt.
func (j *jobRun) failureAttrs(err error) []any {
	attrs := []any{"job_id", j.job.JobID, "model", j.modelID, "error_kind", errorKind(err)}
	var me *model.Error
	if errors.As(err, &me) && me.StatusCode != 0 {
		attrs = append(attrs, "status_code", me.StatusCode)
	}
	return attrs
}

// runTurn answers every tool call of one model turn, in call order. Evidence
// calls run at once; the terminal tool runs after them. turn counts the
// model calls of the job, from 1. It returns a reason when the job must
// stop.
func (j *jobRun) runTurn(ctx context.Context, turn int, calls []model.ToolCall) ([]model.Part, string) {
	parts := make([]model.Part, len(calls))
	var pending []pendingCall
	var terminals []int
	attempted, overLimit := 0, 0
	rejected := map[string]int{}
	// The calls of this turn run after the checks, so only earlier turns can
	// complete the opening.
	opened := j.openingAnswered()
	for i, c := range calls {
		if c.Name == j.recipe.terminal.Name {
			terminals = append(terminals, i)
			continue
		}
		attempted++
		if j.modelToolCalls >= j.recipe.maxToolCalls {
			overLimit++
			rejected["tool_call_limit"]++
			parts[i] = errorResult(c.ID, "tool_call_limit",
				fmt.Sprintf("This job has used all %d tool calls. Call %s now.", j.recipe.maxToolCalls, j.recipe.terminal.Name))
			continue
		}
		j.modelToolCalls++
		if !j.recipe.allows(c.Name) {
			rejected["unknown_tool"]++
			parts[i] = errorResult(c.ID, "unknown_tool", "This recipe does not offer that tool. Use only the tools in the tool list.")
			continue
		}
		if !opened && !slices.Contains(j.recipe.opening, c.Name) {
			rejected["first_tool_required"]++
			parts[i] = errorResult(c.ID, "first_tool_required", j.recipe.openingRefusal)
			continue
		}
		t, _ := lookupEvidenceTool(c.Name)
		args, err := t.parseArgs(c.Arguments)
		if err != nil {
			rejected["invalid_args"]++
			parts[i] = errorResult(c.ID, "invalid_args",
				"The arguments do not match the tool's schema. Times are RFC 3339, and window_end must be after window_start.")
			continue
		}
		if limit, ok := j.recipe.toolLimits[c.Name]; ok && j.toolUses[c.Name] >= limit {
			rejected["tool_limit"]++
			parts[i] = errorResult(c.ID, "tool_limit",
				fmt.Sprintf("This job allows at most %d %s calls. Call %s now.", limit, c.Name, j.recipe.terminal.Name))
			continue
		}
		j.toolUses[c.Name]++
		pending = append(pending, pendingCall{index: i, callID: c.ID, tool: c.Name, args: args, origin: j.modelOrigin(turn, c.Name)})
	}
	if len(rejected) > 0 {
		j.traceRejected(rejected)
	}

	for k, f := range j.fetchAll(ctx, pending) {
		j.record(f)
		p := pending[k]
		if f.err != nil {
			parts[p.index] = errorResult(p.callID, "evidence_unavailable", "The evidence service did not answer.")
			continue
		}
		parts[p.index] = toolResultFor(p.callID, p.tool, f.env)
	}

	for k, i := range terminals {
		if k > 0 {
			parts[i] = errorResult(calls[i].ID, "duplicate_submission", "Only the first submission of a turn counts.")
			continue
		}
		var res model.ToolResult
		switch j.recipe.terminal.Name {
		case toolSubmitReport:
			res = j.submitReport(calls[i])
		case toolSubmitAccessReport:
			res = j.submitAccessReport(calls[i])
		case toolSubmitSignInReport:
			res = j.submitSignInReport(calls[i])
		default:
			res = j.submitTriage(calls[i])
		}
		parts[i] = res
		if j.accepted() {
			return parts, ""
		}
		if j.failures >= j.recipe.maxFailures {
			return parts, reasonValidation
		}
	}

	// A turn that asks only for evidence beyond the limit shows that the
	// model will not finish within the recipe.
	if attempted > 0 && overLimit == attempted && len(terminals) == 0 {
		return parts, reasonToolCallLimit
	}
	return parts, ""
}

// traceRejected adds one trace entry for the calls of a turn that never
// reached the evidence service: how many, and why. It names no tool, because
// a rejected name is model text.
func (j *jobRun) traceRejected(reasons map[string]int) {
	codes := slices.Sorted(maps.Keys(reasons))
	total := 0
	parts := make([]string, len(codes))
	for i, code := range codes {
		total += reasons[code]
		parts[i] = fmt.Sprintf("%s=%d", code, reasons[code])
	}
	j.addTrace(TraceEntry{Kind: TraceTool, Name: "rejected_calls", Status: "rejected",
		Detail: fmt.Sprintf("count=%d %s", total, strings.Join(parts, " "))})
}

// submission is the argument object of submit_report. Source is not part of
// it: the investigator sets it.
type submission struct {
	Assessment        report.Assessment    `json:"assessment"`
	Summary           string               `json:"summary"`
	Observations      []report.Observation `json:"observations"`
	Hypotheses        []report.Hypothesis  `json:"hypotheses"`
	Unknowns          []string             `json:"unknowns"`
	RecommendedAction report.Action        `json:"recommended_action"`
	Attribution       report.Attribution   `json:"attribution"`
}

// report returns the submission as a model report, with empty lists in place
// of missing ones so that the JSON never holds null lists.
func (s submission) report() report.Report {
	r := report.Report{
		Assessment:        s.Assessment,
		Summary:           s.Summary,
		Observations:      nonNil(s.Observations),
		Hypotheses:        nonNil(s.Hypotheses),
		Unknowns:          nonNil(s.Unknowns),
		RecommendedAction: s.RecommendedAction,
		Attribution:       s.Attribution,
		Source:            report.SourceModel,
	}
	r.RecommendedAction.Evidence = nonNil(r.RecommendedAction.Evidence)
	for i := range r.Observations {
		r.Observations[i].Evidence = nonNil(r.Observations[i].Evidence)
	}
	for i := range r.Hypotheses {
		r.Hypotheses[i].Evidence = nonNil(r.Hypotheses[i].Evidence)
	}
	return r
}

// submitReport checks a submit_report call. It accepts the report only after
// the required evidence has answered and the report passes report.Validate.
func (j *jobRun) submitReport(c model.ToolCall) model.ToolResult {
	if missing := j.missingRequired(); len(missing) > 0 {
		return j.requiredMissing(c.ID, toolSubmitReport, missing)
	}

	var problems []report.Problem
	var sub submission
	if err := decodeStrict(c.Arguments, &sub); err != nil {
		problems = []report.Problem{{Field: "arguments", Message: "must be one JSON object that matches the submit_report schema, with no other fields"}}
	} else {
		r := sub.report()
		if problems = report.Validate(r, j.facts()); problems == nil {
			j.report = &r
			j.addTrace(TraceEntry{Kind: TraceValidation, Name: toolSubmitReport, Status: "accepted"})
			return model.ToolResult{CallID: c.ID, Content: json.RawMessage(`{"status":"accepted"}`)}
		}
	}
	return j.reject(c.ID, toolSubmitReport, problems)
}

// requiredMissing answers a submission that came before the required
// evidence, without counting it as a failure.
func (j *jobRun) requiredMissing(callID, tool string, missing []string) model.ToolResult {
	j.addTrace(TraceEntry{Kind: TraceValidation, Name: tool, Status: "missing_evidence", Detail: strings.Join(missing, ", ")})
	content, _ := json.Marshal(struct {
		Error   string   `json:"error"`
		Message string   `json:"message"`
		Missing []string `json:"missing"`
	}{"required_evidence_missing", fmt.Sprintf("Call these tools for the signal window, then call %s again.", tool), missing})
	return model.ToolResult{CallID: callID, Content: content, IsError: true}
}

// accessSubmission is the argument object of submit_access_report.
type accessSubmission struct {
	Assessment        report.Assessment         `json:"assessment"`
	Summary           string                    `json:"summary"`
	Observations      []report.Observation      `json:"observations"`
	Hypotheses        []report.Hypothesis       `json:"hypotheses"`
	Unknowns          []string                  `json:"unknowns"`
	MissingEvidence   []string                  `json:"missing_evidence"`
	RecommendedAction report.Action             `json:"recommended_action"`
	Link              report.LinkClaim          `json:"link"`
	JobActivity       []report.JobActivityClaim `json:"job_activity"`
	Focus             report.FocusClaim         `json:"focus"`
}

// report returns the submission as a model report, with empty lists in place
// of missing ones so that the JSON never holds null lists.
func (s accessSubmission) report() report.AccessReport {
	base := submission{Observations: s.Observations, Hypotheses: s.Hypotheses, Unknowns: s.Unknowns,
		RecommendedAction: s.RecommendedAction}.report()
	r := report.AccessReport{
		Assessment:        s.Assessment,
		Summary:           s.Summary,
		Observations:      base.Observations,
		Hypotheses:        base.Hypotheses,
		Unknowns:          base.Unknowns,
		MissingEvidence:   nonNil(s.MissingEvidence),
		RecommendedAction: base.RecommendedAction,
		Link:              s.Link,
		JobActivity:       nonNil(s.JobActivity),
		Focus:             s.Focus,
		Source:            report.SourceModel,
	}
	r.Focus.Evidence = nonNil(r.Focus.Evidence)
	r.Link.JobRefs, r.Link.UploadRefs, r.Link.Evidence = nonNil(r.Link.JobRefs), nonNil(r.Link.UploadRefs), nonNil(r.Link.Evidence)
	for i := range r.JobActivity {
		r.JobActivity[i].Evidence = nonNil(r.JobActivity[i].Evidence)
	}
	return r
}

// submitAccessReport checks a submit_access_report call. It accepts the
// report only after link_request has answered and the report passes
// report.ValidateAccess.
func (j *jobRun) submitAccessReport(c model.ToolCall) model.ToolResult {
	if missing := j.missingRequired(); len(missing) > 0 {
		return j.requiredMissing(c.ID, toolSubmitAccessReport, missing)
	}
	var problems []report.Problem
	var sub accessSubmission
	if err := decodeStrict(c.Arguments, &sub); err != nil {
		problems = []report.Problem{{Field: "arguments", Message: "must be one JSON object that matches the submit_access_report schema, with no other fields"}}
	} else {
		r := sub.report()
		if problems = report.ValidateAccess(r, j.accessFacts()); problems == nil {
			j.access = &r
			j.addTrace(TraceEntry{Kind: TraceValidation, Name: toolSubmitAccessReport, Status: "accepted"})
			return model.ToolResult{CallID: c.ID, Content: json.RawMessage(`{"status":"accepted"}`)}
		}
	}
	return j.reject(c.ID, toolSubmitAccessReport, problems)
}

// signInSubmission is the argument object of submit_sign_in_report.
type signInSubmission struct {
	Assessment        report.Assessment        `json:"assessment"`
	Summary           string                   `json:"summary"`
	SessionsStarted   report.SessionsClaim     `json:"sessions_started"`
	FollowedSessions  []report.FollowedSession `json:"followed_sessions"`
	ReviewSession     string                   `json:"review_session"`
	Unknowns          []string                 `json:"unknowns"`
	RecommendedAction report.Action            `json:"recommended_action"`
}

// report returns the submission as a model report, with empty lists in place
// of missing ones so that the JSON never holds null lists.
func (s signInSubmission) report() report.SignInReport {
	r := report.SignInReport{
		Assessment:        s.Assessment,
		Summary:           s.Summary,
		SessionsStarted:   s.SessionsStarted,
		FollowedSessions:  nonNil(s.FollowedSessions),
		ReviewSession:     s.ReviewSession,
		Unknowns:          nonNil(s.Unknowns),
		RecommendedAction: s.RecommendedAction,
		Source:            report.SourceModel,
	}
	r.SessionsStarted.Evidence = nonNil(r.SessionsStarted.Evidence)
	r.RecommendedAction.Evidence = nonNil(r.RecommendedAction.Evidence)
	for i := range r.FollowedSessions {
		r.FollowedSessions[i].Operations = nonNil(r.FollowedSessions[i].Operations)
		r.FollowedSessions[i].Evidence = nonNil(r.FollowedSessions[i].Evidence)
	}
	return r
}

// submitSignInReport checks a submit_sign_in_report call. It accepts the
// report only after sessions_started has answered and the report passes
// report.ValidateSignIn.
func (j *jobRun) submitSignInReport(c model.ToolCall) model.ToolResult {
	if missing := j.missingRequired(); len(missing) > 0 {
		return j.requiredMissing(c.ID, toolSubmitSignInReport, missing)
	}
	var problems []report.Problem
	var sub signInSubmission
	if err := decodeStrict(c.Arguments, &sub); err != nil {
		problems = []report.Problem{{Field: "arguments", Message: "must be one JSON object that matches the submit_sign_in_report schema, with no other fields"}}
	} else {
		r := sub.report()
		if problems = report.ValidateSignIn(r, j.facts()); problems == nil {
			j.signIn = &r
			j.addTrace(TraceEntry{Kind: TraceValidation, Name: toolSubmitSignInReport, Status: "accepted"})
			return model.ToolResult{CallID: c.ID, Content: json.RawMessage(`{"status":"accepted"}`)}
		}
	}
	return j.reject(c.ID, toolSubmitSignInReport, problems)
}

// submitTriage checks a submit_triage call against report.ValidateTriage.
func (j *jobRun) submitTriage(c model.ToolCall) model.ToolResult {
	var problems []report.Problem
	var t report.Triage
	if err := decodeStrict(c.Arguments, &t); err != nil {
		problems = []report.Problem{{Field: "arguments", Message: "must be one JSON object that matches the submit_triage schema, with no other fields"}}
	} else if problems = report.ValidateTriage(t, j.facts()); problems == nil {
		t.Missing, t.Evidence = nonNil(t.Missing), nonNil(t.Evidence)
		j.triage = &t
		j.addTrace(TraceEntry{Kind: TraceValidation, Name: toolSubmitTriage, Status: "accepted"})
		return model.ToolResult{CallID: c.ID, Content: json.RawMessage(`{"status":"accepted"}`)}
	}
	return j.reject(c.ID, toolSubmitTriage, problems)
}

// reject counts a failed submission and returns its problems to the model.
// The problems are the validator's own text and quote no model text.
func (j *jobRun) reject(callID, tool string, problems []report.Problem) model.ToolResult {
	j.failures++
	j.addTrace(TraceEntry{Kind: TraceValidation, Name: tool, Status: "rejected", Detail: problemSummary(problems)})
	content, _ := json.Marshal(struct {
		Error    string           `json:"error"`
		Message  string           `json:"message"`
		Problems []report.Problem `json:"problems"`
	}{"submission_rejected", fmt.Sprintf("Fix every problem and call %s again.", tool), problems})
	return model.ToolResult{CallID: callID, Content: content, IsError: true}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
