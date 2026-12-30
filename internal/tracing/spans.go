package tracing

import (
	"context"
	"regexp"
	"strconv"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// schemaURL marks telemetry that follows release v0.1.0 of the GenAI
// semantic conventions, as that release's README asks.
const schemaURL = "https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev"

// The GenAI semantic convention names that the spans use.
const (
	attrOperationName = "gen_ai.operation.name"
	attrProviderName  = "gen_ai.provider.name"
	attrAgentName     = "gen_ai.agent.name"
	attrRequestModel  = "gen_ai.request.model"
	attrResponseModel = "gen_ai.response.model"
	attrFinishReasons = "gen_ai.response.finish_reasons"
	attrInputTokens   = "gen_ai.usage.input_tokens"
	attrOutputTokens  = "gen_ai.usage.output_tokens"
	attrToolName      = "gen_ai.tool.name"
	attrToolType      = "gen_ai.tool.type"
	attrErrorType     = "error.type"

	opInvokeAgent = "invoke_agent"
	opChat        = "chat"
	opExecuteTool = "execute_tool"

	// agentProvider names Nightwatch as the provider of the investigator
	// agent. The conventions allow a custom value.
	agentProvider = "nightwatch"
	toolType      = "function"
	// otherValue replaces a value that is not on its fixed list.
	otherValue = "_OTHER"
	// finishError is the finish reason of a call that ended without a
	// reason from the provider.
	finishError = "error"
)

// Nightwatch's own attributes and events.
const (
	attrCaseID         = "nightwatch.case.id"
	attrJobID          = "nightwatch.job.id"
	attrAttempt        = "nightwatch.job.attempt"
	attrRecipe         = "nightwatch.job.recipe"
	attrJobStatus      = "nightwatch.job.status"
	attrVerification   = "nightwatch.job.verification"
	attrModelCalls     = "nightwatch.job.model_calls"
	attrToolCalls      = "nightwatch.job.tool_calls"
	attrJobInput       = "nightwatch.job.input_tokens"
	attrJobOutput      = "nightwatch.job.output_tokens"
	attrCostUSD        = "nightwatch.job.cost_usd"
	attrDroppedEntries = "nightwatch.job.dropped_trace_entries"
	attrToolStatus     = "nightwatch.tool.status"
	attrEvidenceID     = "nightwatch.evidence.id"
	attrTiming         = "nightwatch.span.timing"
	attrFallbackKind   = "nightwatch.fallback.kind"
	attrFallbackReason = "nightwatch.fallback.reason"
	eventFallback      = "nightwatch.fallback"
	eventModelRetry    = "nightwatch.model_retry"
	eventModelCutOff   = "nightwatch.model_cut_off"

	timingUpperBound = "upper_bound"
	timingEndOnly    = "end_only"
)

// The reasons an attempt failed. The detector sets one, and it becomes the
// root span's error.type.
const (
	// FailureTimeout means the investigator did not answer in time.
	FailureTimeout = "timeout"
	// FailureCanceled means the detector shut down during the attempt.
	FailureCanceled = "canceled"
	// FailureJobRunning means the investigator still runs the job that an
	// earlier attempt sent.
	FailureJobRunning = "job_running"
	// FailureNoResult means the call failed in another way.
	FailureNoResult = "no_result"
	// FailureInvestigator means the investigator answered status failed.
	FailureInvestigator = "investigator_failed"
	// FailureInvalidAnswer means the answer failed the detector's answer check.
	FailureInvalidAnswer = "invalid_answer"
	// FailureDiscarded means a later claim owned the job, so the detector
	// discarded the result.
	FailureDiscarded = "result_discarded"
	// FailureNotRecorded means the result did not commit.
	FailureNotRecorded = "record_failed"
)

// maxChildSpans bounds the spans of one attempt. A recipe makes at most a
// few dozen calls, so only a broken or hostile trace reaches it.
const maxChildSpans = 128

// rejectedCalls is the name of the trace entry that counts the tool calls
// that never reached a tool.
const rejectedCalls = "rejected_calls"

// modelRetry is the status of the model entry that the investigator writes
// when it retries a failed call, after the wait.
const modelRetry = "retry"

// modelCutOff is the status of the model entry that the investigator writes
// when a reply stops at the output limit and the model gets one more call.
const modelCutOff = "cut_off"

var (
	// modelIDPattern and evidenceIDPattern match the investigator's own
	// checks of the same fields.
	modelIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
	evidenceIDPattern = regexp.MustCompile(`^E[1-9][0-9]{0,8}$`)
	// tokensPattern is the detail of a model entry, as the investigator's
	// traceModel writes it.
	tokensPattern = regexp.MustCompile(`^input_tokens=([0-9]{1,15}) output_tokens=([0-9]{1,15})$`)
	// recipePattern is the detail of a recipe entry, as the investigator's
	// runJob writes it.
	recipePattern = regexp.MustCompile(`^prompt_version=[^ ]+ model=([^ ]+)$`)

	roles       = set(investigator.RoleExpert, investigator.RoleGuard)
	jobStatuses = set(investigator.StatusReported, investigator.StatusNeedsHuman, investigator.StatusFailed)
	failures    = set(FailureTimeout, FailureCanceled, FailureJobRunning, FailureNoResult, FailureInvestigator,
		FailureInvalidAnswer, FailureDiscarded, FailureNotRecorded)

	stopReasons = set(string(model.StopEndTurn), string(model.StopToolUse), string(model.StopMaxTokens),
		string(model.StopRefusal), string(model.StopOther))
	// modelErrors are the investigator's names for a failed model call.
	modelErrors = set("rate_limited", "out_of_credit", "refused", "timeout", "unavailable", "invalid_response",
		"rejected", "invalid_request", "canceled", "error")

	evidenceTools = set(report.ToolIdentityHistory, report.ToolCompareActivity, report.ToolGetDeployment,
		report.ToolMatchJobs, report.ToolSummarizeExposure, report.ToolCheckAdvisory)
	// toolStatuses are the evidence envelope statuses, and error for a call
	// that the evidence service did not answer. The failed ones are in
	// toolErrors.
	toolStatuses = set("ok", "missing", "ambiguous", "denied", "timeout", "invalid", "error")
	toolErrors   = set("denied", "timeout", "invalid", "error")

	submitTools     = set("submit_report", "submit_triage")
	submitStatuses  = set("accepted", "rejected", "missing_evidence")
	submitErrors    = set("rejected", "missing_evidence")
	fallbackKinds   = set("deterministic", "insufficient_evidence")
	fallbackReasons = set("model_not_connected", "model_error", "model_stopped", "budget", "model_call_limit",
		"tool_call_limit", "deadline", "validation_failed")
)

func set(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

// listed returns v when it is on the list, and otherValue otherwise.
func listed(list map[string]bool, v string) string {
	if list[v] {
		return v
	}
	return otherValue
}

// Attempt is one job attempt that reached the investigator.
type Attempt struct {
	CaseID string
	// JobID is the job ID that the investigator sees. It stays the same
	// across attempts.
	JobID   string
	Attempt int
	// Role and Recipe are the ones the detector sent.
	Role   string
	Recipe string
	// Verification is the outcome of the detector's check of the answer. It is
	// empty when the detector did not check the answer.
	Verification string
	// Failure is one of the Failure reasons, or empty when the detector
	// recorded the result.
	Failure string
	// SentAt and EndedAt come from the detector's clock: when it sent the job,
	// and when it recorded the result or gave up on the attempt.
	SentAt  time.Time
	EndedAt time.Time
	// Answered reports that the detector has the investigator's answer. Status,
	// Trace and Usage are the answer's, as received.
	Answered bool
	Status   string
	Trace    []investigator.TraceEntry
	Usage    investigator.Usage
}

// record starts and ends the spans of one attempt.
func record(tracer trace.Tracer, modelProvider string, a Attempt) {
	agent := ""
	if roles[a.Role] {
		agent = a.Role
	}
	p := planner{agent: agent, modelProvider: modelProvider}
	if a.Answered {
		for _, e := range a.Trace {
			p.add(e)
		}
	}

	// The root covers every child, even when the answer is a stored result
	// of an earlier attempt or the investigator's clock runs ahead.
	start, end := a.SentAt, a.EndedAt
	for _, c := range p.children {
		if c.start.Before(start) {
			start = c.start
		}
		if c.end.After(end) {
			end = c.end
		}
	}
	for _, ev := range p.events {
		if ev.at.Before(start) {
			start = ev.at
		}
		if ev.at.After(end) {
			end = ev.at
		}
	}

	attrs := []attribute.KeyValue{
		attribute.String(attrOperationName, opInvokeAgent),
		attribute.String(attrProviderName, agentProvider),
		attribute.String(attrCaseID, a.CaseID),
		attribute.String(attrJobID, a.JobID),
		attribute.Int(attrAttempt, a.Attempt),
		attribute.String(attrRecipe, a.Recipe),
	}
	if agent != "" {
		attrs = append(attrs, attribute.String(attrAgentName, agent))
	}
	if a.Verification != "" {
		attrs = append(attrs, attribute.String(attrVerification, a.Verification))
	}
	if a.Answered {
		attrs = append(attrs,
			attribute.String(attrJobStatus, listed(jobStatuses, a.Status)),
			attribute.Int(attrModelCalls, a.Usage.ModelCalls),
			attribute.Int(attrToolCalls, a.Usage.ToolCalls),
			attribute.Int64(attrJobInput, a.Usage.InputTokens),
			attribute.Int64(attrJobOutput, a.Usage.OutputTokens),
			attribute.Float64(attrCostUSD, a.Usage.CostUSD),
		)
	}
	if p.dropped > 0 {
		attrs = append(attrs, attribute.Int(attrDroppedEntries, p.dropped))
	}
	failure := ""
	if a.Failure != "" {
		failure = listed(failures, a.Failure)
		attrs = append(attrs, attribute.String(attrErrorType, failure))
	}

	ctx, root := tracer.Start(context.Background(), spanName(opInvokeAgent, agent),
		trace.WithSpanKind(trace.SpanKindClient), trace.WithTimestamp(start), trace.WithAttributes(attrs...))
	for _, c := range p.children {
		_, span := tracer.Start(ctx, c.name, trace.WithSpanKind(c.kind), trace.WithTimestamp(c.start), trace.WithAttributes(c.attrs...))
		if c.errType != "" {
			span.SetStatus(codes.Error, c.errType)
		}
		span.End(trace.WithTimestamp(c.end))
	}
	for _, ev := range p.events {
		root.AddEvent(ev.name, trace.WithTimestamp(ev.at), trace.WithAttributes(ev.attrs...))
	}
	if failure != "" {
		root.SetStatus(codes.Error, failure)
	}
	root.End(trace.WithTimestamp(end))
}

func spanName(operation, target string) string {
	if target == "" {
		return operation
	}
	return operation + " " + target
}

// childSpan is one planned child span. errType is empty for a call that
// succeeded.
type childSpan struct {
	name       string
	kind       trace.SpanKind
	start, end time.Time
	attrs      []attribute.KeyValue
	errType    string
}

type rootEvent struct {
	name  string
	at    time.Time
	attrs []attribute.KeyValue
}

// planner walks a trace in order and plans the child spans and events.
type planner struct {
	agent         string
	modelProvider string

	requestModel string
	// lastAt is the time of the previous entry.
	lastAt time.Time
	// runStart is the start of the current run of evidence tool entries,
	// which come from calls that ran at once.
	runStart time.Time
	inRun    bool
	children []childSpan
	events   []rootEvent
	dropped  int
}

func (p *planner) add(e investigator.TraceEntry) {
	if e.At.IsZero() {
		p.dropped++
		return
	}
	evidenceCall := e.Kind == investigator.TraceTool && e.Name != rejectedCalls
	if evidenceCall && !p.inRun {
		p.runStart = p.lastAt
	}
	p.inRun = evidenceCall

	switch {
	case e.Kind == investigator.TraceRecipe && p.requestModel == "":
		p.requestModel = recipeModel(e.Detail)
	case e.Kind == investigator.TraceModel && e.Status == modelRetry:
		p.events = append(p.events, rootEvent{name: eventModelRetry, at: e.At})
	case e.Kind == investigator.TraceModel && e.Status == modelCutOff:
		p.events = append(p.events, rootEvent{name: eventModelCutOff, at: e.At})
	case e.Kind == investigator.TraceModel:
		p.child(p.lastAt, e.At, p.modelSpan(e))
	case evidenceCall:
		p.child(p.runStart, e.At, p.evidenceSpan(e))
	case e.Kind == investigator.TraceValidation:
		p.child(p.lastAt, e.At, p.submissionSpan(e))
	case e.Kind == investigator.TraceFallback:
		p.events = append(p.events, rootEvent{name: eventFallback, at: e.At, attrs: []attribute.KeyValue{
			attribute.String(attrFallbackKind, listed(fallbackKinds, e.Name)),
			attribute.String(attrFallbackReason, listed(fallbackReasons, e.Status)),
		}})
	}
	p.lastAt = e.At
}

// child plans one child span from start to end.
func (p *planner) child(start, end time.Time, c childSpan) {
	if len(p.children) >= maxChildSpans {
		p.dropped++
		return
	}
	timing := timingUpperBound
	if start.IsZero() || start.After(end) {
		start, timing = end, timingEndOnly
	}
	c.start, c.end = start, end
	c.attrs = append(c.attrs, attribute.String(attrTiming, timing))
	if c.errType != "" {
		c.attrs = append(c.attrs, attribute.String(attrErrorType, c.errType))
	}
	p.children = append(p.children, c)
}

func (p *planner) modelSpan(e investigator.TraceEntry) childSpan {
	attrs := []attribute.KeyValue{
		attribute.String(attrOperationName, opChat),
		attribute.String(attrProviderName, p.modelProvider),
	}
	if p.requestModel != "" {
		attrs = append(attrs, attribute.String(attrRequestModel, p.requestModel))
	}
	if in, out, ok := modelTokens(e.Detail); ok {
		attrs = append(attrs, attribute.Int64(attrInputTokens, in), attribute.Int64(attrOutputTokens, out))
	}
	var errType string
	switch {
	case stopReasons[e.Status]:
		attrs = append(attrs, attribute.StringSlice(attrFinishReasons, []string{e.Status}))
		// The entry names the model that the provider reported, or the
		// requested model when the provider named none. Only a name that
		// differs from the request must come from the provider.
		if e.Name != p.requestModel && modelIDPattern.MatchString(e.Name) {
			attrs = append(attrs, attribute.String(attrResponseModel, e.Name))
		}
	case modelErrors[e.Status]:
		errType = e.Status
		attrs = append(attrs, attribute.StringSlice(attrFinishReasons, []string{finishError}))
	default:
		// The call ended without a stop reason.
		attrs = append(attrs, attribute.StringSlice(attrFinishReasons, []string{finishError}))
	}
	return childSpan{name: spanName(opChat, p.requestModel), kind: trace.SpanKindClient, attrs: attrs, errType: errType}
}

func (p *planner) evidenceSpan(e investigator.TraceEntry) childSpan {
	tool, status := listed(evidenceTools, e.Name), listed(toolStatuses, e.Status)
	attrs := p.toolAttrs(tool, status)
	if evidenceIDPattern.MatchString(e.EvidenceID) {
		attrs = append(attrs, attribute.String(attrEvidenceID, e.EvidenceID))
	}
	var errType string
	if toolErrors[status] || status == otherValue {
		errType = status
	}
	return childSpan{name: spanName(opExecuteTool, tool), kind: trace.SpanKindInternal, attrs: attrs, errType: errType}
}

func (p *planner) submissionSpan(e investigator.TraceEntry) childSpan {
	tool, status := listed(submitTools, e.Name), listed(submitStatuses, e.Status)
	var errType string
	if submitErrors[status] || status == otherValue {
		errType = status
	}
	return childSpan{name: spanName(opExecuteTool, tool), kind: trace.SpanKindInternal, attrs: p.toolAttrs(tool, status), errType: errType}
}

func (p *planner) toolAttrs(tool, status string) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String(attrOperationName, opExecuteTool),
		attribute.String(attrToolName, tool),
		attribute.String(attrToolType, toolType),
		attribute.String(attrToolStatus, status),
	}
	if p.agent != "" {
		attrs = append(attrs, attribute.String(attrAgentName, p.agent))
	}
	return attrs
}

// modelTokens reads the token counts from a model entry's detail.
func modelTokens(detail string) (in, out int64, ok bool) {
	m := tokensPattern.FindStringSubmatch(detail)
	if m == nil {
		return 0, 0, false
	}
	in, errIn := strconv.ParseInt(m[1], 10, 64)
	out, errOut := strconv.ParseInt(m[2], 10, 64)
	return in, out, errIn == nil && errOut == nil
}

// recipeModel reads the requested model from the recipe entry's detail.
// It returns "" for model=none and for an ID that fails the pattern.
func recipeModel(detail string) string {
	m := recipePattern.FindStringSubmatch(detail)
	if m == nil || m[1] == "none" || !modelIDPattern.MatchString(m[1]) {
		return ""
	}
	return m[1]
}
