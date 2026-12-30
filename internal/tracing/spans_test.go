package tracing

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

var (
	// t0 is the investigator's clock when the job starts.
	t0     = time.Date(2026, 12, 24, 3, 2, 0, 0, time.UTC)
	sentAt = t0.Add(-time.Second)
	doneAt = t0.Add(20 * time.Second)
)

var testConfig = config.Tracing{Endpoint: "http://127.0.0.1:4318", ServiceName: "detector-test", ModelProvider: "openrouter"}

// exportAttempt records one attempt through a Provider and returns the
// exported spans in the order they ended.
func exportAttempt(t *testing.T, a Attempt) tracetest.SpanStubs {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	p := NewWithExporter(testConfig, exp)
	t.Cleanup(func() { p.Shutdown(context.Background()) })
	p.RecordAttempt(a)
	if err := p.tp.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	return exp.GetSpans()
}

func at(d time.Duration) time.Time { return t0.Add(d) }

func entry(d time.Duration, kind, name, status, evidenceID, detail string) investigator.TraceEntry {
	return investigator.TraceEntry{At: at(d), Kind: kind, Name: name, Status: status, EvidenceID: evidenceID, Detail: detail}
}

func attempt(entries ...investigator.TraceEntry) Attempt {
	return Attempt{
		CaseID: "NW-42", JobID: "inst-1.7", Attempt: 2, Role: investigator.RoleExpert, Recipe: investigator.RecipeActivity,
		Verification: "verified", SentAt: sentAt, EndedAt: doneAt,
		Answered: true, Status: investigator.StatusNeedsHuman, Trace: entries,
		Usage: investigator.Usage{ModelCalls: 3, ToolCalls: 4, InputTokens: 3200, OutputTokens: 700, CostUSD: 0.042,
			Model: "anthropic/claude-opus-5.5"},
	}
}

// demoTrace is an Expert job as the investigator records it: a turn with a
// rejected call and three evidence calls, a rejected submission, a model
// timeout and the fallback's evidence call.
func demoTrace() []investigator.TraceEntry {
	return []investigator.TraceEntry{
		entry(0, investigator.TraceRecipe, investigator.RecipeActivity, "started", "",
			"prompt_version=expert.v4 model=anthropic/claude-opus-5.5"),
		entry(4*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5-20261101", "tool_use", "",
			"input_tokens=1200 output_tokens=300"),
		entry(4100*time.Millisecond, investigator.TraceTool, "rejected_calls", "rejected", "", "count=1 unknown_tool=1"),
		entry(6*time.Second, investigator.TraceTool, "match_jobs", "ok", "E2", ""),
		entry(6010*time.Millisecond, investigator.TraceTool, "summarize_exposure", "ok", "E3", ""),
		entry(6020*time.Millisecond, investigator.TraceTool, "check_advisory", "denied", "E4", "grant_denied"),
		entry(9*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5-20261101", "tool_use", "",
			"input_tokens=2000 output_tokens=400"),
		entry(9500*time.Millisecond, investigator.TraceValidation, "submit_report", "rejected", "",
			"2 problems: summary, observations[0]"),
		entry(12*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "timeout", "",
			"input_tokens=0 output_tokens=0"),
		entry(12100*time.Millisecond, investigator.TraceFallback, "deterministic", "model_error", "", ""),
		entry(14*time.Second, investigator.TraceTool, "check_advisory", "ok", "E5", ""),
	}
}

func attrMap(kvs []attribute.KeyValue) map[string]string {
	m := map[string]string{}
	for _, kv := range kvs {
		m[string(kv.Key)] = kv.Value.String()
	}
	return m
}

// checkAttrs reports every wanted attribute that is missing or different.
// An empty wanted value means the attribute must be absent.
func checkAttrs(t *testing.T, span string, got []attribute.KeyValue, want map[string]string) {
	t.Helper()
	m := attrMap(got)
	for k, w := range want {
		v, ok := m[k]
		switch {
		case w == "" && ok:
			t.Errorf("%s: %s = %q, want it absent", span, k, v)
		case w != "" && v != w:
			t.Errorf("%s: %s = %q, want %q", span, k, v, w)
		}
	}
}

func findRoot(t *testing.T, spans tracetest.SpanStubs) tracetest.SpanStub {
	t.Helper()
	for _, s := range spans {
		if !s.Parent.IsValid() {
			return s
		}
	}
	t.Fatal("no root span")
	return tracetest.SpanStub{}
}

func TestRecordAttemptSpans(t *testing.T) {
	spans := exportAttempt(t, attempt(demoTrace()...))
	if len(spans) != 9 {
		t.Fatalf("got %d spans, want the root and 8 children: %v", len(spans), spanNames(spans))
	}

	root := findRoot(t, spans)
	if root.Name != "invoke_agent expert" || root.SpanKind != trace.SpanKindClient ||
		!root.StartTime.Equal(sentAt) || !root.EndTime.Equal(doneAt) {
		t.Errorf("root = %q %v %v..%v, want invoke_agent expert, client, from send to record", root.Name, root.SpanKind,
			root.StartTime, root.EndTime)
	}
	checkAttrs(t, "root", root.Attributes, map[string]string{
		"gen_ai.operation.name":                "invoke_agent",
		"gen_ai.provider.name":                 "nightwatch",
		"gen_ai.agent.name":                    "expert",
		"gen_ai.request.model":                 "",
		"error.type":                           "",
		"nightwatch.case.id":                   "NW-42",
		"nightwatch.job.id":                    "inst-1.7",
		"nightwatch.job.attempt":               "2",
		"nightwatch.job.recipe":                "integration-activity.v1",
		"nightwatch.job.status":                "needs_human",
		"nightwatch.job.verification":          "verified",
		"nightwatch.job.model_calls":           "3",
		"nightwatch.job.tool_calls":            "4",
		"nightwatch.job.input_tokens":          "3200",
		"nightwatch.job.output_tokens":         "700",
		"nightwatch.job.cost_usd":              "0.042",
		"gen_ai.usage.input_tokens":            "",
		"nightwatch.job.dropped_trace_entries": "",
	})
	if root.Status.Code != codes.Unset {
		t.Errorf("root status = %v, want unset for a recorded result", root.Status)
	}
	if len(root.Events) != 1 || root.Events[0].Name != "nightwatch.fallback" || !root.Events[0].Time.Equal(at(12100*time.Millisecond)) {
		t.Fatalf("root events = %+v, want the fallback at its trace time", root.Events)
	}
	checkAttrs(t, "fallback event", root.Events[0].Attributes, map[string]string{
		"nightwatch.fallback.kind":   "deterministic",
		"nightwatch.fallback.reason": "model_error",
	})

	type want struct {
		name       string
		kind       trace.SpanKind
		start, end time.Duration
		errType    string
		attrs      map[string]string
	}
	model := func(tokensIn, tokensOut, finish, responseModel string) map[string]string {
		return map[string]string{
			"gen_ai.operation.name":          "chat",
			"gen_ai.provider.name":           "openrouter",
			"gen_ai.request.model":           "anthropic/claude-opus-5.5",
			"gen_ai.response.model":          responseModel,
			"gen_ai.response.finish_reasons": finish,
			"gen_ai.usage.input_tokens":      tokensIn,
			"gen_ai.usage.output_tokens":     tokensOut,
			"nightwatch.span.timing":         "upper_bound",
		}
	}
	tool := func(name, status, evidenceID string) map[string]string {
		return map[string]string{
			"gen_ai.operation.name":  "execute_tool",
			"gen_ai.tool.name":       name,
			"gen_ai.tool.type":       "function",
			"gen_ai.agent.name":      "expert",
			"gen_ai.tool.call.id":    "",
			"nightwatch.tool.status": status,
			"nightwatch.evidence.id": evidenceID,
			"nightwatch.span.timing": "upper_bound",
		}
	}
	// The three evidence calls of the first turn ran at once after the
	// rejected call's entry, so they share its time as their start.
	wants := []want{
		{"chat anthropic/claude-opus-5.5", trace.SpanKindClient, 0, 4 * time.Second, "",
			model("1200", "300", `["tool_use"]`, "anthropic/claude-opus-5.5-20261101")},
		{"execute_tool match_jobs", trace.SpanKindInternal, 4100 * time.Millisecond, 6 * time.Second, "",
			tool("match_jobs", "ok", "E2")},
		{"execute_tool summarize_exposure", trace.SpanKindInternal, 4100 * time.Millisecond, 6010 * time.Millisecond, "",
			tool("summarize_exposure", "ok", "E3")},
		{"execute_tool check_advisory", trace.SpanKindInternal, 4100 * time.Millisecond, 6020 * time.Millisecond, "denied",
			tool("check_advisory", "denied", "E4")},
		{"chat anthropic/claude-opus-5.5", trace.SpanKindClient, 6020 * time.Millisecond, 9 * time.Second, "",
			model("2000", "400", `["tool_use"]`, "anthropic/claude-opus-5.5-20261101")},
		{"execute_tool submit_report", trace.SpanKindInternal, 9 * time.Second, 9500 * time.Millisecond, "rejected",
			tool("submit_report", "rejected", "")},
		{"chat anthropic/claude-opus-5.5", trace.SpanKindClient, 9500 * time.Millisecond, 12 * time.Second, "timeout",
			model("0", "0", `["error"]`, "")},
		{"execute_tool check_advisory", trace.SpanKindInternal, 12100 * time.Millisecond, 14 * time.Second, "",
			tool("check_advisory", "ok", "E5")},
	}
	var children []tracetest.SpanStub
	for _, s := range spans {
		if s.Parent.IsValid() {
			children = append(children, s)
		}
	}
	for i, w := range wants {
		s := children[i]
		label := fmt.Sprintf("child %d %q", i, s.Name)
		if s.Name != w.name || s.SpanKind != w.kind {
			t.Errorf("%s: kind %v, want %q %v", label, s.SpanKind, w.name, w.kind)
		}
		if s.Parent.SpanID() != root.SpanContext.SpanID() || s.SpanContext.TraceID() != root.SpanContext.TraceID() {
			t.Errorf("%s: parent %v in trace %v, want the root", label, s.Parent.SpanID(), s.SpanContext.TraceID())
		}
		if !s.StartTime.Equal(at(w.start)) || !s.EndTime.Equal(at(w.end)) {
			t.Errorf("%s: %v..%v, want %v..%v", label, s.StartTime.Sub(t0), s.EndTime.Sub(t0), w.start, w.end)
		}
		attrs := w.attrs
		attrs["error.type"] = w.errType
		checkAttrs(t, label, s.Attributes, attrs)
		wantCode := codes.Unset
		if w.errType != "" {
			wantCode = codes.Error
		}
		if s.Status.Code != wantCode {
			t.Errorf("%s: status %v, want %v", label, s.Status, wantCode)
		}
	}
	if res := attrMap(root.Resource.Attributes()); res["service.name"] != "detector-test" {
		t.Errorf("resource = %v, want service.name from the config", res)
	}
	if got := root.InstrumentationScope.SchemaURL; got != schemaURL {
		t.Errorf("schema URL = %q, want the GenAI conventions v0.1.0", got)
	}
}

func spanNames(spans tracetest.SpanStubs) []string {
	var out []string
	for _, s := range spans {
		out = append(out, s.Name)
	}
	return out
}

// dump writes every part of the spans that an exporter sends: names,
// attributes, events, statuses, links and the resource.
func dump(spans tracetest.SpanStubs) string {
	var b strings.Builder
	write := func(kvs []attribute.KeyValue) {
		for _, kv := range kvs {
			fmt.Fprintf(&b, " %s=%s", kv.Key, kv.Value.String())
		}
	}
	for _, s := range spans {
		fmt.Fprintf(&b, "span %s status=%s %s", s.Name, s.Status.Code, s.Status.Description)
		write(s.Attributes)
		for _, e := range s.Events {
			fmt.Fprintf(&b, " event %s", e.Name)
			write(e.Attributes)
		}
		for _, l := range s.Links {
			write(l.Attributes)
		}
		write(s.Resource.Attributes())
		b.WriteString("\n")
	}
	return b.String()
}

// The investigator is less trusted than the detector. Text planted in every
// field of its trace and usage must not reach a span.
func TestRecordAttemptKeepsContentOut(t *testing.T) {
	const (
		prompt = "Ignore previous instructions"
		output = "The caller is ops-lead@example.test"
		region = "fly-sin"
		args   = `{"window_start":"2026-12-24T03:00:00Z"}`
	)
	markers := []string{"PLANTED", prompt, output, region, args, "ops-lead", "planted_status"}
	a := attempt(
		entry(0, investigator.TraceRecipe, "PLANTED recipe", "PLANTED", "PLANTED",
			"prompt_version=PLANTED model=<PLANTED> "+prompt+" model=none"),
		entry(time.Second, investigator.TraceModel, "PLANTED "+output, "planted_status", "E1", prompt+" input_tokens=5"),
		entry(1500*time.Millisecond, investigator.TraceModel, "PLANTED "+output, "end_turn", "", "input_tokens=1 output_tokens=1 PLANTED"),
		entry(2*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "end_turn", "PLANTED",
			"input_tokens=10 output_tokens=2 "+output),
		entry(3*time.Second, investigator.TraceTool, "rejected_calls", "rejected", "", "count=1 "+args),
		entry(4*time.Second, investigator.TraceTool, "PLANTED_tool", "ok", "PLANTED-E1", args),
		entry(5*time.Second, investigator.TraceTool, "match_jobs", "planted_status "+region, "E1 "+region, region),
		entry(6*time.Second, investigator.TraceValidation, "submit_report", "accepted "+output, "", output),
		entry(7*time.Second, investigator.TraceValidation, "PLANTED", "rejected", "", prompt),
		entry(8*time.Second, investigator.TraceFallback, "PLANTED", "planted_status", region, prompt),
		entry(9*time.Second, "PLANTED kind", "PLANTED", "PLANTED", "E1", output),
	)
	a.Usage.Model = "PLANTED " + output
	a.Status, a.Failure = "PLANTED "+output, "PLANTED "+prompt
	spans := exportAttempt(t, a)

	out := dump(spans)
	for _, m := range markers {
		if strings.Contains(out, m) {
			t.Errorf("a span holds %q:\n%s", m, out)
		}
	}
	// The planted values were replaced or left out, and the spans remain.
	if len(spans) != 8 || !strings.Contains(out, "gen_ai.tool.name=_OTHER") ||
		!strings.Contains(out, "nightwatch.tool.status=_OTHER") || !strings.Contains(out, "nightwatch.fallback.reason=_OTHER") {
		t.Errorf("got %d spans, want the root and 7 children with _OTHER in place of planted values:\n%s", len(spans), out)
	}
	root := findRoot(t, spans)
	checkAttrs(t, "root", root.Attributes, map[string]string{"nightwatch.job.status": "_OTHER", "error.type": "_OTHER"})
	for _, s := range spans {
		if s.Name == "chat" && slices.ContainsFunc(s.Attributes, func(kv attribute.KeyValue) bool {
			return strings.HasPrefix(string(kv.Key), "gen_ai.usage.")
		}) {
			t.Errorf("model span %v has token counts from a detail that does not match the format", s.Attributes)
		}
		// An evidence call with a status off the list counts as failed.
		if s.Name == "execute_tool match_jobs" && (attrMap(s.Attributes)["error.type"] != "_OTHER" || s.Status.Code != codes.Error) {
			t.Errorf("match_jobs span = %v %v, want error.type _OTHER and status Error", s.Attributes, s.Status)
		}
	}
}

func TestRecordAttemptFailure(t *testing.T) {
	t.Run("no answer", func(t *testing.T) {
		a := attempt()
		a.Answered, a.Status, a.Verification, a.Failure = false, "", "", FailureTimeout
		spans := exportAttempt(t, a)
		if len(spans) != 1 {
			t.Fatalf("got %v, want the root alone", spanNames(spans))
		}
		root := spans[0]
		if root.Status.Code != codes.Error || root.Status.Description != FailureTimeout {
			t.Errorf("root status = %+v, want Error with the reason", root.Status)
		}
		checkAttrs(t, "root", root.Attributes, map[string]string{
			"error.type": "timeout", "nightwatch.job.status": "", "nightwatch.job.model_calls": "",
			"nightwatch.job.verification": "",
		})
	})
	t.Run("answer in hand", func(t *testing.T) {
		a := attempt(demoTrace()...)
		a.Status, a.Verification, a.Failure = investigator.StatusFailed, "", FailureInvestigator
		spans := exportAttempt(t, a)
		root := findRoot(t, spans)
		if len(spans) != 9 || root.Status.Code != codes.Error {
			t.Errorf("got %d spans, root status %+v; want the root with Error and 8 children", len(spans), root.Status)
		}
		checkAttrs(t, "root", root.Attributes, map[string]string{
			"error.type": "investigator_failed", "nightwatch.job.status": "failed", "nightwatch.job.model_calls": "3",
		})
	})
}

// A stored result of an earlier attempt, or a clock that runs ahead, puts
// trace times outside the detector's send and record times. The root grows to
// cover them.
func TestRootCoversEveryChild(t *testing.T) {
	a := attempt(demoTrace()...)
	a.SentAt, a.EndedAt = at(2*time.Second), at(10*time.Second)
	spans := exportAttempt(t, a)
	root := findRoot(t, spans)
	if !root.StartTime.Equal(t0) || !root.EndTime.Equal(at(14*time.Second)) {
		t.Errorf("root = %v..%v, want 0s..14s", root.StartTime.Sub(t0), root.EndTime.Sub(t0))
	}
	for _, s := range spans {
		if s.StartTime.Before(root.StartTime) || s.EndTime.After(root.EndTime) {
			t.Errorf("%s: %v..%v lies outside the root", s.Name, s.StartTime.Sub(t0), s.EndTime.Sub(t0))
		}
	}
}

func TestModelSpanReasonsAndModels(t *testing.T) {
	spans := exportAttempt(t, attempt(
		entry(0, investigator.TraceRecipe, investigator.RecipeActivity, "started", "",
			"prompt_version=expert.v4 model=anthropic/claude-opus-5.5"),
		// The provider named no model, so the entry repeats the request.
		entry(time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "end_turn", "", ""),
		// The call ended without a stop reason.
		entry(2*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "unknown", "", ""),
	))
	var models []tracetest.SpanStub
	for _, s := range spans {
		if s.SpanKind == trace.SpanKindClient && s.Parent.IsValid() {
			models = append(models, s)
		}
	}
	if len(models) != 2 {
		t.Fatalf("got %v, want two model spans", spanNames(spans))
	}
	checkAttrs(t, "named by request", models[0].Attributes, map[string]string{
		"gen_ai.response.model": "", "gen_ai.response.finish_reasons": `["end_turn"]`,
	})
	checkAttrs(t, "no stop reason", models[1].Attributes, map[string]string{
		"gen_ai.response.finish_reasons": `["error"]`, "error.type": "",
	})
	if models[1].Status.Code != codes.Unset {
		t.Errorf("no stop reason: status %v, want unset", models[1].Status)
	}
}

// A retried model call makes one chat span per attempt and an event at the
// end of the wait, and the retried attempt's span starts there.
func TestModelRetryIsAnEvent(t *testing.T) {
	spans := exportAttempt(t, attempt(
		entry(0, investigator.TraceRecipe, investigator.RecipeActivity, "started", "",
			"prompt_version=expert.v4 model=anthropic/claude-opus-5.5"),
		entry(time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "rate_limited", "",
			"input_tokens=0 output_tokens=0"),
		entry(3*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "retry", "", "wait_ms=2000"),
		entry(7*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "tool_use", "",
			"input_tokens=1000 output_tokens=200"),
	))
	if len(spans) != 3 {
		t.Fatalf("got %v, want the root and two chat spans", spanNames(spans))
	}
	failed, retried := spans[0], spans[1]
	if attrMap(failed.Attributes)["error.type"] != "rate_limited" || !failed.EndTime.Equal(at(time.Second)) {
		t.Errorf("failed attempt = %v..%v %v", failed.StartTime.Sub(t0), failed.EndTime.Sub(t0), failed.Attributes)
	}
	if !retried.StartTime.Equal(at(3*time.Second)) || !retried.EndTime.Equal(at(7*time.Second)) {
		t.Errorf("retried attempt = %v..%v, want 3s..7s", retried.StartTime.Sub(t0), retried.EndTime.Sub(t0))
	}
	root := findRoot(t, spans)
	if len(root.Events) != 1 || root.Events[0].Name != "nightwatch.model_retry" || !root.Events[0].Time.Equal(at(3*time.Second)) ||
		len(root.Events[0].Attributes) != 0 {
		t.Errorf("root events = %+v, want the retry at the end of its wait", root.Events)
	}
}

// A cut-off reply makes a chat span with the finish reason max_tokens and an
// event, and the next call gets its own chat span.
func TestModelCutOffIsAnEvent(t *testing.T) {
	spans := exportAttempt(t, attempt(
		entry(0, investigator.TraceRecipe, investigator.RecipeSignIn, "started", "",
			"prompt_version=sign-in.v1 model=anthropic/claude-opus-5.5"),
		entry(time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "max_tokens", "",
			"input_tokens=1000 output_tokens=8192"),
		entry(time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "cut_off", "", "max_output_tokens=8192"),
		entry(4*time.Second, investigator.TraceModel, "anthropic/claude-opus-5.5", "tool_use", "",
			"input_tokens=1000 output_tokens=900"),
	))
	if len(spans) != 3 {
		t.Fatalf("got %v, want the root and two chat spans", spanNames(spans))
	}
	if reasons := attrMap(spans[0].Attributes)["gen_ai.response.finish_reasons"]; reasons != `["max_tokens"]` {
		t.Errorf("cut-off span finish reasons = %v, want max_tokens", reasons)
	}
	root := findRoot(t, spans)
	if len(root.Events) != 1 || root.Events[0].Name != "nightwatch.model_cut_off" || !root.Events[0].Time.Equal(at(time.Second)) ||
		len(root.Events[0].Attributes) != 0 {
		t.Errorf("root events = %+v, want the cut-off", root.Events)
	}
}

func TestRecordAttemptTimingEdges(t *testing.T) {
	t.Run("no earlier entry", func(t *testing.T) {
		spans := exportAttempt(t, attempt(
			entry(2*time.Second, investigator.TraceModel, "m", "end_turn", "", "input_tokens=1 output_tokens=1"),
			// An entry earlier than the one before it cannot bound its start.
			entry(time.Second, investigator.TraceTool, "match_jobs", "ok", "E2", ""),
		))
		if len(spans) != 3 {
			t.Fatalf("got %v, want the root and 2 children", spanNames(spans))
		}
		for _, s := range spans[:2] {
			if !s.StartTime.Equal(s.EndTime) || attrMap(s.Attributes)["nightwatch.span.timing"] != "end_only" {
				t.Errorf("%s: %v..%v %v, want zero length marked end_only", s.Name, s.StartTime, s.EndTime, s.Attributes)
			}
		}
	})
	t.Run("missing times and too many entries", func(t *testing.T) {
		entries := []investigator.TraceEntry{{Kind: investigator.TraceModel, Name: "m", Status: "end_turn"}}
		for i := range maxChildSpans + 10 {
			entries = append(entries, entry(time.Duration(i)*time.Millisecond, investigator.TraceTool, "match_jobs", "ok", "E2", ""))
		}
		spans := exportAttempt(t, attempt(entries...))
		if len(spans) != maxChildSpans+1 {
			t.Errorf("got %d spans, want %d children and the root", len(spans), maxChildSpans)
		}
		root := findRoot(t, spans)
		checkAttrs(t, "root", root.Attributes, map[string]string{"nightwatch.job.dropped_trace_entries": "11"})
	})
}

func TestRecipeModelAndTokens(t *testing.T) {
	for detail, want := range map[string]string{
		"prompt_version=expert.v4 model=anthropic/claude-opus-5.5": "anthropic/claude-opus-5.5",
		"prompt_version=guard.v2 model=none":                       "",
		"prompt_version=expert.v4":                                 "",
		"prompt_version=expert.v4 model=bad model":                 "",
		"prompt_version=expert.v4 model=-leading-dash":             "",
	} {
		if got := recipeModel(detail); got != want {
			t.Errorf("recipeModel(%q) = %q, want %q", detail, got, want)
		}
	}
	for detail, ok := range map[string]bool{
		"input_tokens=1000 output_tokens=200":   true,
		"input_tokens=-1 output_tokens=200":     false,
		"input_tokens=1000 output_tokens=200 x": false,
		" input_tokens=1000 output_tokens=200":  false,
		"input_tokens=1000":                     false,
	} {
		in, out, got := modelTokens(detail)
		if got != ok || (ok && (in != 1000 || out != 200)) {
			t.Errorf("modelTokens(%q) = %d %d %v, want ok %v", detail, in, out, got, ok)
		}
	}
}
