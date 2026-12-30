// Package tracing turns each job attempt that reached the investigator into
// OpenTelemetry spans and exports them over OTLP/HTTP. Sprites reach only
// their connectors, so the investigator cannot export spans itself. It
// returns a trace with each result, and the detector exports that trace.
//
// The spans follow the OpenTelemetry GenAI semantic conventions v0.1.0, the
// first release of the open-telemetry/semantic-conventions-genai
// repository. One attempt makes one trace:
//
//   - invoke_agent {role}: the root, a CLIENT span with
//     gen_ai.operation.name invoke_agent, gen_ai.provider.name nightwatch,
//     gen_ai.agent.name expert or guard, nightwatch.case.id and the
//     nightwatch.job.* attributes. It has no gen_ai.request.model, because
//     a job can move to a fallback model. When the attempt failed, the root
//     has status Error and error.type set to one of timeout, canceled,
//     job_running, no_result, investigator_failed, invalid_answer,
//     result_discarded or record_failed. Without an answer the root has
//     no children.
//   - chat {model}: one CLIENT span per model call, with
//     gen_ai.operation.name chat, gen_ai.provider.name from the config,
//     gen_ai.request.model, gen_ai.response.model,
//     gen_ai.response.finish_reasons, gen_ai.usage.input_tokens and
//     gen_ai.usage.output_tokens.
//   - execute_tool {tool}: one INTERNAL span per tool call that reached
//     its tool: the evidence tools, and submit_report and submit_triage,
//     which the investigator checks itself. It carries
//     gen_ai.operation.name execute_tool, gen_ai.tool.name,
//     gen_ai.tool.type function, gen_ai.agent.name, nightwatch.tool.status
//     and nightwatch.evidence.id.
//   - nightwatch.fallback: an event on the root when the job falls back
//     to the rule-based answer, with its kind and reason.
//   - nightwatch.model_retry: an event on the root when the investigator
//     retries a model call that the provider rate-limited or found
//     unavailable. Its time is the end of the wait, so the next chat span
//     covers only the retried call.
//   - nightwatch.model_cut_off: an event on the root when a reply stops
//     at the output limit and the investigator gives the model one more
//     call. The chat span of the cut-off reply has the finish reason
//     max_tokens.
//
// The trace carries no call IDs, so no span has gen_ai.tool.call.id. Job
// totals sit on the root as nightwatch.job.* attributes and not as
// gen_ai.usage.*, so a backend that sums token counts over all spans counts
// each token once.
//
// A failed model call has error.type set to one of rate_limited,
// out_of_credit, refused, timeout, unavailable, invalid_response, rejected,
// invalid_request, canceled or error, and the finish reason error. So has
// a call that ended without a stop reason, but without error.type. A model
// entry names the served model, or the requested one when the provider
// named none, so gen_ai.response.model is set only for a name that differs
// from the request. A failed tool call has error.type set to denied,
// timeout, invalid or error (the evidence service did not answer), or to
// rejected or missing_evidence for a submission that failed its check. A
// tool call whose name or status is not on its list gets _OTHER in its
// place, and an unlisted status counts as an error.
//
// The trace holds one time per step: when the investigator recorded it,
// right after the step ended. It holds no start times. A span therefore
// starts at the time of the entry before it, which the investigator
// recorded before the step began. Tool calls of one turn run at once and
// share the start of the entry before the first of them. Each span covers
// its step but can be longer, and nightwatch.span.timing says upper_bound.
// A step with no earlier entry gets a span of zero length that ends at the
// recorded time, and nightwatch.span.timing says end_only. Child times come
// from the investigator's clock. The root runs from the detector's send to its
// record of the outcome, and it grows to cover every child, as for a stored
// result of an earlier attempt or a clock that runs ahead.
//
// The investigator is less trusted than the detector, so the package copies no
// free text from its trace. Tool names, statuses, finish reasons, error
// kinds and fallback reasons must come from fixed lists. Model names and
// evidence IDs must match the patterns that the investigator applies. Token
// counts are parsed as numbers from the model entry's detail, and the
// requested model from the recipe entry's detail. A span never holds prompt
// text, model output, tool arguments, tool results, evidence values or
// region names.
//
// Export is off unless the tracing section of the detector config names an
// endpoint. Spans then go to a batch span processor with a bounded queue
// that drops spans when it is full, so a slow or failing collector never
// holds up intake, paging or dispatch. The exporter posts OTLP/HTTP JSON
// with a fixed timeout. It follows no redirect, so its headers reach only
// the configured endpoint. A failed export drops its batch and logs one
// warning, without the collector's answer. Shutdown sends what the queue
// holds, within a time limit.
package tracing
