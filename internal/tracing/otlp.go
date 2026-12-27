package tracing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// maxResponseBytes bounds the part of a collector's answer that the
// exporter reads before it closes the connection.
const maxResponseBytes = 64 << 10

// otlpExporter sends spans to a collector as OTLP/HTTP JSON. It follows no
// redirect, so its headers, such as an API key, reach only the configured
// endpoint, over the configured scheme.
type otlpExporter struct {
	client   *http.Client
	endpoint string
	headers  map[string]string
	log      *slog.Logger
	stopped  atomic.Bool
}

func newOTLPExporter(endpoint string, headers map[string]string, transport http.RoundTripper, log *slog.Logger) *otlpExporter {
	return &otlpExporter{
		client: &http.Client{
			Transport: transport,
			Timeout:   exportTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		endpoint: endpoint,
		headers:  headers,
		log:      log,
	}
}

// ExportSpans sends one batch. A failed export logs one warning, drops the
// batch and reports success. The error then never reaches the global
// OpenTelemetry error handler, which writes to stderr.
func (e *otlpExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if len(spans) == 0 || e.stopped.Load() {
		return nil
	}
	if err := e.send(ctx, spans); err != nil {
		e.log.Warn("tracing export failed, spans dropped", "spans", len(spans), "err", err)
	}
	return nil
}

// send posts the batch. Its errors never quote the collector's answer.
func (e *otlpExporter) send(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	body, err := json.Marshal(exportRequest(spans))
	if err != nil {
		return fmt.Errorf("encode the spans: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for name, value := range e.headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fmt.Errorf("the collector answered %d, and the exporter follows no redirect", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("the collector answered %d", resp.StatusCode)
	}
	return nil
}

// Shutdown stops later exports. The batch processor calls it after its
// last export.
func (e *otlpExporter) Shutdown(context.Context) error {
	e.stopped.Store(true)
	e.client.CloseIdleConnections()
	return nil
}

// The OTLP/HTTP JSON encoding of ExportTraceServiceRequest, from
// opentelemetry-proto: lowerCamelCase keys, hex trace and span IDs, enums
// as numbers and 64-bit integers as decimal strings.
type (
	exportTraceRequest struct {
		ResourceSpans []resourceSpans `json:"resourceSpans"`
	}
	resourceSpans struct {
		Resource   resourceJSON `json:"resource"`
		ScopeSpans []scopeSpans `json:"scopeSpans"`
		SchemaURL  string       `json:"schemaUrl,omitempty"`
	}
	resourceJSON struct {
		Attributes []keyValue `json:"attributes,omitempty"`
	}
	scopeSpans struct {
		Scope     scopeJSON  `json:"scope"`
		Spans     []spanJSON `json:"spans"`
		SchemaURL string     `json:"schemaUrl,omitempty"`
	}
	scopeJSON struct {
		Name    string `json:"name,omitempty"`
		Version string `json:"version,omitempty"`
	}
	spanJSON struct {
		TraceID                string      `json:"traceId"`
		SpanID                 string      `json:"spanId"`
		TraceState             string      `json:"traceState,omitempty"`
		ParentSpanID           string      `json:"parentSpanId,omitempty"`
		Name                   string      `json:"name"`
		Kind                   int         `json:"kind"`
		StartTimeUnixNano      string      `json:"startTimeUnixNano"`
		EndTimeUnixNano        string      `json:"endTimeUnixNano"`
		Attributes             []keyValue  `json:"attributes,omitempty"`
		DroppedAttributesCount int         `json:"droppedAttributesCount,omitempty"`
		Events                 []eventJSON `json:"events,omitempty"`
		DroppedEventsCount     int         `json:"droppedEventsCount,omitempty"`
		Links                  []linkJSON  `json:"links,omitempty"`
		DroppedLinksCount      int         `json:"droppedLinksCount,omitempty"`
		Status                 *statusJSON `json:"status,omitempty"`
	}
	eventJSON struct {
		TimeUnixNano           string     `json:"timeUnixNano"`
		Name                   string     `json:"name"`
		Attributes             []keyValue `json:"attributes,omitempty"`
		DroppedAttributesCount int        `json:"droppedAttributesCount,omitempty"`
	}
	linkJSON struct {
		TraceID                string     `json:"traceId"`
		SpanID                 string     `json:"spanId"`
		TraceState             string     `json:"traceState,omitempty"`
		Attributes             []keyValue `json:"attributes,omitempty"`
		DroppedAttributesCount int        `json:"droppedAttributesCount,omitempty"`
	}
	statusJSON struct {
		Message string `json:"message,omitempty"`
		Code    int    `json:"code"`
	}
	keyValue struct {
		Key   string   `json:"key"`
		Value anyValue `json:"value"`
	}
	// anyValue sets exactly one field.
	anyValue struct {
		StringValue *string     `json:"stringValue,omitempty"`
		BoolValue   *bool       `json:"boolValue,omitempty"`
		IntValue    *string     `json:"intValue,omitempty"`
		DoubleValue any         `json:"doubleValue,omitempty"`
		ArrayValue  *arrayValue `json:"arrayValue,omitempty"`
	}
	arrayValue struct {
		Values []anyValue `json:"values"`
	}
)

// The OTLP enum numbers. They differ from the Go SDK's codes constants.
const (
	otlpStatusOK    = 1
	otlpStatusError = 2
)

// exportRequest groups the spans by resource and then by scope.
func exportRequest(spans []sdktrace.ReadOnlySpan) exportTraceRequest {
	type scopeKey struct {
		resource                 int
		name, version, schemaURL string
	}
	var req exportTraceRequest
	resources := map[attribute.Distinct]int{}
	scopes := map[scopeKey]int{}
	for _, s := range spans {
		res := s.Resource()
		ri, ok := resources[res.Equivalent()]
		if !ok {
			ri = len(req.ResourceSpans)
			resources[res.Equivalent()] = ri
			req.ResourceSpans = append(req.ResourceSpans, resourceSpans{
				Resource:  resourceJSON{Attributes: keyValues(res.Attributes())},
				SchemaURL: res.SchemaURL(),
			})
		}
		rs := &req.ResourceSpans[ri]
		sc := s.InstrumentationScope()
		key := scopeKey{ri, sc.Name, sc.Version, sc.SchemaURL}
		si, ok := scopes[key]
		if !ok {
			si = len(rs.ScopeSpans)
			scopes[key] = si
			rs.ScopeSpans = append(rs.ScopeSpans, scopeSpans{
				Scope:     scopeJSON{Name: sc.Name, Version: sc.Version},
				SchemaURL: sc.SchemaURL,
			})
		}
		rs.ScopeSpans[si].Spans = append(rs.ScopeSpans[si].Spans, spanOf(s))
	}
	return req
}

func spanOf(s sdktrace.ReadOnlySpan) spanJSON {
	sc := s.SpanContext()
	out := spanJSON{
		TraceID:                sc.TraceID().String(),
		SpanID:                 sc.SpanID().String(),
		TraceState:             sc.TraceState().String(),
		Name:                   s.Name(),
		Kind:                   kindOf(s.SpanKind()),
		StartTimeUnixNano:      unixNano(s.StartTime()),
		EndTimeUnixNano:        unixNano(s.EndTime()),
		Attributes:             keyValues(s.Attributes()),
		DroppedAttributesCount: s.DroppedAttributes(),
		DroppedEventsCount:     s.DroppedEvents(),
		DroppedLinksCount:      s.DroppedLinks(),
	}
	if p := s.Parent(); p.IsValid() {
		out.ParentSpanID = p.SpanID().String()
	}
	for _, ev := range s.Events() {
		out.Events = append(out.Events, eventJSON{
			TimeUnixNano:           unixNano(ev.Time),
			Name:                   ev.Name,
			Attributes:             keyValues(ev.Attributes),
			DroppedAttributesCount: ev.DroppedAttributeCount,
		})
	}
	for _, l := range s.Links() {
		out.Links = append(out.Links, linkJSON{
			TraceID:                l.SpanContext.TraceID().String(),
			SpanID:                 l.SpanContext.SpanID().String(),
			TraceState:             l.SpanContext.TraceState().String(),
			Attributes:             keyValues(l.Attributes),
			DroppedAttributesCount: l.DroppedAttributeCount,
		})
	}
	switch st := s.Status(); st.Code {
	case codes.Error:
		out.Status = &statusJSON{Code: otlpStatusError, Message: st.Description}
	case codes.Ok:
		out.Status = &statusJSON{Code: otlpStatusOK}
	}
	return out
}

func kindOf(k trace.SpanKind) int {
	switch k {
	case trace.SpanKindInternal:
		return 1
	case trace.SpanKindServer:
		return 2
	case trace.SpanKindClient:
		return 3
	case trace.SpanKindProducer:
		return 4
	case trace.SpanKindConsumer:
		return 5
	}
	return 0
}

func unixNano(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return strconv.FormatInt(t.UnixNano(), 10)
}

func keyValues(kvs []attribute.KeyValue) []keyValue {
	out := make([]keyValue, 0, len(kvs))
	for _, kv := range kvs {
		out = append(out, keyValue{Key: string(kv.Key), Value: anyValueOf(kv.Value)})
	}
	return out
}

func anyValueOf(v attribute.Value) anyValue {
	switch v.Type() {
	case attribute.BOOL:
		b := v.AsBool()
		return anyValue{BoolValue: &b}
	case attribute.INT64:
		return intValue(v.AsInt64())
	case attribute.FLOAT64:
		return anyValue{DoubleValue: double(v.AsFloat64())}
	case attribute.STRING:
		s := v.AsString()
		return anyValue{StringValue: &s}
	case attribute.BOOLSLICE:
		return array(v.AsBoolSlice(), func(b bool) anyValue { return anyValue{BoolValue: &b} })
	case attribute.INT64SLICE:
		return array(v.AsInt64Slice(), intValue)
	case attribute.FLOAT64SLICE:
		return array(v.AsFloat64Slice(), func(f float64) anyValue { return anyValue{DoubleValue: double(f)} })
	case attribute.STRINGSLICE:
		return array(v.AsStringSlice(), func(s string) anyValue { return anyValue{StringValue: &s} })
	}
	s := v.String()
	return anyValue{StringValue: &s}
}

func intValue(i int64) anyValue {
	s := strconv.FormatInt(i, 10)
	return anyValue{IntValue: &s}
}

// double returns f, or the string that the protobuf JSON mapping uses for a
// value that JSON numbers cannot hold.
func double(f float64) any {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return f
}

func array[T any](items []T, conv func(T) anyValue) anyValue {
	values := make([]anyValue, 0, len(items))
	for _, it := range items {
		values = append(values, conv(it))
	}
	return anyValue{ArrayValue: &arrayValue{Values: values}}
}
