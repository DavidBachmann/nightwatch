package tracing

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
)

// collector is an OTLP/HTTP receiver that keeps every request.
type collector struct {
	srv    *httptest.Server
	status int
	// answer is the body of every response.
	answer string

	mu      sync.Mutex
	paths   []string
	headers []http.Header
	bodies  [][]byte
}

func newCollector(t *testing.T, status int, tlsServer bool) *collector {
	c := &collector{status: status}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.paths = append(c.paths, r.URL.Path)
		c.headers = append(c.headers, r.Header.Clone())
		c.bodies = append(c.bodies, body)
		status, answer := c.status, c.answer
		c.mu.Unlock()
		if status >= 300 && status < 400 {
			http.Redirect(w, r, answer, status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})
	if tlsServer {
		c.srv = httptest.NewTLSServer(h)
	} else {
		c.srv = httptest.NewServer(h)
	}
	t.Cleanup(c.srv.Close)
	return c
}

func (c *collector) requests() ([]string, []http.Header, [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.paths), slices.Clone(c.headers), slices.Clone(c.bodies)
}

// otlpKeys are the JSON keys of ExportTraceServiceRequest and the messages
// it holds, in the lowerCamelCase that the OTLP JSON encoding requires.
var otlpKeys = map[string]bool{
	"resourceSpans": true, "resource": true, "attributes": true, "droppedAttributesCount": true, "scopeSpans": true,
	"scope": true, "name": true, "version": true, "spans": true, "schemaUrl": true, "traceId": true, "spanId": true,
	"traceState": true, "parentSpanId": true, "flags": true, "kind": true, "startTimeUnixNano": true,
	"endTimeUnixNano": true, "events": true, "timeUnixNano": true, "droppedEventsCount": true, "links": true,
	"droppedLinksCount": true, "status": true, "message": true, "code": true, "key": true, "value": true,
	"stringValue": true, "boolValue": true, "intValue": true, "doubleValue": true, "arrayValue": true, "values": true,
	"kvlistValue": true, "bytesValue": true,
}

// checkKeys reports every object key in v that the OTLP messages lack.
func checkKeys(t *testing.T, v any) {
	t.Helper()
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if !otlpKeys[k] {
				t.Errorf("JSON key %q is not an OTLP field name", k)
			}
			checkKeys(t, child)
		}
	case []any:
		for _, child := range v {
			checkKeys(t, child)
		}
	}
}

// wire mirrors the OTLP JSON. Numbers that OTLP encodes as strings and
// enums that it encodes as numbers stay raw, so the test sees their form.
type (
	wireRequest struct {
		ResourceSpans []struct {
			Resource struct {
				Attributes []wireKV `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Scope struct {
					Name string `json:"name"`
				} `json:"scope"`
				SchemaURL string     `json:"schemaUrl"`
				Spans     []wireSpan `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	wireSpan struct {
		TraceID           string          `json:"traceId"`
		SpanID            string          `json:"spanId"`
		ParentSpanID      string          `json:"parentSpanId"`
		Name              string          `json:"name"`
		Kind              json.RawMessage `json:"kind"`
		StartTimeUnixNano json.RawMessage `json:"startTimeUnixNano"`
		EndTimeUnixNano   json.RawMessage `json:"endTimeUnixNano"`
		Attributes        []wireKV        `json:"attributes"`
		Events            []struct {
			TimeUnixNano json.RawMessage `json:"timeUnixNano"`
			Name         string          `json:"name"`
			Attributes   []wireKV        `json:"attributes"`
		} `json:"events"`
		Status *struct {
			Code    json.RawMessage `json:"code"`
			Message string          `json:"message"`
		} `json:"status"`
	}
	wireKV struct {
		Key   string                     `json:"key"`
		Value map[string]json.RawMessage `json:"value"`
	}
)

func wireAttrs(kvs []wireKV) map[string]string {
	m := map[string]string{}
	for _, kv := range kvs {
		for typ, raw := range kv.Value {
			m[kv.Key] = typ + "=" + string(raw)
		}
	}
	return m
}

var (
	traceIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanIDPattern  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func nanos(t time.Time) string { return strconv.Quote(strconv.FormatInt(t.UnixNano(), 10)) }

func TestNewExportsOTLPJSON(t *testing.T) {
	c := newCollector(t, http.StatusOK, false)
	cfg := config.Tracing{
		Endpoint: c.srv.URL, ServiceName: "nightwatch-detector", ModelProvider: "anthropic",
		Headers: map[string]string{"X-Api-Key": "collector-key"},
	}
	p, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a := attempt(demoTrace()...)
	a.Failure = FailureDiscarded
	p.RecordAttempt(a)
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	paths, headers, bodies := c.requests()
	if len(paths) != 1 || paths[0] != "/v1/traces" {
		t.Fatalf("export paths = %v, want one POST to /v1/traces", paths)
	}
	if h := headers[0]; h.Get("X-Api-Key") != "collector-key" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers = %v, want the key header and JSON", h)
	}
	var raw any
	if err := json.Unmarshal(bodies[0], &raw); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	checkKeys(t, raw)
	var req wireRequest
	if err := json.Unmarshal(bodies[0], &req); err != nil {
		t.Fatal(err)
	}
	if len(req.ResourceSpans) != 1 || len(req.ResourceSpans[0].ScopeSpans) != 1 {
		t.Fatalf("request = %s, want one resource with one scope", bodies[0])
	}
	rs := req.ResourceSpans[0]
	if got := wireAttrs(rs.Resource.Attributes)["service.name"]; got != `stringValue="nightwatch-detector"` {
		t.Errorf("service.name = %s, want the config's", got)
	}
	ss := rs.ScopeSpans[0]
	if ss.Scope.Name != scopeName || ss.SchemaURL != schemaURL || len(ss.Spans) != 9 {
		t.Fatalf("scope %q %q with %d spans, want the tracing scope, the GenAI schema and 9 spans", ss.Scope.Name, ss.SchemaURL, len(ss.Spans))
	}

	var root wireSpan
	for _, s := range ss.Spans {
		if s.ParentSpanID == "" {
			root = s
		}
	}
	if !traceIDPattern.MatchString(root.TraceID) || !spanIDPattern.MatchString(root.SpanID) {
		t.Errorf("root IDs %q %q, want lowercase hex of 16 and 8 bytes", root.TraceID, root.SpanID)
	}
	if string(root.Kind) != "3" || string(root.StartTimeUnixNano) != nanos(sentAt) || string(root.EndTimeUnixNano) != nanos(doneAt) {
		t.Errorf("root kind %s, times %s..%s; want 3 and decimal strings", root.Kind, root.StartTimeUnixNano, root.EndTimeUnixNano)
	}
	if root.Status == nil || string(root.Status.Code) != "2" || root.Status.Message != FailureDiscarded {
		t.Errorf("root status = %+v, want code 2 with the reason", root.Status)
	}
	ra := wireAttrs(root.Attributes)
	if ra["nightwatch.job.attempt"] != `intValue="2"` || ra["nightwatch.job.cost_usd"] != "doubleValue=0.042" ||
		ra["nightwatch.case.id"] != `stringValue="NW-42"` || ra["error.type"] != `stringValue="result_discarded"` {
		t.Errorf("root attributes = %v, want int64 as a string, a double and strings", ra)
	}
	if len(root.Events) != 1 || string(root.Events[0].TimeUnixNano) != nanos(at(12100*time.Millisecond)) {
		t.Errorf("root events = %+v, want the fallback with its time", root.Events)
	}

	var first, denied wireSpan
	for _, s := range ss.Spans {
		if s.ParentSpanID != "" && s.TraceID != root.TraceID || s.ParentSpanID != "" && s.ParentSpanID != root.SpanID {
			t.Errorf("%s: trace %s parent %s, want the root", s.Name, s.TraceID, s.ParentSpanID)
		}
		if s.Name == "chat anthropic/claude-opus-5.5" && first.Name == "" {
			first = s
		}
		if s.Name == "execute_tool check_advisory" && denied.Name == "" {
			denied = s
		}
	}
	fa := wireAttrs(first.Attributes)
	if string(first.Kind) != "3" || string(first.StartTimeUnixNano) != nanos(t0) || string(first.EndTimeUnixNano) != nanos(at(4*time.Second)) ||
		fa["gen_ai.provider.name"] != `stringValue="anthropic"` || fa["gen_ai.usage.input_tokens"] != `intValue="1200"` ||
		fa["gen_ai.response.finish_reasons"] != `arrayValue={"values":[{"stringValue":"tool_use"}]}` || first.Status != nil {
		t.Errorf("first model span = %+v %v", first, fa)
	}
	if string(denied.Kind) != "1" || denied.Status == nil || string(denied.Status.Code) != "2" || denied.Status.Message != "denied" {
		t.Errorf("denied tool span kind %s, status %+v; want 1 and code 2", denied.Kind, denied.Status)
	}
}

// probeRedirect makes the collector redirect to a second host and reports
// whether any request reached it.
func probeRedirect(t *testing.T, status int, tlsCollector bool) (reached bool, logs string) {
	t.Helper()
	target := newCollector(t, http.StatusOK, false)
	c := newCollector(t, status, tlsCollector)
	c.answer = target.srv.URL + "/v1/traces"
	var out bytes.Buffer
	exp := newOTLPExporter(c.srv.URL+"/v1/traces", map[string]string{"X-Api-Key": "collector-key"},
		c.srv.Client().Transport, slog.New(slog.NewTextHandler(&out, nil)))
	p := NewWithExporter(testConfig, exp)
	p.RecordAttempt(attempt(demoTrace()...))
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	paths, _, _ := target.requests()
	return len(paths) > 0, out.String()
}

func TestExporterFollowsNoRedirect(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		tls    bool
	}{
		{"to another host", http.StatusPermanentRedirect, false},
		{"from https to plain http", http.StatusTemporaryRedirect, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reached, logs := probeRedirect(t, tt.status, tt.tls)
			if reached {
				t.Error("the export reached the redirect target, with its API key header")
			}
			if !strings.Contains(logs, "follows no redirect") {
				t.Errorf("logs = %s, want the refused redirect", logs)
			}
		})
	}
}

func TestFailedExportLogsOnceAndReportsSuccess(t *testing.T) {
	c := newCollector(t, http.StatusBadRequest, false)
	c.answer = `{"error": "COLLECTOR-BODY-MARKER"}`
	var logs bytes.Buffer
	exp := newOTLPExporter(c.srv.URL+"/otlp/v1/traces", map[string]string{"Authorization": "Bearer collector-key"},
		http.DefaultTransport, slog.New(slog.NewTextHandler(&logs, nil)))

	// The batch processor hands the spans over as read-only snapshots.
	spans := exportAttempt(t, attempt(demoTrace()...)).Snapshots()
	if err := exp.ExportSpans(context.Background(), spans); err != nil {
		t.Errorf("ExportSpans = %v, want nil: a failed export only logs", err)
	}
	paths, _, _ := c.requests()
	if len(paths) != 1 || paths[0] != "/otlp/v1/traces" {
		t.Errorf("export paths = %v, want the configured path as given", paths)
	}
	out := logs.String()
	if strings.Count(out, "tracing export failed") != 1 || !strings.Contains(out, "answered 400") ||
		strings.Contains(out, "collector-key") || strings.Contains(out, "COLLECTOR-BODY-MARKER") {
		t.Errorf("logs = %s, want one warning with the status and without the header or the collector's body", out)
	}

	// After Shutdown the exporter sends nothing.
	exp.Shutdown(context.Background())
	exp.ExportSpans(context.Background(), spans)
	if paths, _, _ := c.requests(); len(paths) != 1 {
		t.Errorf("export paths after Shutdown = %v, want no new request", paths)
	}
}
