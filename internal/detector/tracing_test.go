package detector

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/tracing"
)

var tracingConfig = config.Tracing{ServiceName: "detector-test", ModelProvider: "openrouter"}

// keptExporter keeps its spans when the provider shuts down, so a test
// can read them after the final export.
type keptExporter struct{ *tracetest.InMemoryExporter }

func (keptExporter) Shutdown(context.Context) error { return nil }

func TestDispatchExportsJobSpans(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	exp := keptExporter{tracetest.NewInMemoryExporter()}
	p := tracing.NewWithExporter(tracingConfig, exp)
	h.w.tracer = p
	h.evaluateSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.clock.Advance(time.Second)
	h.dispatch()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	spans := exp.GetSpans()
	var root tracetest.SpanStub
	for _, s := range spans {
		if !s.Parent.IsValid() {
			root = s
		}
	}
	attrs := map[string]string{}
	for _, kv := range root.Attributes {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	jobID := h.investigator.received()[0].job.JobID
	if root.Name != "invoke_agent expert" || attrs["nightwatch.case.id"] != "NW-42" || attrs["nightwatch.job.id"] != jobID ||
		attrs["nightwatch.job.attempt"] != "1" || attrs["nightwatch.job.recipe"] != investigator.RecipeActivity ||
		attrs["nightwatch.job.status"] != "reported" || attrs["nightwatch.job.verification"] != "verified" ||
		attrs["nightwatch.job.input_tokens"] != "9100" {
		t.Errorf("root = %q %v, want the recorded attempt of NW-42", root.Name, attrs)
	}
	// The stand-in's trace times run ahead of the detector's clock, so the root
	// ends with the last trace entry.
	if !root.StartTime.Equal(h.clock.Now()) || !root.EndTime.Equal(collectedAt.Add(8*time.Second)) {
		t.Errorf("root = %v..%v, want the detector's send time to the last trace entry", root.StartTime, root.EndTime)
	}
	if root.Status.Code != codes.Unset {
		t.Errorf("root status = %+v, want unset for a recorded result", root.Status)
	}
	// The demo trace has one model call, seven tool calls and a
	// submission; one tool is not an evidence tool.
	if len(spans) != 10 {
		t.Errorf("got %d spans, want the root and 9 children", len(spans))
	}
	for _, s := range spans {
		for _, kv := range append(s.Attributes, attribute.String("name", s.Name)) {
			if v := kv.Value.String(); hasMarker(v) || strings.Contains(v, "steal_data") {
				t.Errorf("span %q: %s = %q comes from the investigator's free text", s.Name, kv.Key, v)
			}
		}
	}
}

// Every attempt that reached the investigator is traced. Without an
// answer the root stands alone; with one, its trace becomes children.
func TestFailedAttemptsExportSpans(t *testing.T) {
	answerWith := func(edit func(map[string]any)) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
		return func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
			body := modelAnswer("reported", attackReport())
			body["job_id"] = job.JobID
			edit(body)
			json.NewEncoder(w).Encode(body)
		}
	}
	reply := func(status int, body string) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
		return func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	claimAndRun := func(t *testing.T, h *harness, runCtx context.Context) {
		c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
		if err != nil || !ok {
			t.Fatalf("claim = %v, %v", ok, err)
		}
		h.w.runJob(runCtx, c)
	}
	tests := []struct {
		name     string
		run      func(t *testing.T, h *harness)
		failure  string
		children int
		status   string
	}{
		{"server error", func(t *testing.T, h *harness) {
			h.investigator.setRespond(reply(http.StatusServiceUnavailable, `{"status": "unavailable", "error_code": "state_unavailable"}`))
			h.dispatch()
		}, tracing.FailureNoResult, 0, ""},
		{"job still running", func(t *testing.T, h *harness) {
			h.investigator.setRespond(reply(http.StatusConflict, `{"status": "rejected", "error_code": "job_running"}`))
			h.dispatch()
		}, tracing.FailureJobRunning, 0, ""},
		{"timeout", func(t *testing.T, h *harness) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			h.investigator.setRespond(func(int, investigator.Job, http.ResponseWriter, *http.Request) { <-release })
			short, err := newInvestigatorClient(h.investigator.srv.URL, spritesToken, h.w.investigator.(*investigatorClient).signer,
				100*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			h.w.investigator = short
			h.dispatch()
		}, tracing.FailureTimeout, 0, ""},
		{"failed status", func(t *testing.T, h *harness) {
			h.investigator.setRespond(answerWith(func(b map[string]any) { b["status"] = "failed"; b["report"] = nil }))
			h.dispatch()
		}, tracing.FailureInvestigator, 9, "failed"},
		{"another job", func(t *testing.T, h *harness) {
			h.investigator.setRespond(answerWith(func(b map[string]any) { b["job_id"] = "other" }))
			h.dispatch()
		}, tracing.FailureInvalidAnswer, 9, "reported"},
		{"unknown status", func(t *testing.T, h *harness) {
			h.investigator.setRespond(answerWith(func(b map[string]any) { b["status"] = marker }))
			h.dispatch()
		}, tracing.FailureInvalidAnswer, 9, "_OTHER"},
		{"shutdown during the check", func(t *testing.T, h *harness) {
			h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			h.evidence.setListHook(func(r *http.Request) {
				cancel()
				io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
			})
			claimAndRun(t, h, runCtx)
		}, tracing.FailureCanceled, 9, "reported"},
		{"later claim owns the job", func(t *testing.T, h *harness) {
			send := answer(modelAnswer("reported", attackReport()))
			h.investigator.setRespond(func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
				h.clock.Advance(h.w.dispatch.lease)
				if _, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease); err != nil || !ok {
					t.Errorf("second claim = %v, %v", ok, err)
				}
				send(call, job, w, r)
			})
			claimAndRun(t, h, ctx)
		}, tracing.FailureDiscarded, 9, "reported"},
		{"commit fails", func(t *testing.T, h *harness) {
			h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
			db, err := sql.Open("sqlite", h.dbPath+"?_pragma=busy_timeout(5000)")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_update BEFORE INSERT ON deliveries
				BEGIN SELECT RAISE(ABORT, 'injected delivery failure'); END`); err != nil {
				t.Fatal(err)
			}
			h.dispatch()
		}, tracing.FailureNotRecorded, 9, "reported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			exp := keptExporter{tracetest.NewInMemoryExporter()}
			p := tracing.NewWithExporter(tracingConfig, exp)
			h.w.tracer = p
			h.openSpike()
			h.evidence.setRows(demoRows(false))
			tt.run(t, h)
			if err := p.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}

			spans := exp.GetSpans()
			var root tracetest.SpanStub
			for _, s := range spans {
				if !s.Parent.IsValid() {
					root = s
				}
			}
			attrs := map[string]string{}
			for _, kv := range root.Attributes {
				attrs[string(kv.Key)] = kv.Value.String()
			}
			if root.Status.Code != codes.Error || root.Status.Description != tt.failure || attrs["error.type"] != tt.failure {
				t.Errorf("root status %+v, error.type %q; want Error with %q", root.Status, attrs["error.type"], tt.failure)
			}
			if len(spans) != tt.children+1 || attrs["nightwatch.job.status"] != tt.status {
				t.Errorf("got %d spans with job status %q, want %d children and %q", len(spans), attrs["nightwatch.job.status"],
					tt.children, tt.status)
			}
			for _, s := range spans {
				for _, kv := range s.Attributes {
					if hasMarker(kv.Value.String()) {
						t.Errorf("span %q: %s holds the investigator's text", s.Name, kv.Key)
					}
				}
			}
		})
	}
}

// blockingExporter holds every export until the test ends, like a
// collector that never answers.
type blockingExporter struct {
	release chan struct{}
	calls   atomic.Int32
}

func (e *blockingExporter) ExportSpans(ctx context.Context, _ []sdktrace.ReadOnlySpan) error {
	e.calls.Add(1)
	select {
	case <-e.release:
	case <-ctx.Done():
	}
	return nil
}

func (e *blockingExporter) Shutdown(context.Context) error { return nil }

// countedTracer counts the attempts that reach the tracer.
type countedTracer struct {
	Tracer
	calls atomic.Int32
}

func (c *countedTracer) RecordAttempt(a tracing.Attempt) {
	c.calls.Add(1)
	c.Tracer.RecordAttempt(a)
}

func TestSlowCollectorDoesNotDelayDispatchOrDelivery(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	exp := &blockingExporter{release: make(chan struct{})}
	p := tracing.NewWithExporter(tracingConfig, exp)
	t.Cleanup(func() {
		close(exp.release)
		stopCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		p.Shutdown(stopCtx)
	})
	tracer := &countedTracer{Tracer: p}
	h.w.tracer = tracer

	filler := tracing.Attempt{CaseID: "NW-1", JobID: "filler", Role: investigator.RoleExpert, SentAt: minute, EndedAt: minute,
		Answered: true}
	for i := range 30 {
		filler.Trace = append(filler.Trace, investigator.TraceEntry{
			At: minute.Add(time.Duration(i) * time.Second), Kind: investigator.TraceTool, Name: "match_jobs", Status: "ok"})
	}

	// A processor that waited for the collector would hang here, so the
	// whole sequence runs against a time limit.
	done := make(chan struct{})
	var took time.Duration
	go func() {
		defer close(done)
		// Fill the export in flight and the whole queue, so every later
		// span meets a full queue.
		for range 200 {
			p.RecordAttempt(filler)
		}
		for deadline := time.Now().Add(3 * time.Second); exp.calls.Load() == 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the batch processor never started an export")
				return
			}
		}
		start := time.Now()
		h.openSpike()
		h.evidence.setRows(demoRows(false))
		h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
		h.dispatch()
		h.w.deliverDue(ctx)
		took = time.Since(start)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("delivery and dispatch waited on the collector")
	}
	t.Logf("delivery and dispatch took %v with the collector stuck", took)

	if tracer.calls.Load() != 1 {
		t.Errorf("attempts traced = %d, want the recorded attempt", tracer.calls.Load())
	}
	if j := h.record(42).Jobs[0]; j.Result == nil {
		t.Errorf("job = %+v, want its result recorded", j)
	}
	if _, msgs := h.notifier.calls(); len(msgs) != 2 {
		t.Errorf("pages = %d, want the first page and update 2", len(msgs))
	}
}
