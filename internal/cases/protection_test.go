package cases

import (
	"encoding/json"
	"testing"
	"time"
)

// The last scheduler check is the newest one with a definite answer. A
// check without an answer says nothing about the job source.
func TestLastSchedulerCheck(t *testing.T) {
	s := openedCase(t, demo)
	if _, found, err := s.LastSchedulerCheck(ctx); err != nil || found {
		t.Fatalf("LastSchedulerCheck() before any check = %v, %v; want none", found, err)
	}
	at := minute.Add(70 * time.Second)
	if err := s.RecordSchedulerCheck(ctx, 42, SchedulerCheck{Stage: StageDetection, CheckedAt: at, Status: CheckNoAnswer}, at); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.LastSchedulerCheck(ctx); err != nil || found {
		t.Fatalf("LastSchedulerCheck() after a check without an answer = %v, %v; want none", found, err)
	}
	later := at.Add(time.Minute)
	if err := s.RecordSchedulerCheck(ctx, 42, SchedulerCheck{Stage: StageDecision, CheckedAt: later, EvidenceID: "E3",
		Status: CheckNotConnected, Coverage: "none", Requests: 5, Reads: 5}, later); err != nil {
		t.Fatal(err)
	}
	c, found, err := s.LastSchedulerCheck(ctx)
	if err != nil || !found || c.CaseID != "NW-42" || c.Status != CheckNotConnected || c.Stage != StageDecision ||
		!c.CheckedAt.Equal(later) || c.EvidenceID != "E3" || c.Requests != 5 {
		t.Errorf("LastSchedulerCheck() = %+v, %v, %v; want the not-connected check at the decision", c, found, err)
	}
}

// The last tool call is the newest call of the tool in any stored answer,
// as its trace records it. An answer without a trace holds no call.
func TestLastToolCall(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	if _, found, err := s.LastToolCall(ctx, "compare_response_shape"); err != nil || found {
		t.Fatalf("LastToolCall() before any answer = %v, %v; want none", found, err)
	}
	c := claim(t, s, at)
	o := outcome()
	o.Trace = json.RawMessage(`[
		{"kind": "tool", "name": "compare_response_shape", "status": "missing", "evidence_id": "E4", "detail": "receipts_behind"},
		{"kind": "model", "name": "compare_response_shape", "status": "ok"},
		{"kind": "tool", "name": "compare_response_shape", "status": "ok", "evidence_id": "E7", "detail": ""},
		{"kind": "tool", "name": "match_jobs", "status": "ok", "evidence_id": "E8"}
	]`)
	received := at.Add(time.Second)
	if err := s.RecordJobResult(ctx, c, o, received); err != nil {
		t.Fatal(err)
	}
	call, found, err := s.LastToolCall(ctx, "compare_response_shape")
	if want := (ToolCall{IncidentID: 42, Tool: "compare_response_shape", Status: "ok", EvidenceID: "E7", ReceivedAt: received}); err != nil ||
		!found || call != want || call.CaseID() != "NW-42" {
		t.Errorf("LastToolCall() = %+v, %v, %v; want %+v", call, found, err, want)
	}
	if _, found, err := s.LastToolCall(ctx, "link_request"); err != nil || found {
		t.Errorf("LastToolCall(link_request) = %v, %v; want none", found, err)
	}
	for _, trace := range []string{`{"kind": "tool"}`, ``, `[{"kind": "tool"`} {
		if _, err := s.db.ExecContext(ctx, `UPDATE job_results SET trace = ?`, trace); err != nil {
			t.Fatal(err)
		}
		if _, found, err := s.LastToolCall(ctx, "compare_response_shape"); err != nil || found {
			t.Errorf("LastToolCall() over the trace %q = %v, %v; want none", trace, found, err)
		}
	}
}

// The last evaluated window ends one minute after the newest window that
// the rules evaluated.
func TestLastEvaluatedWindow(t *testing.T) {
	s := openStore(t, demo)
	if end, err := s.LastEvaluatedWindow(ctx); err != nil || !end.IsZero() {
		t.Fatalf("LastEvaluatedWindow() before any window = %v, %v", end, err)
	}
	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
	if end, err := s.LastEvaluatedWindow(ctx); err != nil || !end.IsZero() {
		t.Fatalf("LastEvaluatedWindow() before the evaluation = %v, %v", end, err)
	}
	s = openedCase(t, demo)
	if end, err := s.LastEvaluatedWindow(ctx); err != nil || !end.Equal(minute.Add(time.Minute)) {
		t.Errorf("LastEvaluatedWindow() = %v, %v; want %v", end, err, minute.Add(time.Minute))
	}
}
