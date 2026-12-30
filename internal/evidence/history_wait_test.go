package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// waitLog is the line that the service logs when a call starts to wait.
const waitLog = "ownership_history waits for change records"

// missingHandover is record 2 of the change source, which the history
// waits for.
var missingHandover = changeRecord("", 2, receipt.ChangeHandover, "chg-2", demoMinute.Add(-20*time.Minute), demoMinute.Add(-20*time.Minute))

// waitHarness serves a change source that covers the approved window only up
// to minute -30: record 3, a checkpoint after the window, has arrived, and
// record 2, a handover, has not. It returns the grant of the case.
func waitHarness(t *testing.T, wait time.Duration, logs io.Writer, edit ...func(*Config)) (*harness, string) {
	t.Helper()
	h := accessHarnessWithLog(t, logs, "", append([]func(*Config){changeSource, func(c *Config) {
		c.HistoryWait = Duration(wait)
	}}, edit...)...)
	h.postChange(changeRecord("", 1, receipt.ChangeCheckpoint, "chk-1", demoMinute.Add(-30*time.Minute), demoMinute.Add(-30*time.Minute)))
	h.postChange(changeRecord("", 3, receipt.ChangeCheckpoint, "chk-3", demoMinute.Add(2*time.Minute), demoMinute.Add(2*time.Minute)))
	return h, h.historyGrant("")
}

// timedHistory calls ownership_history over the approved window and says
// how long the answer took.
func (h *harness) timedHistory(token string) (toolResponse, historyData, time.Duration) {
	h.t.Helper()
	start := time.Now()
	res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	took := time.Since(start)
	var d historyData
	res.data(h.t, &d)
	return res, d, took
}

type asyncResult struct {
	res  toolResponse
	err  error
	took time.Duration
}

// historyAsync calls ownership_history over the approved window on its own
// goroutine, with ctx.
func (h *harness) historyAsync(ctx context.Context, token string) <-chan asyncResult {
	body, err := json.Marshal(map[string]any{"case_id": accessCase, "args": windowArgs(approvedWindow())})
	if err != nil {
		h.t.Fatal(err)
	}
	out := make(chan asyncResult, 1)
	go func() {
		start := time.Now()
		var r asyncResult
		defer func() { r.took = time.Since(start); out <- r }()
		req, err := http.NewRequestWithContext(ctx, "POST", h.srv.URL+"/v1/tools/ownership_history", bytes.NewReader(body))
		if err != nil {
			r.err = err
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			r.err = err
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			r.err = err
			return
		}
		r.err = json.Unmarshal(raw, &r.res)
		r.res.HTTPStatus, r.res.Raw = resp.StatusCode, raw
	}()
	return out
}

// waitFor polls until cond holds, for 5 seconds at most.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

// historyOperatorRow reads the wait from the operator projection of a row.
func (h *harness) historyOperatorRow(id string) historyWait {
	h.t.Helper()
	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+id, testDetectorToken, nil)
	var row struct {
		Operator historyWait `json:"operator"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &row) != nil {
		h.t.Fatalf("operator row %s = %d %s", id, status, body)
	}
	return row.Operator
}

func TestFirstHistoryCallNeverWaits(t *testing.T) {
	h, token := waitHarness(t, 10*time.Second, io.Discard)
	res, d, took := h.timedHistory(token)
	if res.Coverage != coveragePartial || d.Waited || took > 5*time.Second {
		t.Errorf("first call = %s after %s, want a partial answer at once", res.Raw, took)
	}
	// A partial answer for another window does not make this one wait.
	other := window{Start: demoMinute.Add(-45 * time.Minute), End: demoMinute.Add(time.Minute)}
	start := time.Now()
	res = h.tool(token, accessCase, "ownership_history", windowArgs(other))
	if res.Coverage != coveragePartial || strings.Contains(string(res.Data), `"waited":true`) || time.Since(start) > 5*time.Second {
		t.Errorf("first call for another window = %s, want a partial answer at once", res.Raw)
	}
}

// TestRepeatedHistoryCallWaitsForTheMissingRecord asks again after a
// partial answer. The call waits, and the handover's arrival ends the wait
// long before the history wait passes.
func TestRepeatedHistoryCallWaitsForTheMissingRecord(t *testing.T) {
	logs := &syncBuffer{}
	h, token := waitHarness(t, 20*time.Second, logs)
	if res, _, _ := h.timedHistory(token); res.Coverage != coveragePartial {
		t.Fatalf("first call = %s, want partial", res.Raw)
	}
	pending := h.historyAsync(context.Background(), token)
	waitFor(t, "the second call waits", func() bool { return strings.Contains(logs.String(), waitLog) })
	h.postChange(missingHandover)

	r := <-pending
	if r.err != nil {
		t.Fatal(r.err)
	}
	var d historyData
	r.res.data(t, &d)
	if r.res.Coverage != coverageComplete || d.Handovers != 1 || !d.Waited || r.took > 10*time.Second {
		t.Errorf("second call = %s after %s, want the complete history after a wait", r.res.Raw, r.took)
	}
	if o := h.historyOperatorRow(r.res.EvidenceID); !o.Waited || o.WaitedMS != d.WaitedMS {
		t.Errorf("operator wait = %+v, strict waited %v for %d ms", o, d.Waited, d.WaitedMS)
	}
}

func TestRepeatedHistoryCallStaysPartialAfterTheWait(t *testing.T) {
	const wait = 300 * time.Millisecond
	h, token := waitHarness(t, wait, io.Discard)
	h.timedHistory(token)
	res, d, took := h.timedHistory(token)
	if res.Coverage != coveragePartial || !res.hasGap(codeHistoryCoveragePartial) || !d.Waited || took < wait {
		t.Errorf("second call = %s after %s, want a partial answer after %s", res.Raw, took, wait)
	}
	if o := h.historyOperatorRow(res.EvidenceID); !o.Waited {
		t.Errorf("operator wait = %+v, want waited", o)
	}
}

func TestNoHistoryWaitNeverWaits(t *testing.T) {
	h, token := waitHarness(t, 0, io.Discard)
	h.timedHistory(token)
	if res, d, _ := h.timedHistory(token); res.Coverage != coveragePartial || d.Waited {
		t.Errorf("second call without a history wait = %s, want a partial answer without a wait", res.Raw)
	}
}

// TestCancelledCallEndsTheWait hangs up during the wait. The service stops
// waiting at once and still records the answer.
func TestCancelledCallEndsTheWait(t *testing.T) {
	logs := &syncBuffer{}
	h, token := waitHarness(t, 30*time.Second, logs)
	h.timedHistory(token)
	ctx, cancel := context.WithCancel(context.Background())
	pending := h.historyAsync(ctx, token)
	waitFor(t, "the second call waits", func() bool { return strings.Contains(logs.String(), waitLog) })
	cancel()
	if r := <-pending; r.err == nil {
		t.Fatalf("the cancelled call got %s", r.res.Raw)
	}
	waitFor(t, "the cancelled call is on record", func() bool {
		_, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence", testDetectorToken, nil)
		return strings.Count(string(body), `"tool":"ownership_history"`) == 2
	})
	if o := h.historyOperatorRow("E3"); !o.Waited {
		t.Errorf("operator wait of the cancelled call = %+v, want waited", o)
	}
}

func TestWaitingCallCountsOnceAgainstTheBudget(t *testing.T) {
	logs := &syncBuffer{}
	h, token := waitHarness(t, 20*time.Second, logs, func(c *Config) { c.GrantCallBudget = 2 })
	h.timedHistory(token)
	pending := h.historyAsync(context.Background(), token)
	waitFor(t, "the second call waits", func() bool { return strings.Contains(logs.String(), waitLog) })
	h.postChange(missingHandover)
	if r := <-pending; r.err != nil || r.res.Status != statusOK || r.res.Coverage != coverageComplete {
		t.Fatalf("second call = %s, %v", r.res.Raw, r.err)
	}
	if n, err := grantCalls(context.Background(), h.svc.store.read, "jti-"+accessCase); err != nil || n != 2 {
		t.Errorf("grant calls = %d, %v; want 2", n, err)
	}
	if res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow())); res.ErrorCode != codeBudgetExhausted {
		t.Errorf("third call = %s, want %s", res.Raw, codeBudgetExhausted)
	}
}
