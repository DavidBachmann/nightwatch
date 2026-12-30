package evidence

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func withoutScheduler(c *Config) { c.Scheduler = Scheduler{} }

// The scheduler block is optional. A block that names only one of its two
// variables is still an error.
func TestConfigWithoutScheduler(t *testing.T) {
	env := exampleEnv(t)
	getenv := func(k string) string { return env[k] }
	base := `"database_path": "a.db", "credentials": [{"credential_ref": "cred-17", "dataset_scope": "analytics.records"}],
		"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}],
		"detector_token_env": "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"`
	cfg, err := parseConfig([]byte("{"+base+"}"), getenv)
	if err != nil {
		t.Fatalf("parseConfig without a scheduler: %v", err)
	}
	if cfg.Scheduler.configured() {
		t.Errorf("scheduler = %+v, want none", cfg.Scheduler)
	}
	_, err = parseConfig([]byte(`{`+base+`, "scheduler": {"token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN"}}`), getenv)
	if err == nil || !strings.Contains(err.Error(), "scheduler.public_key_env is required") {
		t.Errorf("parseConfig with half a scheduler block = %v, want the public key required", err)
	}
}

// Without a scheduler, both scheduler routes refuse every caller with a
// clear code, also a caller that holds a scheduler token from an earlier
// config.
func TestSchedulerRoutesWithoutScheduler(t *testing.T) {
	h := newHarness(t, withoutScheduler)
	for _, path := range []string{"/v1/scheduler/receipts", "/v1/scheduler/jobs"} {
		for _, token := range []string{"", testSchedulerToken, testDetectorToken} {
			status, body := h.do("POST", path, token, map[string]any{})
			var e struct{ Code, Error string }
			json.Unmarshal(body, &e)
			if status != http.StatusNotFound || e.Code != codeJobSourceNotConnected || !strings.Contains(e.Error, "no scheduler block") {
				t.Errorf("POST %s with token %q = %d %s, want 404 %s", path, token, status, body, codeJobSourceNotConnected)
			}
		}
	}
	h.flush()
	if n := h.refusalCount("POST /v1/scheduler/receipts", codeJobSourceNotConnected); n != 3 {
		t.Errorf("refusals counted = %d, want 3", n)
	}
}

// Without a scheduler, match_jobs answers a definite gap: status missing,
// the code job_source_not_connected and its fixed sentence. The
// investigator counts a missing answer as an answer, so it does not ask
// again.
func TestMatchJobsWithoutScheduler(t *testing.T) {
	h := newHarness(t, withoutScheduler)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	receipts, _ := caseReceipts("req", 3)
	h.postReceipts(receipts)
	h.postSignal("NW-42", demoSignal(demoMinute))

	res := h.tool(h.grant("NW-42", minuteWindow(demoMinute)), "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	if res.HTTPStatus != http.StatusOK || res.Status != statusMissing || res.ErrorCode != codeJobSourceNotConnected ||
		res.Coverage != coverageNone || string(res.Data) != "{}" {
		t.Fatalf("match_jobs = %d %s, want 200 missing %s with no data", res.HTTPStatus, res.Raw, codeJobSourceNotConnected)
	}
	if len(res.Gaps) != 1 || res.Gaps[0].Detail != "No job history is connected." {
		t.Errorf("gaps = %+v, want the one fixed sentence", res.Gaps)
	}
	row := h.evidenceRow(t, res.EvidenceID)
	if row.Status != statusMissing || row.ErrorCode != codeJobSourceNotConnected {
		t.Errorf("evidence row = %s %s, want the gap on record", row.Status, row.ErrorCode)
	}
}

// Without a scheduler, the detector's request check gets a definite answer
// that it can tell from no answer: HTTP 200, status missing, the code
// job_source_not_connected and no counts. The case keeps it as a check
// row.
func TestRequestCheckWithoutScheduler(t *testing.T) {
	h := newHarness(t, withoutScheduler)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	receipts, refs := caseReceipts("req", 5)
	h.postReceipts(receipts)
	h.postSignal("NW-42", demoSignal(demoMinute))

	status, body := h.do("POST", "/v1/cases/NW-42/request-check", testDetectorToken, map[string]any{
		"window_start": demoMinute, "window_end": demoMinute.Add(time.Minute), "request_refs": refs,
	})
	var a map[string]json.RawMessage
	if err := json.Unmarshal(body, &a); err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || string(a["status"]) != `"missing"` || string(a["error_code"]) != `"job_source_not_connected"` ||
		string(a["coverage"]) != `"none"` || string(a["data"]) != "{}" || len(a) != 5 {
		t.Fatalf("check = %d %s, want 200 with the not-connected answer", status, body)
	}
	var id string
	json.Unmarshal(a["evidence_id"], &id)
	row := h.evidenceRow(t, id)
	if row.Kind != kindCheck || row.Tool != checkTool || row.Status != statusMissing || row.ErrorCode != codeJobSourceNotConnected ||
		string(row.Strict) != "{}" || strings.Contains(string(row.Request), "req-") {
		t.Errorf("check row = %+v, want a check row with the gap and no request ref", row)
	}

	// The body is still checked first, so a bad check is refused as before.
	if status, _ := h.do("POST", "/v1/cases/NW-42/request-check", testDetectorToken, map[string]any{
		"window_start": demoMinute, "window_end": demoMinute, "request_refs": refs,
	}); status != http.StatusUnprocessableEntity {
		t.Errorf("check with an empty window = %d, want 422", status)
	}
}
