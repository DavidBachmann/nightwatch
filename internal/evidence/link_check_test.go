package evidence

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (h *harness) linkCheck(caseID string, w window) (int, linkCheckAnswer, []byte) {
	h.t.Helper()
	status, body := h.do("POST", "/v1/cases/"+caseID+"/link-check", testDetectorToken,
		map[string]any{"window_start": w.Start, "window_end": w.End})
	var out linkCheckAnswer
	if status == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			h.t.Fatalf("decode link check %s: %v", body, err)
		}
	}
	return status, out, body
}

// TestLinkCheckDecidesTheLinkAgain runs the detector's link check before and
// after a second gateway record moves the guest read to job 1. The check
// reads the request from the stored signal, keeps its own evidence row and
// audit row, and spends no grant budget.
func TestLinkCheckDecidesTheLinkAgain(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	token := h.load(s)
	_, l := h.linkRequest(token)

	status, got, body := h.linkCheck(accessCase, minuteWindow(demoMinute))
	if status != http.StatusOK || got.Status != statusOK || got.Data.LinkStatus != linkLinked || got.Job != "job-2" ||
		got.Request != "req-guest-2" || got.Operation != "GET /v1/guests/{id}" || got.Data.JobRef != l.Links[0].JobRef {
		t.Fatalf("link check = %d %s, want job 2 with the job ref of link_request", status, body)
	}
	var row operatorEvidence
	if code, raw := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+got.EvidenceID, testDetectorToken, nil); code != http.StatusOK ||
		json.Unmarshal(raw, &row) != nil || row.Kind != kindCheck || row.Tool != linkCheckTool || strings.Contains(string(row.Strict), "job-2") {
		t.Errorf("check row = %d %s", code, raw)
	}
	var audits int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ? AND evidence_id = ?`, actionLinkCheck, got.EvidenceID).Scan(&audits); err != nil || audits != 1 {
		t.Errorf("audit rows for the check = %d, %v", audits, err)
	}

	moved := s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", s.read().ObservedAt)
	if code, raw := h.do("POST", "/v1/gateway/records", testGatewayToken, gatewayBatchJSON{Records: []gatewayRecordJSON{moved}}); code != http.StatusOK {
		t.Fatalf("second gateway record = %d %s", code, raw)
	}
	_, got, body = h.linkCheck(accessCase, minuteWindow(demoMinute))
	if got.Data.LinkStatus != codeLinkConflicting || got.Job != "" || got.Data.JobRef != "" {
		t.Errorf("link check after the change = %s, want link_conflicting and no job", body)
	}
	var used int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM evidence WHERE grant_jti != ''`).Scan(&used); err != nil || used != 1 {
		t.Errorf("rows under a grant = %d, %v; want only the link_request call", used, err)
	}
}

func TestLinkCheckRefusals(t *testing.T) {
	h := accessHarness(t, "")
	h.load(newAccessSeed(""))
	w := minuteWindow(demoMinute)

	if status, body := h.do("POST", "/v1/cases/"+accessCase+"/link-check", testDetectorToken,
		map[string]any{"window_start": w.Start, "window_end": w.End, "request_ref": "req-thumb-2"}); status != http.StatusUnprocessableEntity {
		t.Errorf("a link check that names a request = %d %s, want 422", status, body)
	}
	if status, _ := h.do("POST", "/v1/cases/"+accessCase+"/link-check", testSchedulerToken,
		map[string]any{"window_start": w.Start, "window_end": w.End}); status != http.StatusForbidden {
		t.Errorf("scheduler token = %d, want 403", status)
	}
	if status, _, _ := h.linkCheck("NW-99", w); status != http.StatusNotFound {
		t.Errorf("unknown case = %d, want 404", status)
	}
	if _, got, body := h.linkCheck(accessCase, minuteWindow(demoMinute.Add(-time.Minute))); got.Status != statusMissing || got.ErrorCode != codeCaseRequestUnknown {
		t.Errorf("window without a signal = %s", body)
	}

	without := accessHarness(t, "", func(c *Config) { c.Gateway = Gateway{} })
	without.postSignal(accessCase, accessSignal(""))
	if _, got, body := without.linkCheck(accessCase, w); got.Status != statusMissing || got.ErrorCode != codeSourceNotConfigured || got.EvidenceID == "" {
		t.Errorf("link check without a gateway = %s", body)
	}
}
