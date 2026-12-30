package evidence

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// caseReceipts returns n response receipts with refs prefix-0 to prefix-(n-1),
// all inside the demo minute.
func caseReceipts(prefix string, n int) ([]responseReceiptJSON, []string) {
	var out []responseReceiptJSON
	var refs []string
	for i := range n {
		ref := fmt.Sprintf("%s-%d", prefix, i)
		refs = append(refs, ref)
		out = append(out, responseReceiptJSON{
			RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: demoMinute.Add(time.Duration(i) * 50 * time.Millisecond), Outcome: outcomeSuccess,
			RecordRefs: []string{recordRef(i)},
		})
	}
	return out, refs
}

type checkAnswer struct {
	EvidenceID string             `json:"evidence_id"`
	Status     string             `json:"status"`
	Coverage   string             `json:"coverage"`
	Data       requestCheckStrict `json:"data"`
}

func (h *harness) requestCheck(refs []string) (int, checkAnswer, string) {
	h.t.Helper()
	status, body := h.do("POST", "/v1/cases/NW-42/request-check", testDetectorToken, map[string]any{
		"window_start": demoMinute, "window_end": demoMinute.Add(time.Minute), "request_refs": refs,
	})
	var a checkAnswer
	json.Unmarshal(body, &a)
	return status, a, string(body)
}

// One case request has no response receipt, and an unrelated signed request
// sits in the same window. match_jobs counts 859 matches and no unmatched
// request, but the check by request ref finds the gap. Only the missing
// receipt and a signature for the actual request close it.
func TestRequestCheckBindsToCaseRequests(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	receipts, refs := caseReceipts("req", 859)
	missing := receipts[858]
	extra, _ := caseReceipts("other", 1)
	h.postReceipts(append(receipts[:858:858], extra...))
	h.postSignal("NW-42", demoSignal(demoMinute))
	job := syncReceipt(demoMinute, append(refs[:858:858], "other-0"))
	h.mustPostJobReceipt(job)

	_, m := matchJobs(t, h, h.grant("NW-42", minuteWindow(demoMinute)))
	if m.MatchedRequests != 859 || m.UnmatchedRequests != 0 || m.Coverage != coverageComplete {
		t.Fatalf("match_jobs = %+v, want 859 matched by count", m)
	}
	status, a, raw := h.requestCheck(refs)
	if status != http.StatusOK || a.Status != statusOK || a.Coverage != coverageComplete ||
		a.Data != (requestCheckStrict{Requests: 859, WithReceipt: 858, Signed: 858, Coverage: coverageComplete}) {
		t.Fatalf("check = %d %s, want 859 requests, 858 with a receipt and 858 signed", status, raw)
	}
	if strings.Contains(raw, "req-") {
		t.Errorf("the check answer holds a request ref: %s", raw)
	}
	row := h.evidenceRow(t, a.EvidenceID)
	if row.Kind != kindCheck || row.Tool != checkTool || strings.Contains(string(row.Strict), "req-") ||
		!strings.Contains(string(row.Operator), `"without_receipt":["req-858"]`) || strings.Contains(string(row.Request), "req-") {
		t.Errorf("check row = kind %s tool %s strict %s operator %.200s request %s; want the missing ref in the operator projection only",
			row.Kind, row.Tool, row.Strict, row.Operator, row.Request)
	}

	h.postReceipts([]responseReceiptJSON{missing})
	if _, a, raw = h.requestCheck(refs); a.Data.WithReceipt != 859 || a.Data.Signed != 858 {
		t.Fatalf("check with the receipt back = %s, want 859 with a receipt and still 858 signed", raw)
	}
	late := syncReceipt(demoMinute, []string{"req-858"})
	late.JobID = "sync-late"
	h.mustPostJobReceipt(late)
	if _, a, raw = h.requestCheck(refs); a.Data != (requestCheckStrict{Requests: 859, WithReceipt: 859, Signed: 859, Coverage: coverageComplete}) {
		t.Errorf("check after the request was signed = %s, want every request accounted for", raw)
	}
}

// The case is every read in the window, not only the burst. Receipts for
// the backfill alone leave the sync reads unaccounted for.
func TestRequestCheckCoversTheWholeCase(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	backfill, backfillRefs := caseReceipts("crawl", 20)
	syncs, syncRefs := caseReceipts("sync", 5)
	h.postReceipts(append(backfill, syncs...))
	h.postSignal("NW-42", demoSignal(demoMinute))
	b := syncReceipt(demoMinute, backfillRefs)
	b.JobID = "backfill-1"
	h.mustPostJobReceipt(b)

	all := append(append([]string{}, backfillRefs...), syncRefs...)
	if _, a, raw := h.requestCheck(all); a.Data.Requests != 25 || a.Data.WithReceipt != 25 || a.Data.Signed != 20 {
		t.Fatalf("check with the backfill signed = %s, want 5 sync reads unsigned", raw)
	}
	h.mustPostJobReceipt(syncReceipt(demoMinute, syncRefs))
	if _, a, raw := h.requestCheck(all); a.Data.Signed != 25 {
		t.Errorf("check with the sync job signed too = %s, want every request signed", raw)
	}
}

func TestRequestCheckRefusals(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	if status, _, _ := h.requestCheck([]string{"req-1"}); status != http.StatusNotFound {
		t.Errorf("check of an unknown case = %d, want 404", status)
	}
	h.postSignal("NW-42", demoSignal(demoMinute))
	if status, _, _ := h.requestCheck(nil); status != http.StatusUnprocessableEntity {
		t.Errorf("check without refs = %d, want 422", status)
	}
	if status, _, _ := h.requestCheck([]string{""}); status != http.StatusUnprocessableEntity {
		t.Errorf("check with an empty ref = %d, want 422", status)
	}
	grant := h.grant("NW-42", minuteWindow(demoMinute))
	if status, _ := h.do("POST", "/v1/cases/NW-42/request-check", grant, map[string]any{
		"window_start": demoMinute, "window_end": demoMinute.Add(time.Minute), "request_refs": []string{"req-1"},
	}); status != http.StatusUnauthorized {
		t.Errorf("check with a case grant = %d, want 401: only the detector may check", status)
	}
}

// evidenceRow reads one stored evidence row of NW-42.
func (h *harness) evidenceRow(t *testing.T, id string) operatorEvidence {
	t.Helper()
	seq, ok := parseEvidenceID(id)
	if !ok {
		t.Fatalf("bad evidence ID %q", id)
	}
	e, err := scanEvidence(h.svc.store.read.QueryRow(`SELECT `+evidenceColumns+` FROM evidence WHERE case_id = 'NW-42' AND seq = ?`, seq))
	if err != nil {
		t.Fatal(err)
	}
	return e
}
