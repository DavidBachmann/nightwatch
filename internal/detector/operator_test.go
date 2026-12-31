package detector

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// operatorCall sends a request to the operator listener. auth is "bearer
// TOKEN", "basic PASSWORD" or empty.
func (h *harness) operatorCall(method, path, auth, body string) (int, http.Header, string) {
	h.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.operator.URL+path, r)
	if err != nil {
		h.t.Fatal(err)
	}
	switch kind, secret, _ := strings.Cut(auth, " "); kind {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+secret)
	case "basic":
		req.SetBasicAuth("anyone", secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func (h *harness) caseJSON(path string) CaseView {
	h.t.Helper()
	status, _, body := h.operatorCall(http.MethodGet, path, "bearer "+operatorToken, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET %s = %d %s", path, status, body)
	}
	var v CaseView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		h.t.Fatal(err)
	}
	return v
}

// reportedCase runs the demo case through the dispatcher and sends both
// pages.
func reportedCase(t *testing.T, control bool, adjust ...func(*config.Config)) *harness {
	t.Helper()
	h := newHarness(t, alwaysAccept, adjust...)
	h.evaluateSpike()
	h.evidence.setRows(demoRows(control))
	rep := attackReport()
	if control {
		rep = controlReport()
	}
	send := answer(modelAnswer("reported", rep))
	if control {
		// The backfill's signed receipt is late: the detector's own check at
		// detection finds only the sync job's requests signed.
		h.evidence.setSigned(syncReads)
	}
	h.investigator.setRespond(func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		// The job takes 20 seconds, while the evidence service collects
		// E1 to E7, and the late receipt arrives.
		h.clock.Advance(20 * time.Second)
		h.evidence.setSigned(-1)
		send(call, job, w, r)
	})
	// The first page waits under the triage hold. The checked finding goes
	// on the page, and the fixed rule releases it at the deadline, so one
	// page says what happened and what the detector found. In the control run,
	// the rule's check after the investigation finds the late receipt, so
	// the rule drops the page.
	h.clock.Set(complete.Add(2 * time.Second))
	h.w.deliverDue(ctx)
	h.clock.Set(minute.Add(2 * time.Minute))
	h.dispatch()
	if d := time.Duration(h.cfg.Notifier.TriageDeadline); d > 0 {
		hold := h.w.holdTimes(complete.Add(d))
		h.clock.Set(hold.final)
		h.dispatch()
		h.clock.Set(hold.deadline)
		h.dispatch()
		h.clock.Set(hold.deadline.Add(5 * time.Second))
	}
	h.w.deliverDue(ctx)
	return h
}

func TestOperatorAuth(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	tests := []struct {
		method, path, auth string
		status             int
	}{
		{"GET", "/v1/incidents", "", http.StatusUnauthorized},
		{"GET", "/v1/incidents", "bearer wrong-token", http.StatusUnauthorized},
		{"GET", "/v1/incidents", "basic " + operatorToken, http.StatusUnauthorized},
		{"GET", "/v1/incidents", "bearer " + operatorToken, http.StatusOK},
		{"GET", "/v1/incidents/NW-42", "bearer " + operatorToken[:10], http.StatusUnauthorized},
		{"GET", "/v1/incidents/NW-42", "bearer " + operatorToken, http.StatusOK},
		{"POST", "/v1/incidents/NW-42/acknowledgements", "", http.StatusUnauthorized},
		{"POST", "/v1/incidents/NW-42/resolution", "bearer " + evidenceToken, http.StatusUnauthorized},
		{"HEAD", "/v1/incidents/NW-42", "bearer " + operatorToken, http.StatusMethodNotAllowed},
		{"POST", "/v1/incidents", "", http.StatusUnauthorized},
		{"POST", "/v1/incidents", "bearer " + operatorToken, http.StatusMethodNotAllowed},
		{"GET", "/v1/incidents/NW-42/resolution", "bearer " + operatorToken, http.StatusMethodNotAllowed},
		{"DELETE", "/cases/NW-42", "", http.StatusUnauthorized},
		{"POST", "/cases/NW-42", "basic " + operatorToken, http.StatusMethodNotAllowed},
		{"GET", "/cases", "", http.StatusUnauthorized},
		{"GET", "/cases", "bearer " + operatorToken, http.StatusUnauthorized},
		{"GET", "/cases", "basic wrong-token", http.StatusUnauthorized},
		{"GET", "/cases", "basic " + operatorToken, http.StatusOK},
		{"GET", "/cases/NW-42", "basic " + operatorToken, http.StatusOK},
		{"GET", "/cases/NW-7", "basic " + operatorToken, http.StatusNotFound},
		{"GET", "/cases/42", "basic " + operatorToken, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path+" "+strings.Fields(tt.auth + " none")[0], func(t *testing.T) {
			status, header, _ := h.operatorCall(tt.method, tt.path, tt.auth, "")
			if status != tt.status {
				t.Errorf("status = %d, want %d", status, tt.status)
			}
			if status == http.StatusUnauthorized && (header.Get("WWW-Authenticate") == "" || header.Get("Allow") != "") {
				t.Errorf("401 with WWW-Authenticate %q and Allow %q; want a challenge and no Allow", header.Get("WWW-Authenticate"), header.Get("Allow"))
			}
			if status == http.StatusMethodNotAllowed && header.Get("Allow") != "GET" && header.Get("Allow") != "POST" {
				t.Errorf("Allow = %q, want the one method that works", header.Get("Allow"))
			}
		})
	}
	_, header, _ := h.operatorCall("GET", "/cases", "", "")
	if got := header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
		t.Errorf("page challenge = %q, want Basic so a browser asks for the token", got)
	}
	_, header, _ = h.operatorCall("GET", "/cases/NW-42", "basic "+operatorToken, "")
	if csp := header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
	if strings.Contains(h.logs.String(), operatorToken) {
		t.Error("the operator token reached the log")
	}
}

func TestIncidentDetail(t *testing.T) {
	h := reportedCase(t, false)
	v := h.caseJSON("/v1/incidents/NW-42")
	if v.State != "needs_human" || v.Verification != "verified" || v.Report == nil || len(v.Jobs) != 1 || len(v.Deliveries) != 1 {
		t.Fatalf("case = %+v", v)
	}
	if len(v.Evidence) != 9 || v.EvidenceError != "" || v.Evidence[1].Label != "The detector's scheduler check" ||
		v.Evidence[8].Label != "The detector's scheduler check" {
		t.Errorf("evidence = %d rows, error %q; want the investigator's 6 tool rows, the signal and the detector's two checks: "+
			"at detection and the rule's final check", len(v.Evidence), v.EvidenceError)
	}
	if r := v.RuleComparison; r == nil || r.AtDetection == nil || r.AtDecision == nil || r.AtDetection.EvidenceID != "E2" ||
		r.AtDecision.EvidenceID != "E9" || r.AtDecision.Outcome != OutcomePage || r.AtDecision.Requests != spikeReads ||
		r.AtDecision.Text != "At the decision, a fixed rule would page: 847 of 859 case requests have no signed job receipt." {
		t.Errorf("rule comparison = %+v, want a page at detection and at the decision", r)
	}
	if v.PageHold == nil || v.PageHold.Reason != cases.TriageDeadline {
		t.Errorf("page hold = %+v, want the first page released at the deadline", v.PageHold)
	}
	if d := v.Deliveries[0]; !strings.Contains(d.Symptom, "Investigation finished: this key may be misused") {
		t.Errorf("first page = %+v, want it to carry the checked finding", d)
	}
	if r := v.Jobs[0].Result; r == nil || len(r.Trace) != len(demoTrace()) || r.Usage == nil || r.Usage.ToolCalls != 6 {
		t.Errorf("job result = %+v, want the trace and the usage", r)
	}
	wantTechniques := []detect.Technique{
		{ID: "T1550.001", Name: "Use Alternate Authentication Material: Application Access Token"},
		{ID: "T1119", Name: "Automated Collection"},
	}
	if v.Confidence != "high" || len(v.ConfidenceReasons) != 4 || !slices.Equal(v.Techniques, wantTechniques) {
		t.Errorf("confidence %q %q, techniques %+v; want high and the read surge mapping", v.Confidence, v.ConfidenceReasons, v.Techniques)
	}
	_, _, body := h.operatorCall(http.MethodGet, "/v1/incidents/NW-42", "bearer "+operatorToken, "")
	if hasMarker(body) || strings.Contains(body, `"detail"`) {
		t.Errorf("the API shows the investigator's raw answer or trace details: %.300s", body)
	}
	found := false
	for _, e := range v.Timeline {
		if e.EvidenceID == "E6" && e.Source == "Scheduler" && strings.Contains(e.Text, "847 requests match no approved job") {
			found = true
		}
	}
	if !found {
		t.Errorf("timeline has no match_jobs entry from the evidence service: %+v", v.Timeline)
	}

	h.evidence.setDown(true)
	v = h.caseJSON("/v1/incidents/NW-42")
	if v.EvidenceError == "" || len(v.Evidence) != 0 {
		t.Errorf("evidence error %q with %d rows, want the outage named", v.EvidenceError, len(v.Evidence))
	}
	if v.Report == nil || len(v.Deliveries) != 1 || len(v.Jobs) != 1 || v.Title != "Suspected integration credential misuse" ||
		v.Confidence != "high" || len(v.Techniques) != 2 {
		t.Errorf("case without evidence = %+v, want everything else", v)
	}
	traced := false
	for _, e := range v.Timeline {
		if e.EvidenceID == "E6" && strings.Contains(e.Text, "as the investigator reports it") {
			traced = true
		}
		if strings.Contains(e.Text, "steal_data") {
			t.Errorf("timeline shows an unknown tool from the trace: %+v", e)
		}
	}
	if !traced {
		t.Errorf("timeline without evidence has no tool calls from the trace: %+v", v.Timeline)
	}

	status, _, body := h.operatorCall("GET", "/cases/NW-42", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.Contains(body, "The evidence service did not answer") {
		t.Errorf("case page without evidence = %d, want 200 that names the outage", status)
	}
}

func TestAcknowledgeKeepsInvestigating(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.clock.Advance(time.Minute)
	status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, `{"actor": "dana"}`)
	var first ActionResponse
	json.Unmarshal([]byte(body), &first)
	if status != http.StatusCreated || first.By != "dana" || !first.At.Equal(h.clock.Now()) || first.State != "investigating" {
		t.Fatalf("acknowledge = %d %s", status, body)
	}
	h.clock.Advance(time.Minute)
	status, _, body = h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, "")
	var again ActionResponse
	json.Unmarshal([]byte(body), &again)
	if status != http.StatusOK || again.By != "dana" || !again.At.Equal(first.At) {
		t.Errorf("repeat = %d %s, want the first acknowledgement", status, body)
	}
	if status, _, _ := h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, `{"actor": "a b"}`); status != http.StatusUnprocessableEntity {
		t.Errorf("bad actor = %d, want 422", status)
	}

	// The investigation still runs.
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	v := h.caseJSON("/v1/incidents/NW-42")
	if v.State != "needs_human" || v.Acknowledged == nil || v.Acknowledged.By != "dana" || v.Report == nil {
		t.Errorf("case = %s, acknowledged %+v; want the investigation finished and acknowledged", v.State, v.Acknowledged)
	}
}

func TestResolveClosesFingerprint(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken,
		`{"reason": "Owner reviewed the activity and recorded the decision", "actor": "dana"}`)
	var res ActionResponse
	json.Unmarshal([]byte(body), &res)
	if status != http.StatusOK || res.State != "resolved" || res.By != "dana" || res.ExportQueued {
		t.Fatalf("resolve = %d %s", status, body)
	}
	if status, _, _ := h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken, `{"reason": "again"}`); status != http.StatusConflict {
		t.Errorf("second resolve = %d, want 409", status)
	}
	if status, _, _ := h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, ""); status != http.StatusConflict {
		t.Errorf("acknowledge after resolve = %d, want 409", status)
	}

	next := minute.Add(5 * time.Minute)
	h.mustPost(readEvents("again", spikeReads, next, "region-1")...)
	h.clock.Set(next.Add(70 * time.Second))
	h.w.evaluateWindows(ctx)
	incs := h.incidents()
	if len(incs) != 2 || incs[0].State != cases.StateResolved || incs[1].CaseID() != "NW-43" || incs[1].State != cases.StateInvestigating {
		t.Fatalf("incidents = %+v, want NW-42 resolved and NW-43 open", incs)
	}
	status, _, body = h.operatorCall("GET", "/v1/incidents", "bearer "+operatorToken, "")
	var list struct{ Incidents []IncidentSummary }
	json.Unmarshal([]byte(body), &list)
	if status != http.StatusOK || len(list.Incidents) != 2 || list.Incidents[0].CaseID != "NW-43" {
		t.Errorf("list = %d %s, want NW-43 first", status, body)
	}
	if n := len(h.deliveries()); n != 2 {
		t.Errorf("deliveries = %d, want one page per case and no export", n)
	}
}

func TestResolveReasonValidation(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	tests := []struct {
		name, path, body string
		status           int
	}{
		{"no body", "/v1/incidents/NW-42/resolution", "", http.StatusUnprocessableEntity},
		{"no reason", "/v1/incidents/NW-42/resolution", `{"actor": "dana"}`, http.StatusUnprocessableEntity},
		{"blank reason", "/v1/incidents/NW-42/resolution", `{"reason": "   "}`, http.StatusUnprocessableEntity},
		{"too long", "/v1/incidents/NW-42/resolution", `{"reason": "` + strings.Repeat("é", 501) + `"}`, http.StatusUnprocessableEntity},
		{"control character", "/v1/incidents/NW-42/resolution", `{"reason": "done\u001b[2J"}`, http.StatusUnprocessableEntity},
		{"direction override", "/v1/incidents/NW-42/resolution", `{"reason": "done\u202e"}`, http.StatusUnprocessableEntity},
		{"unknown field", "/v1/incidents/NW-42/resolution", `{"reason": "done", "state": "open"}`, http.StatusBadRequest},
		{"not JSON", "/v1/incidents/NW-42/resolution", `reason=done`, http.StatusBadRequest},
		{"oversized", "/v1/incidents/NW-42/resolution", `{"reason": "` + strings.Repeat("a", 5000) + `"}`, http.StatusRequestEntityTooLarge},
		{"unknown case", "/v1/incidents/NW-7/resolution", `{"reason": "done"}`, http.StatusNotFound},
		{"bad case ID", "/v1/incidents/42/resolution", `{"reason": "done"}`, http.StatusNotFound},
		{"at the limit", "/v1/incidents/NW-42/resolution", `{"reason": "` + strings.Repeat("é", 500) + `"}`, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if status, _, body := h.operatorCall("POST", tt.path, "bearer "+operatorToken, tt.body); status != tt.status {
				t.Errorf("status = %d %.200s, want %d", status, body, tt.status)
			}
		})
	}
}

func TestExportQueuedOnResolveOnlyWithEmail(t *testing.T) {
	for _, export := range []string{"", config.ExportEmail} {
		t.Run("export="+export, func(t *testing.T) {
			h := reportedCase(t, false, func(c *config.Config) { c.Notifier.Export = export })
			h.clock.Advance(time.Minute)
			if status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, ""); status != http.StatusCreated {
				t.Fatalf("acknowledge = %d %s", status, body)
			}
			if n := len(h.deliveries()); n != 1 {
				t.Fatalf("deliveries after acknowledge = %d, want no export", n)
			}
			status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken, `{"reason": "Rotated the credential"}`)
			if status != http.StatusOK {
				t.Fatalf("resolve = %d %s", status, body)
			}
			resolvedAt := h.clock.Now()
			h.w.deliverDue(ctx)

			ds := h.deliveries()
			keys, exports := h.notifier.exported()
			if export == "" {
				if len(ds) != 1 || len(exports) != 0 {
					t.Errorf("deliveries %d, exports %d; want no export without email", len(ds), len(exports))
				}
				return
			}
			d := ds[len(ds)-1]
			if len(ds) != 2 || d.Kind != cases.KindExport || d.Destination != "email" || d.UpdateNo != 2 ||
				d.Status != cases.DeliveryAccepted || d.Provider != "resend" || d.ProviderRef != "4ef9a417-02e9-4d39-ad75-9611e0fcc33c" {
				t.Fatalf("export delivery = %+v", d)
			}
			if len(keys) != 1 || keys[0] != d.Key() || !strings.HasSuffix(keys[0], "/NW-42/2/email") {
				t.Errorf("export keys = %q, want the delivery key %q", keys, d.Key())
			}
			if len(exports) != 1 || len(exports[0]) != 4 || exports[0]["case_id"] != "NW-42" ||
				exports[0]["resolved_at"] != resolvedAt.UTC().Format(time.RFC3339Nano) ||
				exports[0]["case_link"] != h.cfg.Notifier.CaseLinkBase+"/NW-42" {
				t.Fatalf("exports = %v", exports)
			}
			md, err := base64.StdEncoding.DecodeString(exports[0]["content_base64"])
			if err != nil || !strings.HasPrefix(string(md), "# NW-42 Suspected integration credential misuse") ||
				!strings.Contains(string(md), "Rotated the credential") || hasMarker(string(md)) {
				t.Errorf("exported case file = %.300s (%v)", md, err)
			}
			if keys, _ := h.notifier.calls(); len(keys) != 1 {
				t.Errorf("pages = %d, want the export kept off the page route", len(keys))
			}
		})
	}
}

// The first export reaches the notifier, which may have sent the email, but
// the answer times out. The case changes before the retry. The retry must
// send the same bytes with the same key, or Resend refuses the key.
func TestExportRetrySendsTheStoredCaseFile(t *testing.T) {
	h := reportedCase(t, false, func(c *config.Config) {
		c.Notifier.Export = config.ExportEmail
		c.Notifier.Timeout = config.Duration(200 * time.Millisecond)
	})
	h.notifier.setExportRespond(func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			<-r.Context().Done()
			return
		}
		acceptExport(w)
	})
	if status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken,
		`{"reason": "Rotated the credential"}`); status != http.StatusOK {
		t.Fatalf("resolve = %d %s", status, body)
	}
	h.w.deliverDue(ctx)
	ds := h.deliveries()
	if d := ds[len(ds)-1]; d.Kind != cases.KindExport || d.Status != cases.DeliveryPending || d.Attempts != 1 ||
		!strings.Contains(d.LastError, "Client.Timeout") {
		t.Fatalf("export after a timeout = %+v, want pending as uncertain", d)
	}

	// The live data changes: a new render would show other evidence.
	h.evidence.setRows(demoRows(true))
	rerendered, _, err := h.w.caseFile(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(2 * time.Second)
	h.w.deliverDue(ctx)

	keys, exports := h.notifier.exported()
	if len(exports) != 2 || len(keys) != 2 || keys[0] != keys[1] {
		t.Fatalf("export keys = %q, want the same key twice", keys)
	}
	if !maps.Equal(exports[0], exports[1]) {
		t.Errorf("the retry sent a different request:\n%v\n%v", exports[0], exports[1])
	}
	first, err := base64.StdEncoding.DecodeString(exports[0]["content_base64"])
	if err != nil || !strings.Contains(string(first), "Rotated the credential") {
		t.Fatalf("first case file = %.200s, %v", first, err)
	}
	if bytes.Equal(first, rerendered) {
		t.Error("a new render equals the stored file, so this test cannot tell them apart")
	}
	if d := h.deliveries()[len(ds)-1]; d.Status != cases.DeliveryAccepted || d.Attempts != 2 {
		t.Errorf("export = %+v, want accepted on attempt 2", d)
	}
}

// resolveForExport resolves NW-42 with an export queued as update 2.
func (h *harness) resolveForExport() {
	h.t.Helper()
	status, _, body := h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken,
		`{"reason": "Rotated the credential"}`)
	if status != http.StatusOK || !strings.Contains(body, `"export_queued":true`) {
		h.t.Fatalf("resolve = %d %s, want the export queued", status, body)
	}
}

// storedCaseFile returns the case file that the export of NW-42 stored, or
// nil.
func (h *harness) storedCaseFile() []byte {
	h.t.Helper()
	db, err := sql.Open("sqlite", h.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	var payload []byte
	if err := db.QueryRowContext(ctx, `SELECT payload FROM deliveries WHERE kind = 'export' AND incident_id = 42`).
		Scan(&payload); err != nil {
		h.t.Fatal(err)
	}
	return payload
}

func exportedFile(t *testing.T, e map[string]string) string {
	t.Helper()
	file, err := base64.StdEncoding.DecodeString(e["content_base64"])
	if err != nil {
		t.Fatal(err)
	}
	return string(file)
}

// While the evidence service is down, an export attempt sends nothing and
// stores nothing, so the retries do not repeat a file without evidence. The
// attempt counts. Once the service is back, the next attempt sends the full
// file and stores it.
func TestExportWaitsForTheEvidenceService(t *testing.T) {
	h := reportedCase(t, false, func(c *config.Config) { c.Notifier.Export = config.ExportEmail })
	h.resolveForExport()
	h.evidence.setDown(true)
	h.w.deliverDue(ctx)

	if _, exports := h.notifier.exported(); len(exports) != 0 {
		t.Fatalf("exports = %d while the evidence service was down, want none", len(exports))
	}
	d := h.deliveries()[1]
	if d.Kind != cases.KindExport || d.Status != cases.DeliveryPending || d.Attempts != 1 ||
		!strings.Contains(d.LastError, "evidence service did not answer") {
		t.Fatalf("export = %+v, want pending after a counted attempt", d)
	}
	if file := h.storedCaseFile(); file != nil {
		t.Fatalf("stored case file = %.100q, want none while the evidence service was down", file)
	}

	h.evidence.setDown(false)
	h.clock.Advance(time.Minute)
	h.w.deliverDue(ctx)
	_, exports := h.notifier.exported()
	if len(exports) != 1 {
		t.Fatalf("exports = %d, want one once the evidence service is back", len(exports))
	}
	file := exportedFile(t, exports[0])
	if !strings.Contains(file, "| E8 | Provider notice | ok") || strings.Contains(file, evidenceMissingFromFile) {
		t.Errorf("case file = %.600s, want the evidence", file)
	}
	if stored := h.storedCaseFile(); string(stored) != file {
		t.Errorf("stored case file differs from the sent one")
	}
	if d := h.deliveries()[1]; d.Status != cases.DeliveryAccepted || d.Attempts != 2 {
		t.Errorf("export = %+v, want accepted on attempt 2", d)
	}
}

// When the evidence service stays down, the attempt after the waits stores
// and sends the file without evidence, once, and the file names what is
// missing, once, before the report.
func TestExportWithoutEvidenceGoesAfterTheWaits(t *testing.T) {
	h := reportedCase(t, false, func(c *config.Config) {
		c.Notifier.Export = config.ExportEmail
		c.Notifier.MaxAttempts = 5
	})
	h.resolveForExport()
	h.evidence.setDown(true)
	for range h.cfg.Notifier.MaxAttempts {
		h.w.deliverDue(ctx)
		h.clock.Advance(time.Minute)
	}

	_, exports := h.notifier.exported()
	if len(exports) != 1 {
		t.Fatalf("exports = %d, want one", len(exports))
	}
	// 5 attempts: 2 wait for the evidence service, and the third sends.
	if d := h.deliveries()[1]; d.Status != cases.DeliveryAccepted || d.Attempts != 3 {
		t.Errorf("export = %+v, want accepted on attempt 3", d)
	}
	file := exportedFile(t, exports[0])
	if !strings.HasPrefix(file, "# NW-42 Suspected integration credential misuse") || !strings.Contains(file, "Rotated the credential") {
		t.Errorf("case file = %.300s, want the case heading and the reason", file)
	}
	note := strings.Index(file, "Note: "+evidenceMissingFromFile)
	if note < 0 || note > strings.Index(file, "## Report") || strings.Count(file, evidenceMissingFromFile) != 1 ||
		!strings.Contains(file, "## Evidence\n\nNo evidence. The note at the top says why.") {
		t.Errorf("case file = %s\nwant the missing evidence named once, before the report", file)
	}
	if strings.Contains(file, "| E7 |") {
		t.Error("the case file holds evidence rows")
	}
	if stored := h.storedCaseFile(); string(stored) != file {
		t.Errorf("stored case file differs from the sent one")
	}
}

// The waits for the evidence service leave attempts for the notifier. With
// 3 attempts, the first waits, the second stores the file without evidence
// and meets a notifier error, and the third sends the stored file.
func TestExportKeepsNotifierAttemptsAfterTheWaits(t *testing.T) {
	h := reportedCase(t, false, func(c *config.Config) { c.Notifier.Export = config.ExportEmail })
	h.notifier.setExportRespond(func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		acceptExport(w)
	})
	h.resolveForExport()
	h.evidence.setDown(true)
	for range 2 {
		h.w.deliverDue(ctx)
		h.clock.Advance(time.Minute)
	}
	h.evidence.setDown(false)
	for range 2 {
		h.w.deliverDue(ctx)
		h.clock.Advance(time.Minute)
	}

	keys, exports := h.notifier.exported()
	if len(exports) != 2 || keys[0] != keys[1] || !maps.Equal(exports[0], exports[1]) {
		t.Fatalf("exports = %d with keys %q, want the same request twice", len(exports), keys)
	}
	if d := h.deliveries()[1]; d.Status != cases.DeliveryAccepted || d.Attempts != 3 {
		t.Errorf("export = %+v, want accepted on attempt 3", d)
	}
	if file := exportedFile(t, exports[1]); !strings.Contains(file, evidenceMissingFromFile) {
		t.Errorf("case file = %.600s, want the stored file without evidence", file)
	}
}

// The Markdown names missing evidence once, at the top, for a live view as
// for a case file.
func TestMarkdownNamesMissingEvidenceOnce(t *testing.T) {
	var b strings.Builder
	RenderMarkdown(&b, CaseView{CaseID: "NW-42", Title: "Integration read surge", EvidenceError: evidenceUnavailable})
	md := b.String()
	if strings.Count(md, evidenceUnavailable) != 1 || !strings.Contains(md, "\nNote: "+evidenceUnavailable) ||
		!strings.Contains(md, "## Evidence\n\nNo evidence. The note at the top says why.") {
		t.Errorf("markdown = %s\nwant the evidence note once, at the top", md)
	}
}

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run go test -run %s -update to create it", err, t.Name())
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file; run with -update after checking the change.\ngot:\n%s", name, got)
	}
}

func TestCasePageGolden(t *testing.T) {
	for _, tt := range []struct {
		name    string
		control bool
	}{{"attack", false}, {"control", true}} {
		t.Run(tt.name, func(t *testing.T) {
			h := reportedCase(t, tt.control)
			h.clock.Set(minute.Add(4 * time.Minute))
			if tt.control {
				h.operatorCall("POST", "/v1/incidents/NW-42/resolution", "bearer "+operatorToken,
					`{"reason": "The approved backfill explains the spike. Provider guidance reviewed.", "actor": "dana"}`)
			} else {
				h.operatorCall("POST", "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, `{"actor": "dana"}`)
			}
			status, _, page := h.operatorCall("GET", "/cases/NW-42", "basic "+operatorToken, "")
			if status != http.StatusOK {
				t.Fatalf("GET /cases/NW-42 = %d", status)
			}
			if hasMarker(page) {
				t.Error("the case page shows model reasoning")
			}
			if strings.Contains(page, "<script>") || !strings.Contains(page, "&lt;script&gt;") {
				t.Error("evidence text is not escaped")
			}
			for _, label := range []string{"Seen by the model", "Private", "Next step", "Impact"} {
				if !strings.Contains(page, label) {
					t.Errorf("the case page lacks %q", label)
				}
			}
			golden(t, "case_"+tt.name+".html", page)

			v, err := h.w.caseView(ctx, 42)
			if err != nil {
				t.Fatal(err)
			}
			var md, term strings.Builder
			RenderMarkdown(&md, v)
			if hasMarker(md.String()) || strings.Contains(md.String(), "<script>") {
				t.Error("the case file shows model reasoning or raw markup")
			}
			golden(t, "case_"+tt.name+".md", md.String())
			RenderTerminal(&term, v)
			golden(t, "case_"+tt.name+".txt", term.String())
			for name, view := range map[string]string{"page": page, "case file": md.String(), "terminal": term.String()} {
				for _, want := range []string{"confidence high", "T1550.001", "T1119", "It is not a finding"} {
					if name == "page" && want == "confidence high" {
						want = "confidence <strong>high</strong>"
					}
					if !strings.Contains(view, want) {
						t.Errorf("the %s lacks %q", name, want)
					}
				}
			}
		})
	}
}

func TestCasesPage(t *testing.T) {
	h := reportedCase(t, false)
	status, _, page := h.operatorCall("GET", "/cases", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.Contains(page, `href="/cases/NW-42"`) ||
		!strings.Contains(page, "Suspected integration credential misuse") {
		t.Errorf("GET /cases = %d\n%s", status, page)
	}
}

// A browser sends the stored password to every request for the origin. Only
// a cross-site navigation, such as the case link in an email, may pass.
func TestCasePagesRefuseCrossSiteSubresources(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	tests := []struct {
		site, mode string
		status     int
	}{
		{"cross-site", "navigate", http.StatusOK},
		{"cross-site", "no-cors", http.StatusForbidden},
		{"cross-site", "cors", http.StatusForbidden},
		{"cross-site", "", http.StatusForbidden},
		{"same-origin", "cors", http.StatusOK},
		{"none", "navigate", http.StatusOK},
		{"", "", http.StatusOK},
	}
	for _, tt := range tests {
		req, _ := http.NewRequest(http.MethodGet, h.operator.URL+"/cases/NW-42", nil)
		req.SetBasicAuth("anyone", operatorToken)
		if tt.site != "" {
			req.Header.Set("Sec-Fetch-Site", tt.site)
		}
		if tt.mode != "" {
			req.Header.Set("Sec-Fetch-Mode", tt.mode)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tt.status {
			t.Errorf("Sec-Fetch-Site %q, Sec-Fetch-Mode %q: status %d, want %d", tt.site, tt.mode, resp.StatusCode, tt.status)
		}
	}
}
