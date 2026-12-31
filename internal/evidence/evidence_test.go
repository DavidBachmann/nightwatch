package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// smallCase registers NW-42 for the demo minute with n receipts and returns
// a grant for the minute.
func smallCase(t *testing.T, h *harness, n int) (token string, refs []string) {
	t.Helper()
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	receipts, refs := receiptsAt(demoMinute, "req", n)
	h.postReceipts(receipts)
	h.postSignal("NW-42", demoSignal(demoMinute))
	return h.grant("NW-42", minuteWindow(demoMinute)), refs
}

func matchJobs(t *testing.T, h *harness, token string) (toolResponse, matchJobsStrict) {
	t.Helper()
	res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	var m matchJobsStrict
	res.data(t, &m)
	return res, m
}

func TestMatchJobsPartialCoverage(t *testing.T) {
	h := newHarness(t)
	token, refs := smallCase(t, h, 4)
	r := syncReceipt(demoMinute, refs[:2])
	r.CoverageThrough = demoMinute.Add(30 * time.Second)
	h.mustPostJobReceipt(r)

	res, m := matchJobs(t, h, token)
	if res.Coverage != coveragePartial || m.Coverage != coveragePartial {
		t.Errorf("coverage = %s / %s, want partial", res.Coverage, m.Coverage)
	}
	if m.MatchedRequests != 2 || m.UnmatchedRequests != 2 {
		t.Errorf("matched %d unmatched %d, want 2 and 2", m.MatchedRequests, m.UnmatchedRequests)
	}
	if !res.hasGap("scheduler_coverage_partial") {
		t.Errorf("gaps = %+v, want scheduler_coverage_partial", res.Gaps)
	}
}

func TestMatchJobsNoCoverage(t *testing.T) {
	t.Run("no scheduler receipts", func(t *testing.T) {
		h := newHarness(t)
		token, _ := smallCase(t, h, 3)
		res, m := matchJobs(t, h, token)
		if res.Coverage != coverageNone || m.Coverage != coverageNone || m.MatchedRequests != 0 || m.UnmatchedRequests != 3 {
			t.Errorf("match_jobs = %s", res.Raw)
		}
		if !res.hasGap("scheduler_coverage_none") {
			t.Errorf("gaps = %+v, want scheduler_coverage_none", res.Gaps)
		}
	})
	t.Run("coverage ends before the window", func(t *testing.T) {
		h := newHarness(t)
		token, _ := smallCase(t, h, 3)
		earlier := demoMinute.Add(-10 * time.Minute)
		h.mustPostJobReceipt(syncReceipt(earlier, []string{"old-1"}))
		res, m := matchJobs(t, h, token)
		if m.Coverage != coverageNone || !res.hasGap("scheduler_coverage_none") {
			t.Errorf("match_jobs = %s", res.Raw)
		}
	})
}

func TestMatchJobsRequiresSameCredentialScopeAndWindow(t *testing.T) {
	h := newHarness(t)
	token, refs := smallCase(t, h, 3)

	wrongCred := backfillReceipt("backfill-wrong-cred", demoMinute, refs)
	wrongCred.CredentialRef = "cred-99"
	wrongScope := backfillReceipt("backfill-wrong-scope", demoMinute, refs)
	wrongScope.DatasetScope = "billing.records"
	wrongWindow := backfillReceipt("backfill-wrong-window", demoMinute.Add(time.Minute), refs)
	for _, r := range []receipt.Receipt{wrongCred, wrongScope, wrongWindow} {
		h.mustPostJobReceipt(r)
	}

	res, m := matchJobs(t, h, token)
	if m.MatchedRequests != 0 || m.UnmatchedRequests != 3 || len(m.JobRefs) != 0 {
		t.Errorf("match_jobs = %s, want nothing matched", res.Raw)
	}
	if m.Coverage != coverageComplete {
		t.Errorf("coverage = %s, want complete", m.Coverage)
	}
}

func TestBadSchedulerSignatureIsRejected(t *testing.T) {
	h := newHarness(t)
	token, refs := smallCase(t, h, 3)
	r := backfillReceipt("backfill-forged", demoMinute, refs)

	t.Run("signed by another key", func(t *testing.T) {
		other := h.schedulerKey
		h.schedulerKey = otherKey()
		defer func() { h.schedulerKey = other }()
		if status, body := h.postJobReceipt(r); status != http.StatusUnprocessableEntity {
			t.Errorf("status = %d %s, want 422", status, body)
		}
	})
	t.Run("field changed after signing", func(t *testing.T) {
		tampered, err := receipt.SignEnvelope(h.schedulerKey, r)
		if err != nil {
			t.Fatal(err)
		}
		changed := r
		changed.RequestRefs = append([]string{"req-extra"}, r.RequestRefs...)
		other, err := receipt.SignEnvelope(h.schedulerKey, changed)
		if err != nil {
			t.Fatal(err)
		}
		tampered.Payload = other.Payload
		if status, body := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, tampered); status != http.StatusUnprocessableEntity {
			t.Errorf("status = %d %s, want 422", status, body)
		}
	})

	_, m := matchJobs(t, h, token)
	if m.MatchedRequests != 0 || m.UnmatchedRequests != 3 || m.Coverage != coverageNone {
		t.Errorf("match_jobs = %+v, a rejected receipt must never count", m)
	}
	h.flush()
	if n := h.refusalCount("POST /v1/scheduler/receipts", codeBadSignature); n != 2 {
		t.Errorf("refusal summaries count %d bad signatures, want 2", n)
	}
}

func TestJobReceiptDuplicateAndConflict(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	r := syncReceipt(demoMinute, []string{"req-1"})
	h.mustPostJobReceipt(r)

	status, body := h.postJobReceipt(r)
	if status != http.StatusOK || !strings.Contains(string(body), "duplicate") {
		t.Errorf("repeat = %d %s, want 200 duplicate", status, body)
	}
	r.RequestRefs = []string{"req-1", "req-2"}
	if status, body := h.postJobReceipt(r); status != http.StatusConflict || !strings.Contains(string(body), codeReceiptConflict) {
		t.Errorf("changed receipt = %d %s, want 409 receipt_conflict", status, body)
	}
}

func TestExposureCountsDuplicates(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	base := responseReceiptJSON{CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad", Outcome: outcomeSuccess}
	at := func(ref string, sec int, records ...string) responseReceiptJSON {
		r := base
		// A listed response with no records sends [], not null.
		r.RequestRef, r.ObservedAt, r.RecordRefs = ref, demoMinute.Add(time.Duration(sec)*time.Second), append([]string{}, records...)
		return r
	}
	failed := at("req-failed", 4, "rec-x", "rec-y")
	failed.Outcome = "error"
	other := at("req-other-cred", 5, "rec-z")
	other.CredentialRef = "cred-99"
	h.postReceipts([]responseReceiptJSON{
		at("req-1", 1, "rec-a", "rec-b", "rec-c"),
		at("req-2", 2, "rec-b", "rec-c", "rec-d"),
		at("req-3", 3, "rec-a", "rec-a"),
		at("req-empty", 6),
		failed,
		other,
		at("req-outside", 61, "rec-q"),
	})
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	res := h.tool(token, "NW-42", "summarize_exposure", windowArgs(minuteWindow(demoMinute)))
	var e exposureStrict
	res.data(t, &e)
	if e.CountingMethod != countingDistinct || res.Coverage != coverageComplete {
		t.Errorf("method %s coverage %s, want distinct and complete", e.CountingMethod, res.Coverage)
	}
	if e.DistinctRecords == nil || *e.DistinctRecords != 4 || e.RowsReturned != 8 || e.DuplicateRows == nil || *e.DuplicateRows != 4 {
		t.Errorf("exposure = %s, want 4 distinct, 8 rows, 4 duplicates", res.Data)
	}
}

func TestExposureRowsOnlyWhenRecordRefsAreNull(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	rows := 100
	h.postReceipts([]responseReceiptJSON{
		{RequestRef: "req-1", CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: demoMinute, Outcome: outcomeSuccess, RecordRefs: []string{"rec-a", "rec-b"}},
		{RequestRef: "req-2", CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: demoMinute.Add(time.Second), Outcome: outcomeSuccess, RowCount: &rows},
		{RequestRef: "req-3", CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
			ObservedAt: demoMinute.Add(2 * time.Second), Outcome: outcomeSuccess},
	})
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	res := h.tool(token, "NW-42", "summarize_exposure", windowArgs(minuteWindow(demoMinute)))
	var e exposureStrict
	res.data(t, &e)
	if e.CountingMethod != countingRowsOnly || e.DistinctRecords != nil || e.DuplicateRows != nil || e.RowsReturned != 102 {
		t.Errorf("exposure = %s, want rows_only with 102 rows and null distinct", res.Data)
	}
	if res.Coverage != coveragePartial || !res.hasGap("record_refs_missing") || !res.hasGap("row_count_missing") {
		t.Errorf("coverage %s gaps %+v", res.Coverage, res.Gaps)
	}
	if !strings.Contains(string(res.Data), `"distinct_records":null`) {
		t.Errorf("data %s must carry distinct_records as null", res.Data)
	}
}

func TestEvidenceIDsAreSequentialPerCase(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))

	if id := h.postSignal("NW-42", demoSignal(demoMinute)); id != "E1" {
		t.Fatalf("first signal = %s, want E1", id)
	}
	token := h.grant("NW-42", minuteWindow(demoMinute))
	for i, want := range []string{"E2", "E3"} {
		if res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute))); res.EvidenceID != want {
			t.Errorf("call %d evidence id = %s, want %s", i, res.EvidenceID, want)
		}
	}
	if id := h.postSignal("NW-42", demoSignal(demoMinute)); id != "E1" {
		t.Errorf("repeated signal = %s, want the existing E1", id)
	}
	if id := h.postSignal("NW-43", demoSignal(demoMinute)); id != "E1" {
		t.Errorf("other case signal = %s, want its own E1", id)
	}
	if id := h.postSignal("NW-42", demoSignal(demoMinute.Add(time.Minute))); id != "E4" {
		t.Errorf("new window signal = %s, want E4", id)
	}
	// An invalid call still records a numbered gap.
	if res := h.tool(token, "NW-42", "match_jobs", map[string]any{"window_start": "yesterday"}); res.Status != statusInvalid || res.EvidenceID != "E5" {
		t.Errorf("invalid call = %s, want invalid with E5", res.Raw)
	}

	other := demoSignal(demoMinute.Add(2 * time.Minute))
	other.CredentialRef = "cred-99"
	if status, _ := h.do("POST", "/v1/cases/NW-42/signals", testDetectorToken, other); status != http.StatusUnprocessableEntity {
		t.Errorf("unconfigured credential = %d, want 422", status)
	}
	other = demoSignal(demoMinute.Add(2 * time.Minute))
	other.IntegrationRef = "billing-sync"
	if status, body := h.do("POST", "/v1/cases/NW-42/signals", testDetectorToken, other); status != http.StatusConflict || !strings.Contains(string(body), codeCaseConflict) {
		t.Errorf("signal for another integration = %d %s, want 409 case_conflict", status, body)
	}
	changed := demoSignal(demoMinute)
	changed.ObservedRequests = 900
	if status, body := h.do("POST", "/v1/cases/NW-42/signals", testDetectorToken, changed); status != http.StatusConflict || !strings.Contains(string(body), codeSignalConflict) {
		t.Errorf("changed repeat signal = %d %s, want 409 signal_conflict", status, body)
	}
}

func TestGrantForOneCaseCannotQueryAnother(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	h.postSignal("NW-43", demoSignal(demoMinute))
	tokenA := h.grant("NW-42", minuteWindow(demoMinute))

	res := h.tool(tokenA, "NW-43", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	if res.HTTPStatus != http.StatusForbidden || res.Status != statusDenied || res.ErrorCode != "case_mismatch" || res.EvidenceID != "" {
		t.Errorf("cross-case call = %d %s", res.HTTPStatus, res.Raw)
	}
	if n := h.evidenceCount(t, "NW-43"); n != 1 {
		t.Errorf("NW-43 has %d evidence rows, want only its signal", n)
	}
}

func TestToolOutsideGrantIsDenied(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.Tools = []string{"compare_activity"} })

	res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))
	if res.HTTPStatus != http.StatusForbidden || res.Status != statusDenied || res.ErrorCode != "tool_not_granted" {
		t.Errorf("ungranted tool = %d %s", res.HTTPStatus, res.Raw)
	}
	if res.EvidenceID != "E2" || string(res.Data) != "{}" {
		t.Errorf("denial must record evidence E2 with empty data: %s", res.Raw)
	}

	operatorToken := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.Role = "operator" })
	if res := h.tool(operatorToken, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute))); res.ErrorCode != "role_not_allowed" {
		t.Errorf("non-investigator role = %s", res.Raw)
	}

	expired := h.grant("NW-42", minuteWindow(demoMinute), func(c *grant.Claims) { c.ExpiresAt = h.clock.Now() })
	if res := h.tool(expired, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute))); res.HTTPStatus != http.StatusForbidden || res.ErrorCode != "grant_expired" {
		t.Errorf("expired grant = %d %s", res.HTTPStatus, res.Raw)
	}
	if res := h.tool(testDetectorToken, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute))); res.HTTPStatus != http.StatusForbidden || res.ErrorCode != "grant_invalid" {
		t.Errorf("the detector token as grant = %d %s", res.HTTPStatus, res.Raw)
	}
}

func TestWindowIsClampedToGrant(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	inside, _ := receiptsAt(demoMinute, "in", 3)
	before, _ := receiptsAt(demoMinute.Add(-time.Minute), "before", 5)
	h.postReceipts(append(inside, before...))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	wide := window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Hour)}
	res := h.tool(token, "NW-42", "compare_activity", windowArgs(wide))
	var a activityStrict
	res.data(t, &a)
	if a.ObservedRequests != 3 || a.ExpectedRequests != 12 {
		t.Errorf("clamped activity = %+v, want only the 3 requests in the grant window", a)
	}
	if !res.hasGap("window_clamped") {
		t.Errorf("gaps = %+v, want window_clamped", res.Gaps)
	}

	status, body := h.do("GET", "/v1/cases/NW-42/evidence/"+res.EvidenceID, testDetectorToken, nil)
	if status != http.StatusOK {
		t.Fatalf("operator read = %d %s", status, body)
	}
	var row struct {
		Request struct {
			Effective scopedWindow `json:"effective"`
		} `json:"request"`
	}
	if err := json.Unmarshal(body, &row); err != nil {
		t.Fatal(err)
	}
	if eff := row.Request.Effective; !eff.Clamped || !eff.Window.Start.Equal(demoMinute) || !eff.Requested.Start.Equal(wide.Start) {
		t.Errorf("recorded clamp = %+v", eff)
	}

	outside := window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(-30 * time.Minute)}
	if res := h.tool(token, "NW-42", "compare_activity", windowArgs(outside)); res.Status != statusDenied || res.ErrorCode != "window_outside_grant" {
		t.Errorf("window outside the grant = %s", res.Raw)
	}
}

func TestGrantCannotReadOperatorRoutes(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	for _, path := range []string{"/v1/cases/NW-42/evidence", "/v1/cases/NW-42/evidence/E1"} {
		if status, body := h.do("GET", path, token, nil); status != http.StatusUnauthorized {
			t.Errorf("GET %s with a grant = %d %s, want 401", path, status, body)
		}
		if status, _ := h.do("GET", path, testReceiptToken, nil); status != http.StatusForbidden {
			t.Errorf("GET %s with a receipt token = %d, want 403", path, status)
		}
		if status, _ := h.do("GET", path, testDetectorToken, nil); status != http.StatusOK {
			t.Errorf("GET %s with the detector token = %d, want 200", path, status)
		}
	}
	if n := h.countAudit(t, actionOperatorRead, "", ""); n != 1 {
		t.Errorf("audit has %d single operator reads, want 1", n)
	}
	if n := h.countAudit(t, actionOperatorReadBatch, "", ""); n != 1 {
		t.Errorf("audit has %d list operator reads, want 1", n)
	}
}

func TestIngestRejectsBadInput(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	valid := func() map[string]any {
		return map[string]any{
			"request_ref": "req-1", "credential_ref": testCredential, "integration_ref": testIntegration,
			"region_ref": "fly-iad", "observed_at": now.Format(time.RFC3339), "outcome": "success",
			"record_refs": []string{"rec-1"},
		}
	}
	batch := func(edit func(map[string]any)) map[string]any {
		r := valid()
		edit(r)
		return map[string]any{"receipts": []any{r}}
	}

	cases := []struct {
		name   string
		token  string
		body   any
		status int
	}{
		{"no token", "", batch(func(map[string]any) {}), http.StatusUnauthorized},
		{"unknown token", "nope", batch(func(map[string]any) {}), http.StatusUnauthorized},
		{"wrong caller", testDetectorToken, batch(func(map[string]any) {}), http.StatusForbidden},
		{"unknown field", testReceiptToken, batch(func(r map[string]any) { r["cookie"] = "x" }), http.StatusUnprocessableEntity},
		{"bad timestamp", testReceiptToken, batch(func(r map[string]any) { r["observed_at"] = "03:41" }), http.StatusUnprocessableEntity},
		{"future timestamp", testReceiptToken, batch(func(r map[string]any) { r["observed_at"] = now.Add(time.Hour).Format(time.RFC3339) }), http.StatusUnprocessableEntity},
		{"missing field", testReceiptToken, batch(func(r map[string]any) { delete(r, "region_ref") }), http.StatusUnprocessableEntity},
		{"row count mismatch", testReceiptToken, batch(func(r map[string]any) { r["row_count"] = 5 }), http.StatusUnprocessableEntity},
		{"empty batch", testReceiptToken, map[string]any{"receipts": []any{}}, http.StatusUnprocessableEntity},
		{"not json", testReceiptToken, "{", http.StatusBadRequest},
		{"oversized", testReceiptToken, strings.Repeat(" ", maxBodyBytes+1), http.StatusRequestEntityTooLarge},
	}
	for _, c := range cases {
		if status, body := h.do("POST", "/v1/receipts", c.token, c.body); status != c.status {
			t.Errorf("%s: status = %d %s, want %d", c.name, status, body, c.status)
		}
	}

	status, body := h.do("POST", "/v1/receipts", testReceiptToken, batch(func(map[string]any) {}))
	if status != http.StatusOK || string(body) != `{"accepted":1,"duplicates":0}` {
		t.Errorf("valid batch = %d %s", status, body)
	}
	status, body = h.do("POST", "/v1/receipts", testReceiptToken, batch(func(map[string]any) {}))
	if status != http.StatusOK || string(body) != `{"accepted":0,"duplicates":1}` {
		t.Errorf("repeated batch = %d %s", status, body)
	}

	badSignal := demoSignal(demoMinute)
	badSignal.WindowEnd = badSignal.WindowStart
	if status, _ := h.do("POST", "/v1/cases/NW-42/signals", testDetectorToken, badSignal); status != http.StatusUnprocessableEntity {
		t.Errorf("inverted signal window = %d, want 422", status)
	}
	if status, _ := h.do("POST", "/v1/cases/NW%2042/signals", testDetectorToken, demoSignal(demoMinute)); status != http.StatusUnprocessableEntity {
		t.Errorf("bad case id = %d, want 422", status)
	}
}

func TestDemoFixturesAndAdvisory(t *testing.T) {
	h := newHarness(t)
	loadedAt := h.clock.Now()
	h.clock.Set(loadedAt.Add(2 * time.Minute))
	attackMinute := loadedAt.Add(-time.Minute).Truncate(time.Minute)
	w := minuteWindow(attackMinute)
	h.postSignal("NW-42", demoSignal(attackMinute))
	token := h.grant("NW-42", w)

	var id identityStrict
	h.tool(token, "NW-42", "get_identity_history", map[string]any{"credential_ref": testCredential}).data(t, &id)
	if id.AgeDays != 183 || id.Status != "active" || id.ScopeChangesInWindow != 0 || id.LastRotatedDays != nil {
		t.Errorf("identity = %+v, want 183 days, active, no changes, never rotated", id)
	}
	if res := h.tool(token, "NW-42", "get_identity_history", map[string]any{"credential_ref": "cred-99"}); res.ErrorCode != "credential_not_in_case" {
		t.Errorf("other credential = %s", res.Raw)
	}

	var d deploymentStrict
	at := attackMinute.Add(30 * time.Second)
	h.tool(token, "NW-42", "get_deployment", map[string]any{"at": at}).data(t, &d)
	wantAge := int(at.Sub(loadedAt.Add(-72*time.Hour)) / time.Minute)
	if d.ReleasesInWindow != 0 || d.LastReleaseAgeMinutes == nil || *d.LastReleaseAgeMinutes != wantAge || d.ReleaseRef == nil || *d.ReleaseRef != "D1" {
		t.Errorf("deployment = %+v, want no release in window, age %d, D1", d, wantAge)
	}

	advisory := map[string]any{
		"advisory_ref": "PROV-2026-001", "provider": "Example Analytics", "product": "Sync API",
		"integration_refs": []string{testIntegration},
		"window_start":     attackMinute.Add(-2 * time.Hour), "window_end": attackMinute.Add(time.Hour),
		"issued_at": attackMinute.Add(-time.Hour), "title": "Token exposure", "body": "Rotate tokens.",
	}
	if status, body := h.do("POST", "/v1/advisories", testDetectorToken, advisory); status != http.StatusOK {
		t.Fatalf("post advisory = %d %s", status, body)
	}
	if status, body := h.do("POST", "/v1/advisories", testDetectorToken, advisory); status != http.StatusOK || !strings.Contains(string(body), "replaced") {
		t.Errorf("reload advisory = %d %s", status, body)
	}
	var adv advisoryStrict
	h.tool(token, "NW-42", "check_advisory", map[string]any{
		"integration_ref": testIntegration, "window_start": w.Start, "window_end": w.End,
	}).data(t, &adv)
	if adv.AdvisoryRef == nil || *adv.AdvisoryRef != "A1" || !adv.Applies || adv.OverlapMinutes != 1 ||
		adv.IssuedBeforeWindow == nil || !*adv.IssuedBeforeWindow {
		t.Errorf("advisory = %+v", adv)
	}
	if res := h.tool(token, "NW-42", "check_advisory", map[string]any{
		"integration_ref": "billing-sync", "window_start": w.Start, "window_end": w.End,
	}); res.ErrorCode != "integration_not_in_case" {
		t.Errorf("other integration = %s", res.Raw)
	}
}

func TestToolBeforeSignalIsDeniedWithoutEvidence(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	token := h.grant("NW-99", minuteWindow(demoMinute), func(c *grant.Claims) { c.Tools = []string{"compare_activity"} })
	for _, tool := range []string{"match_jobs", "compare_activity"} {
		res := h.tool(token, "NW-99", tool, windowArgs(minuteWindow(demoMinute)))
		if res.HTTPStatus != http.StatusForbidden || res.Status != statusDenied || res.ErrorCode != codeCaseNotFound || res.EvidenceID != "" {
			t.Errorf("%s before signal = %d %s", tool, res.HTTPStatus, res.Raw)
		}
	}
	var cases int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM cases`).Scan(&cases); err != nil {
		t.Fatal(err)
	}
	if n := h.evidenceCount(t, "NW-99"); n != 0 || cases != 0 {
		t.Errorf("calls before the signal left %d evidence rows and %d cases", n, cases)
	}
	if id := h.postSignal("NW-99", demoSignal(demoMinute)); id != "E1" {
		t.Errorf("signal after refused calls = %s, want E1", id)
	}
}

func TestAuditAndEvidenceAreAppendOnly(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))
	res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute)))

	var fields string
	var bytes int
	var jti string
	err := h.svc.store.read.QueryRow(`SELECT fields, response_bytes, grant_jti FROM audit
		WHERE action = ? AND evidence_id = ?`, actionToolCall, res.EvidenceID).Scan(&fields, &bytes, &jti)
	if err != nil {
		t.Fatal(err)
	}
	if fields != `["coverage","job_refs","matched_requests","unmatched_requests"]` || bytes != len(res.Raw) || jti != "jti-NW-42" {
		t.Errorf("audit row = fields %s, bytes %d (body %d), jti %s", fields, bytes, len(res.Raw), jti)
	}

	for _, stmt := range []string{
		`UPDATE audit SET status = 'x'`,
		`DELETE FROM audit`,
		`UPDATE evidence SET strict = '{}'`,
		`DELETE FROM evidence`,
	} {
		if _, err := h.svc.store.write.Exec(stmt); err == nil {
			t.Errorf("%s succeeded", stmt)
		}
	}
}

func TestHealth(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	if status, body := h.do("GET", "/v1/health", testDetectorToken, nil); status != http.StatusOK ||
		string(body) != `{"status":"ok","latest_receipt_at":null,"coverage_through":null}` {
		t.Errorf("empty health = %d %s", status, body)
	}
	receipts, refs := receiptsAt(demoMinute, "req", 2)
	h.postReceipts(receipts)
	h.mustPostJobReceipt(syncReceipt(demoMinute, refs))

	if status, body := h.do("GET", "/healthz", "", nil); status != http.StatusOK || string(body) != `{"status":"ok"}` {
		t.Errorf("unauthenticated health = %d %s, want status only", status, body)
	}
	if status, _ := h.do("GET", "/v1/health", "", nil); status != http.StatusUnauthorized {
		t.Errorf("detail health without a token = %d, want 401", status)
	}
	_, body := h.do("GET", "/v1/health", testDetectorToken, nil)
	want := fmt.Sprintf(`{"status":"ok","latest_receipt_at":%q,"coverage_through":%q}`,
		demoMinute.Add(time.Second).Format(time.RFC3339), demoMinute.Add(time.Minute).Format(time.RFC3339))
	if string(body) != want {
		t.Errorf("health = %s, want %s", body, want)
	}
}

func (h *harness) evidenceCount(t *testing.T, caseID string) int {
	t.Helper()
	var n int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM evidence WHERE case_id = ?`, caseID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// countAudit counts audit rows for action. With a path, it counts only rows
// whose detail has that value at the JSON path.
func (h *harness) countAudit(t *testing.T, action, path, value string) int {
	t.Helper()
	var n int
	var err error
	if path == "" {
		err = h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&n)
	} else {
		err = h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ? AND json_extract(detail, ?) = ?`, action, path, value).Scan(&n)
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConcurrentCallsGetDistinctSequentialIDs(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	const calls = 20
	ids := make(chan string, calls)
	var wg sync.WaitGroup
	for range calls {
		wg.Go(func() {
			ids <- h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute))).EvidenceID
		})
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	for n := 2; n <= calls+1; n++ {
		if !seen[evidenceID(n)] {
			t.Errorf("missing %s; got %v", evidenceID(n), seen)
		}
	}
}

func TestStoreReopensExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	for range 2 {
		st, err := openStore(context.Background(), path, demoMinute)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		var mode string
		if err := st.read.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
			t.Errorf("journal_mode = %q, %v; want wal", mode, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
