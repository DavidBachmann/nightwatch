package evidence

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// marker appears in every operator-only value in these tests.
const marker = "LEAKMARK"

const markerScope = marker + "-scope"

// forbidden lists the strings no tool response may carry. Job kinds cannot
// hold the marker, so they are listed by value.
var forbidden = []string{marker, receipt.KindBackfill, receipt.KindScheduledSync}

func writeMarkerFixtures(t *testing.T, minute time.Time) string {
	t.Helper()
	dir := t.TempDir()
	identities := fmt.Sprintf(`{"credentials":[{
		"credential_ref": %q, "status": "active", "created_days_ago": 183,
		"scopes": ["%[2]s-scope-read"],
		"scope_changes": [{"at": %q, "added": ["%[2]s-scope-write"], "removed": ["%[2]s-scope-old"]}],
		"last_rotated_days_ago": 30}]}`, testCredential, marker, minute.Add(10*time.Second).Format(time.RFC3339))
	deployments := fmt.Sprintf(`{"services":[{"service":"analytics","releases":[
		{"release_ref": "%[1]s-rel-old", "deployed_at": "-72h", "image_digest": "sha256:%[1]s-old"},
		{"release_ref": "%[1]s-rel-new", "deployed_at": %q, "image_digest": "sha256:%[1]s-new"}]}]}`,
		marker, minute.Add(20*time.Second).Format(time.RFC3339))
	for name, body := range map[string]string{identitiesFile: identities, deploymentsFile: deployments} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// markerHarness has marker fixtures, a marker baseline region and a marker
// dataset scope. Its clock is five minutes after the demo minute.
func markerHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, func(c *Config) {
		c.FixturesDir = writeMarkerFixtures(t, demoMinute)
		c.Credentials[0].ExpectedRegions = []string{"fly-" + marker + "-iad"}
		c.Credentials[0].DatasetScope = markerScope
	})
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	return h
}

// markerReceipts builds n receipts in the demo minute. Region, request and
// record refs all carry the marker. With listed false, record_refs is null.
func markerReceipts(n int, regions []string, listed bool) ([]responseReceiptJSON, []string) {
	var out []responseReceiptJSON
	var refs []string
	for i := range n {
		ref := fmt.Sprintf("%s-req-%d", marker, i)
		refs = append(refs, ref)
		rc := responseReceiptJSON{
			RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration,
			RegionRef: regions[i%len(regions)], ObservedAt: demoMinute.Add(time.Duration(i) * 100 * time.Millisecond),
			Outcome: outcomeSuccess,
		}
		if listed {
			rc.RecordRefs = []string{fmt.Sprintf("%s-rec-%d", marker, i), marker + "-rec-shared"}
		}
		out = append(out, rc)
	}
	return out, refs
}

func markerRegions(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("fly-%s-%02d", marker, i)
	}
	return out
}

func markerJob(kind, id string, refs []string) receipt.Receipt {
	var r receipt.Receipt
	if kind == receipt.KindBackfill {
		r = backfillReceipt(marker+"-job-"+id, demoMinute, refs)
	} else {
		r = syncReceipt(demoMinute, refs)
		r.JobID = marker + "-job-" + id
	}
	r.ApprovedBy, r.DatasetScope = marker+"-approver-"+id, markerScope
	return r
}

func (h *harness) postMarkerAdvisory(id string, w window) {
	h.t.Helper()
	advisory := map[string]any{
		"advisory_ref": marker + "-adv-" + id, "provider": marker + "-provider", "product": marker + "-product",
		"integration_refs": []string{testIntegration},
		"window_start":     w.Start, "window_end": w.End,
		"issued_at": demoMinute.Add(-time.Hour), "title": marker + "-title-" + id, "body": marker + "-body-" + id,
	}
	if status, body := h.do("POST", "/v1/advisories", testDetectorToken, advisory); status != http.StatusOK {
		h.t.Fatalf("post advisory = %d %s", status, body)
	}
}

func assertNoMarkers(t *testing.T, label string, raw []byte) {
	t.Helper()
	for _, f := range forbidden {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(f)) {
			t.Errorf("%s contains %q: %s", label, f, raw)
		}
	}
}

// TestStrictProjectionDoesNotLeak fills every operator-only value with a
// marker and checks that no tool response carries one.
func TestStrictProjectionDoesNotLeak(t *testing.T) {
	h := markerHarness(t)
	w := minuteWindow(demoMinute)
	receipts, refs := markerReceipts(6, []string{"fly-" + marker + "-iad", "fly-" + marker + "-ams", "fly-" + marker + "-sin"}, true)
	h.postReceipts(receipts)
	h.mustPostJobReceipt(markerJob(receipt.KindScheduledSync, "sync", refs[:3]))
	h.mustPostJobReceipt(markerJob(receipt.KindBackfill, "backfill", refs[3:]))
	h.postMarkerAdvisory("1", window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Hour)})
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", w)

	calls := []struct {
		tool string
		args any
		want string
	}{
		{"get_identity_history", map[string]any{"credential_ref": testCredential}, statusOK},
		{"compare_activity", windowArgs(w), statusOK},
		{"get_deployment", map[string]any{"at": demoMinute.Add(30 * time.Second)}, statusOK},
		{"match_jobs", windowArgs(w), statusOK},
		{"summarize_exposure", windowArgs(w), statusOK},
		{"check_advisory", map[string]any{"integration_ref": testIntegration, "window_start": w.Start, "window_end": w.End}, statusOK},
		{"compare_activity", windowArgs(window{Start: w.Start.Add(-time.Hour), End: w.End}), statusOK},
		{toolCompareResponseShape, windowArgs(w), statusOK},
		{"match_jobs", map[string]any{"window_start": marker}, statusInvalid},
		{"get_identity_history", map[string]any{"credential_ref": "cred-99"}, statusDenied},
	}
	for _, c := range calls {
		res := h.tool(token, "NW-42", c.tool, c.args)
		if res.Status != c.want {
			t.Errorf("%s: status %s, want %s: %s", c.tool, res.Status, c.want, res.Raw)
		}
		assertNoMarkers(t, c.tool+" response", res.Raw)
	}

	// The operator projection must carry the real values, or this test
	// proves nothing.
	status, body := h.do("GET", "/v1/cases/NW-42/evidence", testDetectorToken, nil)
	if status != http.StatusOK {
		t.Fatalf("operator list = %d", status)
	}
	for _, want := range []string{
		"fly-" + marker + "-ams", marker + "-job-backfill", marker + "-approver-sync", `"job_kind":"backfill"`,
		marker + "-title-1", marker + "-body-1", marker + "-provider", "sha256:" + marker + "-new",
		marker + "-rel-new", marker + "-rec-", marker + "-scope-write",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("operator projection lacks %q", want)
		}
	}
}

// TestStrictProjectionDoesNotLeakInGapBranches runs each branch that adds a
// gap or truncates a list, with markers in every operator-only value.
func TestStrictProjectionDoesNotLeakInGapBranches(t *testing.T) {
	w := minuteWindow(demoMinute)
	type call struct {
		tool      string
		args      any
		status    string
		gap       string
		truncated bool
	}
	scenarios := []struct {
		name  string
		setup func(h *harness)
		calls []call
	}{
		{
			name: "partial coverage",
			setup: func(h *harness) {
				receipts, refs := markerReceipts(6, markerRegions(3), true)
				h.postReceipts(receipts)
				r := markerJob(receipt.KindScheduledSync, "partial", refs[:3])
				r.CoverageThrough = demoMinute.Add(30 * time.Second)
				r.SignedAt = demoMinute.Add(31 * time.Second)
				h.mustPostJobReceipt(r)
			},
			calls: []call{{"match_jobs", windowArgs(w), statusOK, codeCoveragePartial, false}},
		},
		{
			name: "no coverage",
			setup: func(h *harness) {
				receipts, _ := markerReceipts(6, markerRegions(3), true)
				h.postReceipts(receipts)
			},
			calls: []call{{"match_jobs", windowArgs(w), statusOK, codeCoverageNone, false}},
		},
		{
			name: "rows only",
			setup: func(h *harness) {
				receipts, _ := markerReceipts(4, markerRegions(2), false)
				h.postReceipts(receipts)
			},
			calls: []call{
				{"summarize_exposure", windowArgs(w), statusOK, codeRecordRefsMissing, false},
				{"summarize_exposure", windowArgs(w), statusOK, codeRowCountMissing, false},
			},
		},
		{
			name: "two advisories",
			setup: func(h *harness) {
				h.postMarkerAdvisory("1", window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Hour)})
				h.postMarkerAdvisory("2", window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(30 * time.Second)})
			},
			calls: []call{{"check_advisory", windowArgs(w), statusAmbiguous, codeSeveralAdvisories, false}},
		},
		{
			name:  "time outside the grant",
			setup: func(*harness) {},
			calls: []call{
				{"get_deployment", map[string]any{"at": demoMinute.Add(-time.Hour)}, statusOK, codeTimeClamped, false},
				{"get_deployment", map[string]any{"at": w.End}, statusOK, codeTimeClamped, false},
			},
		},
		{
			name: "more than twenty regions and jobs",
			setup: func(h *harness) {
				receipts, refs := markerReceipts(25, markerRegions(25), true)
				h.postReceipts(receipts)
				for i, ref := range refs {
					h.mustPostJobReceipt(markerJob(receipt.KindBackfill, fmt.Sprintf("many-%02d", i), []string{ref}))
				}
			},
			calls: []call{
				{"compare_activity", windowArgs(w), statusOK, "", true},
				{"match_jobs", windowArgs(w), statusOK, "", true},
			},
		},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			h := markerHarness(t)
			sc.setup(h)
			h.postSignal("NW-42", demoSignal(demoMinute))
			token := h.grant("NW-42", w)
			for _, c := range sc.calls {
				res := h.tool(token, "NW-42", c.tool, c.args)
				if res.Status != c.status || res.Truncated != c.truncated || (c.gap != "" && !res.hasGap(c.gap)) {
					t.Errorf("%s: status %s truncated %v, want %s %v with gap %q: %s",
						c.tool, res.Status, res.Truncated, c.status, c.truncated, c.gap, res.Raw)
				}
				for _, g := range res.Gaps {
					if g.Detail != gapDetail(g.Code) {
						t.Errorf("%s: gap %s has detail %q, want the fixed text", c.tool, g.Code, g.Detail)
					}
				}
				assertNoMarkers(t, c.tool+" response", res.Raw)
			}
		})
	}
}
