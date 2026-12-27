package evidence

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestDemoAttackAndControl replays the demo minute twice. The runs differ
// only in one signed backfill receipt, and match_jobs must tell them apart.
func TestDemoAttackAndControl(t *testing.T) {
	h := newHarness(t)
	attackMinute, controlMinute := demoMinute, demoMinute.Add(time.Hour)
	attack := newDemoTraffic(attackMinute, "attack")
	control := newDemoTraffic(controlMinute, "control")
	h.clock.Set(controlMinute.Add(5 * time.Minute))

	h.postReceipts(attack.receipts)
	h.postReceipts(control.receipts)
	h.mustPostJobReceipt(syncReceipt(attackMinute, attack.syncRefs))
	h.mustPostJobReceipt(syncReceipt(controlMinute, control.syncRefs))
	h.mustPostJobReceipt(backfillReceipt("backfill-7", controlMinute, control.crawlRefs))

	runs := []struct {
		caseID    string
		minute    time.Time
		matched   int
		unmatched int
		jobs      int
	}{
		{"NW-42", attackMinute, 12, 847, 1},
		{"NW-43", controlMinute, 859, 0, 2},
	}
	for _, run := range runs {
		t.Run(run.caseID, func(t *testing.T) {
			if id := h.postSignal(run.caseID, demoSignal(run.minute)); id != "E1" {
				t.Fatalf("signal evidence id = %s, want E1", id)
			}
			w := minuteWindow(run.minute)
			token := h.grant(run.caseID, w)

			res := h.tool(token, run.caseID, "match_jobs", windowArgs(w))
			if res.HTTPStatus != http.StatusOK || res.EvidenceID != "E2" || res.Coverage != coverageComplete || len(res.Gaps) != 0 {
				t.Fatalf("match_jobs envelope = %s", res.Raw)
			}
			var m matchJobsStrict
			res.data(t, &m)
			if m.MatchedRequests != run.matched || m.UnmatchedRequests != run.unmatched || m.Coverage != coverageComplete {
				t.Errorf("match_jobs = %+v, want matched %d unmatched %d complete", m, run.matched, run.unmatched)
			}
			if len(m.JobRefs) != run.jobs || m.JobRefs[0] != "J1" {
				t.Errorf("job_refs = %v, want %d refs starting at J1", m.JobRefs, run.jobs)
			}

			var a activityStrict
			h.tool(token, run.caseID, "compare_activity", windowArgs(w)).data(t, &a)
			want := activityStrict{ObservedRequests: 859, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1,
				NewRegionRefs: []string{"R1", "R2", "R3"}}
			if !slices.Equal(a.NewRegionRefs, want.NewRegionRefs) || a.ObservedRequests != want.ObservedRequests ||
				a.ExpectedRequests != want.ExpectedRequests || a.RegionsObserved != want.RegionsObserved ||
				a.RegionsExpected != want.RegionsExpected {
				t.Errorf("compare_activity = %+v, want %+v", a, want)
			}

			// 84,291 crawl records, 4 retried pages of 100 and 240 sync rows
			// that repeat crawl records.
			var e exposureStrict
			h.tool(token, run.caseID, "summarize_exposure", windowArgs(w)).data(t, &e)
			if e.CountingMethod != countingDistinct || e.DistinctRecords == nil || *e.DistinctRecords != 84291 ||
				e.RowsReturned != 84931 || e.DuplicateRows == nil || *e.DuplicateRows != 640 {
				t.Errorf("summarize_exposure = %+v", e)
			}
		})
	}
}
