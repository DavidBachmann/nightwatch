package report

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func probeSignal() Signal {
	return Signal{EvidenceID: "E1", IntegrationRef: "analytics-sync", WindowStart: signalStart, WindowEnd: signalEnd,
		ObservedRequests: 42, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1}
}

func item(id, tool string, start, end time.Time, status, coverage, data string) EvidenceItem {
	return EvidenceItem{EvidenceID: id, Tool: tool, WindowStart: start, WindowEnd: end, Status: status,
		Coverage: coverage, Data: json.RawMessage(data)}
}

// signalItems are the three required results for the signal window of the
// attack minute.
func signalItems() []EvidenceItem {
	return []EvidenceItem{
		item("E2", ToolMatchJobs, signalStart, signalEnd, "ok", "complete",
			`{"matched_requests":12,"unmatched_requests":30,"coverage":"complete","job_refs":["J1"]}`),
		item("E3", ToolSummarizeExposure, signalStart, signalEnd, "ok", "complete",
			`{"distinct_records":114,"rows_returned":120,"duplicate_rows":6,"counting_method":"distinct_record_refs"}`),
		item("E4", ToolCheckAdvisory, signalStart, signalEnd, "ok", "complete",
			`{"advisory_ref":"A1","applies":true,"overlap_minutes":1,"issued_before_window":true}`),
	}
}

func TestBuildFactsFromSignalWindowResults(t *testing.T) {
	items := append(signalItems(),
		item("E5", ToolIdentityHistory, time.Time{}, time.Time{}, "ok", "complete",
			`{"age_days":183,"status":"active","scope_changes_in_window":0,"last_rotated_days":null}`),
		item("E6", ToolGetDeployment, time.Time{}, time.Time{}, "ok", "complete",
			`{"releases_in_window":0,"last_release_age_minutes":4320,"release_ref":"D1"}`),
		item("E7", ToolCompareActivity, signalStart, signalEnd, "ok", "complete",
			`{"observed_requests":42,"expected_requests":12,"regions_observed":4,"regions_expected":1,"new_region_refs":["R1"]}`),
	)
	f := BuildFacts(probeSignal(), items)
	if !slices.Equal(f.EvidenceIDs, []string{"E1", "E2", "E3", "E4", "E5", "E6", "E7"}) || f.Missing != nil {
		t.Fatalf("ids %v, missing %v", f.EvidenceIDs, f.Missing)
	}
	if *f.Jobs != (Jobs{EvidenceID: "E2", Matched: 12, Unmatched: 30, Coverage: CoverageComplete}) {
		t.Errorf("jobs = %+v", f.Jobs)
	}
	if f.Exposure.EvidenceID != "E3" || *f.Exposure.DistinctRecords != 114 || f.Exposure.RowsReturned != 120 {
		t.Errorf("exposure = %+v", f.Exposure)
	}
	if *f.Advisory != (Advisory{EvidenceID: "E4", Applies: true}) {
		t.Errorf("advisory = %+v", f.Advisory)
	}
	if *f.Identity != (Identity{EvidenceID: "E5", AgeDays: 183, Status: "active"}) || f.Deployment.EvidenceID != "E6" {
		t.Errorf("identity %+v, deployment %+v", f.Identity, f.Deployment)
	}
	if *f.Activity != (Activity{EvidenceID: "E7", Observed: 42, Expected: 12, RegionsObserved: 4, RegionsExpected: 1}) {
		t.Errorf("activity = %+v", f.Activity)
	}
}

func TestBuildFactsIgnoresResultsThatAreNotFacts(t *testing.T) {
	jobs := `{"matched_requests":4,"unmatched_requests":0,"coverage":"complete"}`
	cases := map[string]EvidenceItem{
		"narrow window":       item("E2", ToolMatchJobs, signalStart.Add(30*time.Second), signalEnd, "ok", "complete", jobs),
		"wider window":        item("E2", ToolMatchJobs, signalStart.Add(-time.Minute), signalEnd, "ok", "complete", jobs),
		"unknown window":      item("E2", ToolMatchJobs, time.Time{}, time.Time{}, "ok", "complete", jobs),
		"ambiguous":           item("E2", ToolMatchJobs, signalStart, signalEnd, "ambiguous", "complete", jobs),
		"denied":              item("E2", ToolMatchJobs, signalStart, signalEnd, "denied", "not_applicable", jobs),
		"missing":             item("E2", ToolMatchJobs, signalStart, signalEnd, "missing", "none", `{}`),
		"coverage mismatch":   item("E2", ToolMatchJobs, signalStart, signalEnd, "ok", "partial", jobs),
		"unknown coverage":    item("E2", ToolMatchJobs, signalStart, signalEnd, "ok", "most", `{"matched_requests":4,"coverage":"most"}`),
		"negative count":      item("E2", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `{"matched_requests":-1,"coverage":"complete"}`),
		"data does not parse": item("E2", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `[1,2]`),
	}
	for name, it := range cases {
		t.Run(name, func(t *testing.T) {
			f := BuildFacts(probeSignal(), []EvidenceItem{it})
			if f.Jobs != nil {
				t.Errorf("jobs fact = %+v", f.Jobs)
			}
			if !slices.Contains(f.EvidenceIDs, "E2") {
				t.Errorf("E2 must stay citable: %v", f.EvidenceIDs)
			}
			if !slices.Contains(f.Missing, ToolMatchJobs) {
				t.Errorf("missing = %v", f.Missing)
			}
		})
	}
}

func TestBuildFactsKeepsTheLatestSignalWindowResult(t *testing.T) {
	items := append(signalItems(),
		item("E5", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `{"matched_requests":42,"unmatched_requests":0,"coverage":"complete"}`),
		item("E6", ToolMatchJobs, signalStart.Add(30*time.Second), signalEnd, "ok", "complete", `{"matched_requests":4,"unmatched_requests":0,"coverage":"complete"}`),
		item("E7", ToolCheckAdvisory, signalStart, signalEnd, "ambiguous", "complete", `{"advisory_ref":"A2","applies":true}`),
	)
	f := BuildFacts(probeSignal(), items)
	if f.Jobs.EvidenceID != "E5" || f.Jobs.Matched != 42 {
		t.Errorf("jobs = %+v, want E5", f.Jobs)
	}
	if *f.Advisory != (Advisory{EvidenceID: "E7", Applies: true, Several: true}) {
		t.Errorf("advisory = %+v", f.Advisory)
	}
}

// The three probes below once let a model-chosen window stand in for the
// signal window.

func TestNarrowWindowCannotAttributeTheSignal(t *testing.T) {
	items := signalItems()
	items[0] = item("E2", ToolMatchJobs, signalStart.Add(30*time.Second), signalEnd, "ok", "complete",
		`{"matched_requests":4,"unmatched_requests":0,"coverage":"complete","job_refs":["J1"]}`)
	f := BuildFacts(probeSignal(), items)
	r := validReport()
	r.Assessment = AssessmentAttributed
	r.RecommendedAction.Type = ActionReviewProviderGuidance
	r.Attribution = Attribution{MatchedRequests: 4, Coverage: CoverageComplete}
	got := fields(Validate(r, f))
	if !slices.Contains(got, "attribution") || !slices.Contains(got, "assessment") {
		t.Errorf("a narrow window attributed the signal: %v", got)
	}
}

func TestNarrowWindowCannotAttributeTheFallback(t *testing.T) {
	items := signalItems()
	items[0] = item("E2", ToolMatchJobs, signalStart.Add(30*time.Second), signalEnd, "ok", "complete",
		`{"matched_requests":4,"unmatched_requests":0,"coverage":"complete","job_refs":["J1"]}`)
	f := BuildFacts(probeSignal(), items)
	r := Deterministic(f)
	if r.Assessment != AssessmentInsufficientEvidence || r.Attribution != (Attribution{Coverage: CoverageNone}) {
		t.Errorf("deterministic report from a narrow window = %s %+v", r.Assessment, r.Attribution)
	}
	if ps := Validate(r, f); ps != nil {
		t.Errorf("problems = %v", ps)
	}
}

func TestEmptyWindowCannotClearTheSignal(t *testing.T) {
	items := signalItems()
	items[0] = item("E2", ToolMatchJobs, signalStart.Add(50*time.Second), signalEnd, "ok", "complete",
		`{"matched_requests":0,"unmatched_requests":0,"coverage":"complete","job_refs":[]}`)
	f := BuildFacts(probeSignal(), items)
	r := validReport()
	r.Assessment = AssessmentNoIssueObserved
	r.RecommendedAction.Type = ActionReviewProviderGuidance
	r.Attribution = Attribution{Coverage: CoverageComplete}
	got := fields(Validate(r, f))
	if !slices.Contains(got, "assessment") {
		t.Errorf("an empty window cleared the signal: %v", got)
	}

	// The same empty result for the signal window itself contradicts the
	// signal, so only insufficient_evidence passes.
	items[0].WindowStart = signalStart
	f = BuildFacts(probeSignal(), items)
	r.Attribution = f.attribution()
	if got := fields(Validate(r, f)); !slices.Contains(got, "assessment") {
		t.Errorf("no requests in the evidence cleared a loud signal: %v", got)
	}
}

func TestBuildFactsPicksTheHighestEvidenceNumber(t *testing.T) {
	low := item("E5", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `{"matched_requests":42,"unmatched_requests":0,"coverage":"complete"}`)
	high := item("E12", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `{"matched_requests":12,"unmatched_requests":30,"coverage":"complete"}`)
	broken := item("E13", ToolMatchJobs, signalStart, signalEnd, "ok", "complete", `{"matched_requests":"many"}`)
	for name, items := range map[string][]EvidenceItem{
		"in order":     {low, high, broken},
		"out of order": {broken, high, low},
	} {
		f := BuildFacts(probeSignal(), items)
		if f.Jobs == nil || f.Jobs.EvidenceID != "E12" {
			t.Errorf("%s: jobs = %+v, want E12", name, f.Jobs)
		}
	}
}
