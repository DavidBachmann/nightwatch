package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// shapeGroupJSON is one group of a compare_response_shape window, with a
// response at each offset.
func shapeGroupJSON(kind string, rows *int, offsets []int) map[string]any {
	per := [][2]int{}
	for _, o := range offsets {
		if n := len(per); n > 0 && per[n-1][0] == o {
			per[n-1][1]++
			continue
		}
		per = append(per, [2]int{o, 1})
	}
	return map[string]any{"kind": kind, "rows": rows, "responses": len(offsets),
		"first_at": signalStart, "last_at": signalEnd, "per_second": per}
}

func spread(first, last, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = first + i*(last-first+1)/n
	}
	return out
}

func every(step float64, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = int(float64(i) * step)
	}
	return out
}

// vendorShape is the answer for the vendor key: 12 reads of 20 records in
// the earlier minute, and in the signal minute regular reads of 20 records
// beside single-record reads from second 20 to second 29.
func vendorShape(t *testing.T, regular, burst int, inBurst []int) json.RawMessage {
	t.Helper()
	earlierRegular := every(5, 12)
	currentRegular := every(60/float64(regular), regular)
	raw, err := json.Marshal(map[string]any{
		"interval_seconds": 60, "bucket_seconds": 1,
		"earlier": map[string]any{"start": signalStart.Add(-60e9), "end": signalStart, "responses": 12,
			"groups":          []any{shapeGroupJSON("rows", new(20), earlierRegular)},
			"regular_offsets": earlierRegular, "regular_offsets_truncated": false},
		"current": map[string]any{"start": signalStart, "end": signalEnd, "responses": regular + burst,
			"groups":          []any{shapeGroupJSON("rows", new(1), spread(20, 29, burst)), shapeGroupJSON("rows", new(20), currentRegular)},
			"regular_offsets": currentRegular, "regular_offsets_truncated": false},
		"pattern": map[string]any{"regular_rows": 20, "regular_earlier": 12, "regular_current": regular,
			"new_rows": 1, "new_responses": burst, "new_first_offset": 20, "new_last_offset": 29, "new_span_seconds": 10,
			"regular_in_new_span": len(inBurst), "regular_in_new_span_offsets": inBurst},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// vendorFacts are the facts of the vendor key case without job history:
// match_jobs answered missing, so attribution is unknown.
func vendorFacts(t *testing.T, regular, burst int, inBurst []int) Facts {
	t.Helper()
	signal := Signal{EvidenceID: "E1", IntegrationRef: "partner-feed", WindowStart: signalStart, WindowEnd: signalEnd,
		ObservedRequests: regular + burst, ExpectedRequests: 12, RegionsObserved: 1, RegionsExpected: 1}
	activity, _ := json.Marshal(map[string]int{"observed_requests": regular + burst, "expected_requests": 12,
		"regions_observed": 1, "regions_expected": 1})
	return BuildFacts(signal, []EvidenceItem{
		{EvidenceID: "E2", Tool: ToolMatchJobs, WindowStart: signalStart, WindowEnd: signalEnd, Status: "missing",
			Coverage: "none", ErrorCode: "job_source_not_connected", Data: json.RawMessage(`{}`)},
		{EvidenceID: "E3", Tool: ToolCompareActivity, WindowStart: signalStart, WindowEnd: signalEnd, Status: "ok",
			Coverage: "complete", Data: activity},
		{EvidenceID: "E4", Tool: ToolSummarizeExposure, WindowStart: signalStart, WindowEnd: signalEnd, Status: "ok",
			Coverage: "partial", Data: json.RawMessage(`{"distinct_records":null,"rows_returned":930,"duplicate_rows":null,"counting_method":"rows_only"}`)},
		{EvidenceID: "E5", Tool: ToolCheckAdvisory, WindowStart: signalStart, WindowEnd: signalEnd, Status: "ok",
			Coverage: "complete", Data: json.RawMessage(`{"applies":false}`)},
		{EvidenceID: "E6", Tool: ToolCompareResponseShape, WindowStart: signalStart, WindowEnd: signalEnd, Status: "ok",
			Coverage: "complete", Data: vendorShape(t, regular, burst, inBurst)},
	})
}

// vendorReport describes the 490 single-record reads beside 22 larger
// reads with measured numbers only, and leaves approval unknown.
func vendorReport() Report {
	return Report{
		Assessment: AssessmentInsufficientEvidence,
		Summary: "The credential made 512 successful reads in one minute against a usual 12. " +
			"A second pattern of 490 single-record reads appeared beside 22 larger reads.",
		Observations: []Observation{
			{Text: "490 reads of 1 record each arrived in 10 seconds, from second 20 to second 29.", Evidence: []string{"E6"}},
			{Text: "22 reads of 20 records continued, and 3 of them fell inside the burst at 03:41:21.", Evidence: []string{"E6"}},
			{Text: "No job history is connected, so approval is unknown.", Evidence: []string{"E2"}},
		},
		Hypotheses: []Hypothesis{
			{Text: "A second client on the same key read 490 records one at a time.", Status: HypothesisOpen, Evidence: []string{"E6"},
				WouldDistinguish: "The partner's own request log for the key."},
			{Text: "An approved job that no connected source reports made the single-record reads.", Status: HypothesisOpen,
				Evidence: []string{"E2"}, WouldDistinguish: "A job history for the credential."},
		},
		Unknowns: []string{"Who sent the single-record reads."},
		RecommendedAction: Action{Type: ActionPreserveAndEscalate, Rationale: "Approval of the new reads is unknown.",
			Impact: "A person reviews the case.", Evidence: []string{"E3", "E6"}},
		Attribution: Attribution{Coverage: CoverageNone},
		Source:      SourceModel,
	}
}

func TestShapeFactFromTheResult(t *testing.T) {
	f := vendorFacts(t, 22, 490, []int{21, 24, 27})
	s := f.Shape
	if s == nil {
		t.Fatal("no shape fact")
	}
	if s.EvidenceID != "E6" || s.Responses != 512 || s.EarlierResponses != 12 || *s.RegularRows != 20 || s.RegularEarlier != 12 ||
		s.RegularCurrent != 22 || *s.NewRows != 1 || s.NewResponses != 490 || s.NewSpanSeconds != 10 || *s.RegularInNewSpan != 3 ||
		!slices.Equal(s.RegularInNewSpanOffsets, []int{21, 24, 27}) || len(s.NewPerSecond) != 10 || len(s.RegularOffsets) != 22 {
		t.Errorf("shape = %+v", s)
	}
	if f.Jobs != nil || !slices.Contains(f.Missing, ToolMatchJobs) {
		t.Errorf("jobs = %+v, missing = %v; a missing match_jobs answer is no fact", f.Jobs, f.Missing)
	}
}

func TestShapeFactRejectsDataThatContradictsItself(t *testing.T) {
	good := string(vendorShape(t, 22, 490, []int{21, 24, 27}))
	for name, bad := range map[string]string{
		"pattern count differs from its group":    strings.Replace(good, `"new_responses":490`, `"new_responses":500`, 1),
		"groups do not add up":                    strings.Replace(good, `"responses":512`, `"responses":500`, 1),
		"overlap above the regular count":         strings.Replace(good, `"regular_in_new_span":3`, `"regular_in_new_span":23`, 1),
		"span does not match its offsets":         strings.Replace(good, `"new_span_seconds":10`, `"new_span_seconds":12`, 1),
		"regular group not in the earlier window": strings.Replace(good, `"regular_rows":20`, `"regular_rows":7`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bad == good {
				t.Fatal("the edit changed nothing")
			}
			items := []EvidenceItem{{EvidenceID: "E6", Tool: ToolCompareResponseShape, WindowStart: signalStart, WindowEnd: signalEnd,
				Status: "ok", Data: json.RawMessage(bad)}}
			if f := BuildFacts(Signal{EvidenceID: "E1", WindowStart: signalStart, WindowEnd: signalEnd}, items); f.Shape != nil {
				t.Errorf("shape = %+v, want no fact", f.Shape)
			}
		})
	}
}

func TestShapeFactNeedsTheSignalWindow(t *testing.T) {
	items := []EvidenceItem{{EvidenceID: "E6", Tool: ToolCompareResponseShape, WindowStart: signalStart.Add(-60e9), WindowEnd: signalEnd,
		Status: "ok", Data: vendorShape(t, 22, 490, nil)}}
	f := BuildFacts(Signal{EvidenceID: "E1", WindowStart: signalStart, WindowEnd: signalEnd}, items)
	if f.Shape != nil || !slices.Contains(f.EvidenceIDs, "E6") {
		t.Errorf("shape = %+v, ids = %v; a result for another window stays citable but is no fact", f.Shape, f.EvidenceIDs)
	}
}

// TestValidateAcceptsUnusualActivityWhileApprovalIsUnknown: without job
// history, a report may describe the second pattern with the checked
// numbers, and it may not call the activity misuse.
func TestValidateAcceptsUnusualActivityWhileApprovalIsUnknown(t *testing.T) {
	f := vendorFacts(t, 22, 490, []int{21, 24, 27})
	if ps := Validate(vendorReport(), f); ps != nil {
		t.Fatalf("problems = %v", ps)
	}
	r := vendorReport()
	r.Assessment, r.RecommendedAction.Type = AssessmentSuspectedMisuse, ActionReviewSuspension
	if ps := Validate(r, f); !slices.Contains(fields(ps), "assessment") {
		t.Errorf("problems = %v, want an assessment problem: missing job history never makes suspected misuse", ps)
	}
	r = vendorReport()
	r.Attribution = Attribution{MatchedRequests: 0, UnmatchedRequests: 490, Coverage: CoverageComplete}
	if ps := Validate(r, f); !slices.Contains(fields(ps), "attribution") {
		t.Errorf("problems = %v, want an attribution problem", ps)
	}
}

// TestValidateRejectsNumbersThatNoResultHolds: the check counted 490
// single-record reads, so a report that says 500 fails, and so does the
// usual 12 subtracted from 512.
func TestValidateRejectsNumbersThatNoResultHolds(t *testing.T) {
	f := vendorFacts(t, 22, 490, []int{21, 24, 27})
	cases := []struct {
		name  string
		edit  func(r *Report)
		field string
		quote string
	}{
		{"500 single-record reads", func(r *Report) {
			r.Observations[0].Text = "500 reads of 1 record each arrived in 10 seconds."
		}, "observations[0].text", "states 500"},
		{"usual count subtracted in the summary", func(r *Report) {
			r.Summary = "The credential made 512 reads against a usual 12, so 500 reads were unauthorized."
		}, "summary", "states 500"},
		{"a share instead of a count", func(r *Report) {
			r.Observations[1].Text = "About 96% of the reads returned a single record."
		}, "observations[1].text", "states 96"},
		{"a decimal", func(r *Report) {
			r.Observations[0].Text = "490 single-record reads arrived in 9.98 seconds."
		}, "observations[0].text", "states 9.98"},
		{"a hypothesis with an invented count", func(r *Report) {
			r.Hypotheses[0].Text = "A second client read 1,000 records one at a time."
		}, "hypotheses[0].text", "states 1,000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := vendorReport()
			tc.edit(&r)
			ps := Validate(r, f)
			i := slices.IndexFunc(ps, func(p Problem) bool { return p.Field == tc.field })
			if i < 0 || !strings.Contains(ps[i].Message, tc.quote) {
				t.Fatalf("problems = %v, want %s with %q", ps, tc.field, tc.quote)
			}
		})
	}
}

// TestValidateChecksNumbersOnlyWithAShapeResult keeps the reports of the
// earlier prompts as they were: without a compare_response_shape fact, no
// number rule applies.
func TestValidateChecksNumbersOnlyWithAShapeResult(t *testing.T) {
	r := validReport()
	r.Observations[1].Text = "Successful responses returned about 99% of the dataset."
	if ps := Validate(r, attackFacts()); ps != nil {
		t.Fatalf("problems = %v", ps)
	}
}

func TestNumbersIn(t *testing.T) {
	for in, want := range map[string][]string{
		"512 reads against 12, from 84,291 records":       {"512", "12", "84,291"},
		"E6 and R1 and J12 hold no number":                nil,
		"at 03:41:20 UTC on 2026-12-27":                   nil,
		"490/512 reads, seconds 20-29":                    nil,
		"through crm-01 and sync_2":                       nil,
		"9.98 seconds, 96% and 40x":                       {"9.98", "96"},
		"500 reads. 12 more (22) and the 20-record reads": {"500", "12", "22", "20"},
		"a 1,0000 count stays two numbers: 1 and 0000":    {"1", "0000", "1", "0000"},
		"no digits at all":                                nil,
	} {
		if got := numbersIn(in); !slices.Equal(got, want) {
			t.Errorf("numbersIn(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDeterministicPassesTheNumberRule: the rule-based report states only
// fact numbers, so it passes with a compare_response_shape fact too.
func TestDeterministicPassesTheNumberRule(t *testing.T) {
	f := vendorFacts(t, 22, 490, []int{21, 24, 27})
	if ps := Validate(Deterministic(f), f); ps != nil {
		t.Fatalf("problems = %v", ps)
	}
}
