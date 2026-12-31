package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

func v7(turn int, need string) *client.Origin {
	return &client.Origin{Turn: turn, Initiator: "model", Need: need, Prompt: investigator.PromptExpert}
}

func perSecondOf(offsets []int) [][2]int {
	out := [][2]int{}
	for _, o := range offsets {
		if n := len(out); n > 0 && out[n-1][0] == o {
			out[n-1][1]++
			continue
		}
		out = append(out, [2]int{o, 1})
	}
	return out
}

func shapeGroup(rows int, offsets []int) map[string]any {
	return map[string]any{"kind": "rows", "rows": rows, "responses": len(offsets), "first_at": sigStart, "last_at": sigEnd,
		"per_second": perSecondOf(offsets)}
}

func evenly(first, last, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = first + i*(last-first+1)/n
	}
	return out
}

// shapeAnswer is a compare_response_shape answer: 12 reads of 20 records
// in the earlier minute, and in the signal minute the regular reads at
// regular, burst single-record reads from second 20 to second 29, and wide
// reads of 100 records spread over the minute.
func shapeAnswer(regular []int, burst, wide int) map[string]any {
	var inSpan []int
	for _, o := range regular {
		if o >= 20 && o <= 29 {
			inSpan = append(inSpan, o)
		}
	}
	groups := []any{shapeGroup(1, evenly(20, 29, burst))}
	if wide > 0 {
		groups = append(groups, shapeGroup(100, evenly(0, 59, wide)))
	}
	if len(regular) > 0 {
		groups = append(groups, shapeGroup(20, regular))
	}
	earlier := evenly(0, 59, 12)
	return map[string]any{
		"interval_seconds": 60, "bucket_seconds": 1,
		"earlier": map[string]any{"start": sigStart.Add(-time.Minute), "end": sigStart, "responses": 12,
			"groups": []any{shapeGroup(20, earlier)}, "regular_offsets": earlier, "regular_offsets_truncated": false},
		"current": map[string]any{"start": sigStart, "end": sigEnd, "responses": len(regular) + burst + wide,
			"groups": groups, "regular_offsets": regular, "regular_offsets_truncated": false},
		"pattern": map[string]any{"regular_rows": 20, "regular_earlier": 12, "regular_current": len(regular),
			"new_rows": 1, "new_responses": burst, "new_first_offset": 20, "new_last_offset": 29, "new_span_seconds": 10,
			"regular_in_new_span": len(inSpan), "regular_in_new_span_offsets": append([]int{}, inSpan...)},
	}
}

func shapeRow(n int, o *client.Origin, answer map[string]any) client.OperatorEvidence {
	return with(ledgerRow(n, report.ToolCompareResponseShape, o, 12*time.Second), strictOf(answer))
}

// The vendor key's minute when the usual reads go on through the burst,
// and when they stop before it.
var (
	continuing = shapeAnswer(evenly(0, 59, 12), 500, 0)
	stopped    = shapeAnswer([]int{0, 5, 10, 15}, 500, 0)
)

// Under expert.v7, compare_response_shape is the model's choice, and a call
// of it in a later turn credits the investigator. The same call under a
// prompt that does not offer it never credits.
func TestV7ShapeCallIsTheModelsChoice(t *testing.T) {
	const mj, ca = report.ToolMatchJobs, report.ToolCompareActivity
	inv := running(t, ledgerRow(2, mj, v7(1, "required"), 5*time.Second), ledgerRow(3, ca, v7(1, "required"), 5*time.Second),
		shapeRow(4, v7(2, "optional"), continuing))
	headings, calls := origins(inv)
	if inv.Chosen != 1 || fmt.Sprint(headings) != "[First checks Follow-up - 1 chosen by the investigator]" ||
		fmt.Sprint(calls) != "[match_jobs:first compare_activity:first compare_response_shape:chosen]" {
		t.Errorf("chosen %d, headings %v, calls %v", inv.Chosen, headings, calls)
	}
	if c := inv.Batches[1].Calls[0]; c.Need != "chosen by the investigator" ||
		c.Question != "Did the usual reads stop, or did a second pattern appear beside them?" ||
		c.Label != "Compared the timing and size of responses" {
		t.Errorf("shape call = %+v", c)
	}

	inv = running(t, ledgerRow(2, mj, v6(1, "required"), 5*time.Second), shapeRow(3, v6(2, "optional"), continuing))
	if _, calls := origins(inv); inv.Chosen != 0 || fmt.Sprint(calls) != "[match_jobs:first compare_response_shape:further]" {
		t.Errorf("under v6: chosen %d, calls %v", inv.Chosen, calls)
	}
}

// The finding says that the usual reads continued only when some of them
// came during the new reads. Every number is a measured count.
func TestShapeFindingFollowsTheOverlap(t *testing.T) {
	for _, tt := range []struct {
		name    string
		answer  map[string]any
		finding string
		verdict string
	}{
		{"usual reads continue through the burst", continuing,
			"12 reads of 20 records continued, 2 of them during the new reads. 500 reads of 1 record arrived in 10 seconds.",
			"A second pattern beside the usual reads"},
		{"usual reads stop before the burst", stopped,
			"500 reads of 1 record arrived in 10 seconds. No read of 20 records came in that time.",
			"New reads without the usual ones"},
		{"490 single-record and 22 larger reads", shapeAnswer(evenly(0, 59, 22), 490, 0),
			"22 reads of 20 records continued, 3 of them during the new reads. 490 reads of 1 record arrived in 10 seconds.",
			"A second pattern beside the usual reads"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := running(t, shapeRow(2, v7(2, "optional"), tt.answer))
			call := inv.Batches[0].Calls[0]
			if call.Finding != tt.finding || call.Result != "ok" {
				t.Errorf("finding = %q (%s), want %q", call.Finding, call.Result, tt.finding)
			}
			i := slices.IndexFunc(inv.Topics, func(t InvestigationTopic) bool { return t.ID == "topic-pattern" })
			if i < 0 || inv.Topics[i].Verdict != tt.verdict || inv.Topics[i].Text != tt.finding || inv.Topics[i].Tone != toneUnexplained {
				t.Errorf("topics = %+v", inv.Topics)
			}
			if tt.answer["pattern"].(map[string]any)["regular_in_new_span"] == 0 {
				raw, _ := json.Marshal(inv)
				if strings.Contains(strings.ToLower(string(raw)), "continu") {
					t.Errorf("the view says the usual reads continued: %s", raw)
				}
			}
		})
	}
}

// A partial answer, such as one with responses that gave no row count,
// shows as partial.
func TestShapeFindingOfAPartialAnswer(t *testing.T) {
	inv := running(t, with(shapeRow(2, v7(2, "optional"), continuing), func(r *client.OperatorEvidence) { r.Coverage = "partial" }))
	if c := inv.Batches[0].Calls[0]; c.Result != "partial" || inv.Pattern == nil || !inv.Pattern.Partial {
		t.Errorf("call %+v, pattern %+v", c, inv.Pattern)
	}
}

// The pattern carries the checked counts and the offsets for a chart. It
// says that the detector verified the request counts only after the detector's
// check passed a model report.
func TestInvestigationPatternForTheChart(t *testing.T) {
	rows := []client.OperatorEvidence{signalRow(), ledgerRow(2, report.ToolMatchJobs, v7(1, "required"), 5*time.Second),
		shapeRow(3, v7(2, "optional"), continuing)}

	inv := running(t, rows[1:]...)
	p := inv.Pattern
	if p == nil {
		t.Fatal("no pattern")
	}
	if p.EvidenceID != "E3" || p.IntervalSeconds != 60 || p.BucketSeconds != 1 || *p.RegularRows != 20 || *p.NewRows != 1 ||
		len(p.EarlierRegular) != 12 || len(p.CurrentRegular) != 12 || len(p.NewPerSecond) != 10 || p.NewPerSecond[0] != [2]int{20, 50} ||
		p.Partial || p.Verified {
		t.Errorf("pattern = %+v", p)
	}
	c := p.Counts
	if c.Responses != 512 || c.EarlierResponses != 12 || c.RegularEarlier != 12 || c.RegularCurrent != 12 || c.NewResponses != 500 ||
		c.NewSpanSeconds != 10 || *c.NewFirstOffset != 20 || *c.NewLastOffset != 29 || *c.RegularInNewSpan != 2 ||
		!slices.Equal(c.RegularInNewSpanOffsets, []int{20, 25}) {
		t.Errorf("counts = %+v", c)
	}
	raw, err := json.Marshal(struct {
		Investigation *Investigation `json:"investigation"`
	}{inv})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"pattern":{"evidence_id":"E3","interval_seconds":60`, `"new_per_second":[[20,50],[21,50]`,
		`"regular_in_new_span":2`, `"earlier_regular":[0,5,10`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON lacks %s: %s", want, raw)
		}
	}

	done := func(verification string, source report.Source) *Investigation {
		rec := surgeRecord(cases.JobDone, claimed(invAt.Add(time.Second)))
		rec.Incident.State = cases.StateNeedsHuman
		rec.Jobs[0].Result = &cases.JobResult{ResponseModel: "claude-opus-5-5"}
		r := modelReport()
		r.Source = source
		return investigationOf(rec, CaseView{Report: r, Verification: verification}, rows, surgeHead(), spriteNames{})
	}
	for _, tt := range []struct {
		name         string
		verification string
		source       report.Source
		verified     bool
	}{
		{"verified model report", "verified", report.SourceModel, true},
		{"rejected model report", "rejected", report.SourceDeterministic, false},
		{"rule-based report", "verified", report.SourceDeterministic, false},
		{"unchecked answer", "unverified", report.SourceModel, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := done(tt.verification, tt.source)
			if inv.Pattern == nil || inv.Pattern.Verified != tt.verified {
				t.Fatalf("pattern = %+v, want verified %v", inv.Pattern, tt.verified)
			}
			says := inv.Handoff != nil && strings.Contains(inv.Handoff.Checked, "The detector verified the request counts")
			if says != tt.verified {
				t.Errorf("handoff = %+v; it must say that the detector verified the request counts only after the check passed", inv.Handoff)
			}
		})
	}
}

// The detector checks the report against the shape result that it fetched
// itself: 500 single-record reads fail when the check counted 490, and the
// measured 490 pass.
func TestDetectorChecksTheShapeCounts(t *testing.T) {
	shape := row(9, report.ToolCompareResponseShape, "ok", "complete", windowRequest(minute, signalEnd),
		shapeAnswer(evenly(0, 59, 22), 490, 347), map[string]any{"credential_ref": cred.CredentialRef, "scope": "credential"})
	for _, tt := range []struct {
		name     string
		text     string
		verified bool
	}{
		{"500 single-record reads", "500 reads of 1 record each arrived in 10 seconds.", false},
		{"the measured 490", "490 reads of 1 record each arrived in 10 seconds, beside 22 reads of 20 records.", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			h.openSpike()
			h.evidence.setRows(append(demoRows(false), shape))
			rep := attackReport()
			rep["observations"] = append(rep["observations"].([]map[string]any), map[string]any{"text": tt.text, "evidence": []string{"E9"}})
			h.investigator.setRespond(answer(modelAnswer("reported", rep)))
			h.dispatch()

			rec := h.record(42)
			r := rec.Jobs[0].Result
			if len(rec.Deliveries) != 2 || strings.Contains(rec.Deliveries[1].Symptom, "The usual 22 requests went on while 490 new ones arrived") != tt.verified {
				t.Errorf("deliveries = %+v, want the pattern only in a verified update", rec.Deliveries)
			}
			switch {
			case r == nil:
				t.Fatal("no result")
			case tt.verified && r.Verification != cases.Verified:
				t.Errorf("result = %s %v, want verified", r.Verification, r.Problems)
			case !tt.verified && (r.Verification != cases.Rejected || !slices.Contains(r.Problems, "observations[4].text")):
				t.Errorf("result = %s %v, want rejected for observations[4].text", r.Verification, r.Problems)
			}
		})
	}
}

// The update names a second pattern only when the check passed, the case
// needs a person and the usual requests went on through the new ones.
func TestUpdateNamesTheSecondPattern(t *testing.T) {
	const sentence = "The usual 12 requests went on while 500 new ones arrived, so a second program may be using the same key."
	overlap, none := 2, 0
	both := report.Shape{RegularCurrent: 12, NewResponses: 500, RegularInNewSpan: &overlap}
	stoppedReads, few, noGroups := both, both, both
	stoppedReads.RegularInNewSpan, few.NewResponses, noGroups.RegularInNewSpan = &none, 3, nil
	for _, tt := range []struct {
		name  string
		a     report.Assessment
		shape *report.Shape
		v     cases.Verification
		want  bool
	}{
		{"unclear", report.AssessmentInsufficientEvidence, &both, cases.Verified, true},
		{"misuse", report.AssessmentSuspectedMisuse, &both, cases.Verified, true},
		{"explained by a job", report.AssessmentAttributed, &both, cases.Verified, false},
		{"rejected", report.AssessmentInsufficientEvidence, &both, cases.Rejected, false},
		{"usual reads stopped", report.AssessmentInsufficientEvidence, &stoppedReads, cases.Verified, false},
		{"few new ones", report.AssessmentInsufficientEvidence, &few, cases.Verified, false},
		{"no two groups", report.AssessmentInsufficientEvidence, &noGroups, cases.Verified, false},
		{"no comparison", report.AssessmentInsufficientEvidence, nil, cases.Verified, false},
	} {
		got := reportSymptom(tt.a, report.LevelLow, tt.shape, cases.StateNeedsHuman, tt.v)
		if strings.Contains(got, sentence) != tt.want || strings.Contains(got, "second program") != tt.want {
			t.Errorf("%s: %q", tt.name, got)
		}
	}
}
