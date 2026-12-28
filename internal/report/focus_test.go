package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// approvedStart is the start of the approved interval of accessSignal.
var approvedStart = signalStart.Add(-ApprovedLookback)

func minutes(m int) time.Time { return signalStart.Add(time.Duration(m) * time.Minute) }

// timelineItem is compare_activity over the approved interval. A zero
// regionChange means no new region.
func timelineItem(id string, regionChange time.Time) EvidenceItem {
	data := `{"observed_requests":40,"expected_requests":0,"regions_observed":1,"regions_expected":1,"new_region_refs":[],"first_new_region_at":null}`
	if !regionChange.IsZero() {
		data = fmt.Sprintf(`{"observed_requests":40,"expected_requests":0,"regions_observed":2,"regions_expected":1,"new_region_refs":["R1"],"first_new_region_at":%q}`,
			regionChange.Format(time.RFC3339Nano))
	}
	return EvidenceItem{EvidenceID: id, Tool: ToolCompareActivity, WindowStart: approvedStart, WindowEnd: signalEnd,
		Status: "ok", Coverage: "complete", Data: json.RawMessage(data)}
}

// ownershipItem is ownership_history over the approved interval. Handover
// Hn moves the credential from owner Pn to owner Pn+1.
func ownershipItem(id, coverage string, handovers ...time.Time) EvidenceItem {
	var entries []string
	for i, at := range handovers {
		entries = append(entries, fmt.Sprintf(`{"handover_ref":"H%d","at":%q,"from_owner_ref":"P%d","to_owner_ref":"P%d"}`,
			i+1, at.Format(time.RFC3339Nano), i+1, i+2))
	}
	data := fmt.Sprintf(`{"handovers":%d,"entries":[%s]}`, len(handovers), strings.Join(entries, ","))
	return EvidenceItem{EvidenceID: id, Tool: ToolOwnershipHistory, WindowStart: approvedStart, WindowEnd: signalEnd,
		Status: "ok", Coverage: coverage, Data: json.RawMessage(data)}
}

func TestAccessFocus(t *testing.T) {
	link := linkItem("E2", missingData)
	regionChange := minutes(-18)
	clamped := timelineItem("E3", regionChange)
	clamped.WindowStart, clamped.WindowEnd = time.Time{}, time.Time{}
	minuteOnly := timelineItem("E3", regionChange)
	minuteOnly.WindowStart = signalStart
	truncated := ownershipItem("E4", "complete", minutes(-20))
	truncated.Data = json.RawMessage(strings.Replace(string(truncated.Data), `"handovers":1`, `"handovers":2`, 1))
	refused := EvidenceItem{EvidenceID: "E4", Tool: ToolOwnershipHistory, WindowStart: approvedStart, WindowEnd: signalEnd,
		Status: "missing", Coverage: "none", ErrorCode: "source_not_configured", Data: json.RawMessage(`{}`)}

	for _, c := range []struct {
		name     string
		items    []EvidenceItem
		kind     FocusKind
		ref      string
		start    time.Time
		evidence []string
	}{
		{"linked", []EvidenceItem{linkItem("E2", linkedData), jobItem("E3", jobData)}, FocusJobScope, "", approvedStart, []string{"E2"}},
		{"no history", []EvidenceItem{link, timelineItem("E3", regionChange)}, FocusMissingEvidence, "", approvedStart, []string{}},
		{"handover before the region change", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "complete", minutes(-20))},
			FocusHandover, "H1", minutes(-20), []string{"E3", "E4"}},
		{"handover at the region change", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "complete", regionChange)},
			FocusHandover, "H1", regionChange, []string{"E3", "E4"}},
		{"handover after the region change", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "complete", minutes(-10))},
			FocusUnexplained, "", approvedStart, []string{"E3", "E4"}},
		{"no handover", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "complete")},
			FocusUnexplained, "", approvedStart, []string{"E3", "E4"}},
		{"latest fitting handover", []EvidenceItem{link, timelineItem("E3", regionChange),
			ownershipItem("E4", "complete", minutes(-40), minutes(-20), minutes(-5))}, FocusHandover, "H2", minutes(-20), []string{"E3", "E4"}},
		{"handover before the approved interval", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "complete", minutes(-73))},
			FocusUnexplained, "", approvedStart, []string{"E3", "E4"}},
		{"partial coverage", []EvidenceItem{link, timelineItem("E3", regionChange), ownershipItem("E4", "partial", minutes(-20))},
			FocusMissingEvidence, "", approvedStart, []string{}},
		{"source off", []EvidenceItem{link, timelineItem("E3", regionChange), refused}, FocusMissingEvidence, "", approvedStart, []string{}},
		{"truncated list", []EvidenceItem{link, timelineItem("E3", regionChange), truncated}, FocusMissingEvidence, "", approvedStart, []string{}},
		{"no new region", []EvidenceItem{link, timelineItem("E3", time.Time{}), ownershipItem("E4", "complete", minutes(-20))},
			FocusMissingEvidence, "", approvedStart, []string{}},
		{"clamped comparison", []EvidenceItem{link, clamped, ownershipItem("E4", "complete", minutes(-20))}, FocusMissingEvidence, "", approvedStart, []string{}},
		{"signal minute only", []EvidenceItem{link, minuteOnly, ownershipItem("E4", "complete", minutes(-20))}, FocusMissingEvidence, "", approvedStart, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := BuildAccessFacts(accessSignal(), c.items)
			got := f.Focus()
			if got.Kind != c.kind || got.ChangeRef != c.ref || !got.ReviewStart.Equal(c.start) || !got.ReviewEnd.Equal(signalEnd) ||
				!slices.Equal(got.Evidence, c.evidence) {
				t.Errorf("focus = %+v, want %s %q from %s citing %v", got, c.kind, c.ref, c.start, c.evidence)
			}
			r := DeterministicAccess(f)
			if ps := ValidateAccess(r, f); ps != nil {
				t.Errorf("rule-based report breaks a rule: %+v", ps)
			}
			if r.Focus.Kind != c.kind {
				t.Errorf("rule-based focus = %s, want %s", r.Focus.Kind, c.kind)
			}
		})
	}
}

func TestValidateAccessChecksTheFocus(t *testing.T) {
	f := BuildAccessFacts(accessSignal(), []EvidenceItem{linkItem("E2", missingData), timelineItem("E3", minutes(-18)),
		ownershipItem("E4", "complete", minutes(-20))})
	good := DeterministicAccess(f)
	for name, edit := range map[string]func(*FocusClaim){
		"kind":         func(c *FocusClaim) { c.Kind = FocusUnexplained; c.ChangeRef = "" },
		"rounded time": func(c *FocusClaim) { c.ReviewStart = c.ReviewStart.Add(time.Second) },
		"change ref":   func(c *FocusClaim) { c.ChangeRef = "H2" },
		"evidence":     func(c *FocusClaim) { c.Evidence = []string{"E3"} },
		"missing":      func(c *FocusClaim) { *c = FocusClaim{} },
	} {
		r := good
		r.Focus.Evidence = slices.Clone(good.Focus.Evidence)
		edit(&r.Focus)
		ps := ValidateAccess(r, f)
		if len(ps) != 1 || ps[0].Field != "focus" || !strings.Contains(ps[0].Message, "must be kind handover, change_ref H1") {
			t.Errorf("%s: problems = %+v", name, ps)
		}
	}
}

func TestFocusMeasures(t *testing.T) {
	handover := FocusClaim{Kind: FocusHandover, ChangeRef: "H1", ReviewStart: minutes(-20), ReviewEnd: signalEnd}
	if n := handover.ReviewMinutes(); n != 21 {
		t.Errorf("handover review = %d minutes, want 21", n)
	}
	unexplained := FocusClaim{Kind: FocusUnexplained, ReviewStart: approvedStart, ReviewEnd: signalEnd}
	if n := unexplained.ReviewMinutes(); n != 61 {
		t.Errorf("approved interval = %d minutes, want 61", n)
	}
	r := AccessReport{Link: LinkClaim{Evidence: []string{"E2"}}, Focus: handover}
	if got := r.SettledChecks(); !slices.Equal(got, []string{CheckLinkLookup, CheckHourTimeline, CheckIdentityLookup}) {
		t.Errorf("settled = %v", got)
	}
	r = AccessReport{Link: LinkClaim{Evidence: []string{}}, Focus: FocusClaim{Kind: FocusMissingEvidence}}
	if got := r.SettledChecks(); len(got) != 0 {
		t.Errorf("settled without a link = %v", got)
	}
	if !strings.Contains(handover.Text(), "H1") || !strings.Contains(handover.Text(), "21 minutes") {
		t.Errorf("text = %q", handover.Text())
	}
}

// TestFocusOwners checks the owner at the read and the owner that the
// person need not contact.
func TestFocusOwners(t *testing.T) {
	link := linkItem("E2", missingData)
	for _, c := range []struct {
		name        string
		handovers   []time.Time
		owner, skip string
	}{
		{"handover before the region change", []time.Time{minutes(-20)}, "P2", "P1"},
		{"handover after the region change", []time.Time{minutes(-10)}, "P2", ""},
		{"one before and one after", []time.Time{minutes(-20), minutes(-10)}, "P3", "P1"},
		{"no handover", nil, "", ""},
	} {
		f := BuildAccessFacts(accessSignal(), []EvidenceItem{link, timelineItem("E3", minutes(-18)), ownershipItem("E4", "complete", c.handovers...)})
		if got := f.Focus(); got.OwnerRef != c.owner || got.SkipOwnerRef != c.skip {
			t.Errorf("%s: owner %q, skip %q; want %q and %q", c.name, got.OwnerRef, got.SkipOwnerRef, c.owner, c.skip)
		}
		r := DeterministicAccess(f)
		bad := r
		bad.Focus.OwnerRef = "P9"
		if ps := ValidateAccess(bad, f); len(ps) != 1 || ps[0].Field != "focus" {
			t.Errorf("%s: a wrong owner passed: %+v", c.name, ps)
		}
	}
}

// TestFlowchartWaitsForCompleteHistory plays the flowchart over a history
// that is partial at first. It asks once more after a wait, and it stops
// after a second partial answer.
func TestFlowchartWaitsForCompleteHistory(t *testing.T) {
	link := linkItem("E2", missingData)
	timeline := timelineItem("E3", minutes(-18))
	count := func(items []EvidenceItem) func(FlowchartCall) int {
		return func(c FlowchartCall) int {
			n := 0
			for _, it := range items {
				if it.Tool == c.Tool && (c.Tool == ToolJobActivity || (it.WindowStart.Equal(c.WindowStart) && it.WindowEnd.Equal(c.WindowEnd))) {
					n++
				}
			}
			return n
		}
	}
	step := func(items ...EvidenceItem) (FlowchartCall, bool) {
		return FlowchartNext(BuildAccessFacts(accessSignal(), items), count(items))
	}
	if next, ok := step(); !ok || next.Tool != ToolLinkRequest || !next.WindowStart.Equal(signalStart) {
		t.Errorf("first step = %+v", next)
	}
	if next, ok := step(link); !ok || next.Tool != ToolCompareActivity || !next.WindowStart.Equal(approvedStart) {
		t.Errorf("after the link = %+v", next)
	}
	if next, ok := step(link, timeline); !ok || next.Tool != ToolOwnershipHistory || next.Wait {
		t.Errorf("after the timeline = %+v", next)
	}
	partial := ownershipItem("E4", "partial")
	if next, ok := step(link, timeline, partial); !ok || next.Tool != ToolOwnershipHistory || !next.Wait {
		t.Errorf("after a partial history = %+v, want ownership_history again after a wait", next)
	}
	complete := ownershipItem("E5", "complete", minutes(-20))
	if next, ok := step(link, timeline, partial, complete); ok {
		t.Errorf("after the complete history = %+v, want a stop", next)
	}
	again := ownershipItem("E5", "partial")
	if next, ok := step(link, timeline, partial, again); ok {
		t.Errorf("after two partial answers = %+v, want a stop", next)
	}
	if next, ok := step(link, timelineItem("E3", time.Time{})); ok {
		t.Errorf("without a region change = %+v, want a stop", next)
	}
	if next, ok := step(linkItem("E2", linkedData)); !ok || next.Tool != ToolJobActivity || next.JobRef != "W1" {
		t.Errorf("with a link = %+v", next)
	}
	if next, ok := step(linkItem("E2", linkedData), jobItem("E3", jobData)); ok {
		t.Errorf("after the job = %+v, want a stop", next)
	}
}
