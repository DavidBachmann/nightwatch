package report

import "time"

// FlowchartCall is one evidence call of the owner's flowchart. JobRef is set
// for job_activity only, and the window for every other tool.
type FlowchartCall struct {
	Tool        string
	WindowStart time.Time
	WindowEnd   time.Time
	JobRef      string
}

// FlowchartNext plays the owner's flowchart for an access case, one step
// at a time. It exists to measure the investigator's model against a fixed
// rule that makes the same choices: nothing in the production path calls
// it, and the fallback stays as it is. calls reports how many times a call
// has already reached the evidence service, whatever it answered. ok is
// false when the flowchart stops.
//
// The steps:
//  1. link_request for the signal window.
//  2. With a verified link: job_activity for the linked job, then stop.
//  3. Without one: compare_activity over the approved interval.
//  4. When that shows a region change: ownership_history over the same
//     interval.
//  5. When the history is not complete, it cannot rule a handover out: ask
//     ownership_history once more. The evidence service holds that call
//     until the history is complete or its history wait ends, so the
//     flowchart needs no clock of its own.
//  6. Stop. The focus then names the owner at the read when the history is
//     complete.
func FlowchartNext(f AccessFacts, calls func(FlowchartCall) int) (next FlowchartCall, ok bool) {
	s := f.Signal
	link := FlowchartCall{Tool: ToolLinkRequest, WindowStart: s.WindowStart, WindowEnd: s.WindowEnd}
	if calls(link) == 0 {
		return link, true
	}
	if f.FullyLinked() {
		job := FlowchartCall{Tool: ToolJobActivity, JobRef: f.LinkedJobRefs()[0]}
		return job, calls(job) == 0
	}
	start, end := approvedInterval(s)
	compare := FlowchartCall{Tool: ToolCompareActivity, WindowStart: start, WindowEnd: end}
	if calls(compare) == 0 {
		return compare, true
	}
	if f.Timeline == nil || f.Timeline.RegionChangeAt == nil {
		return FlowchartCall{}, false
	}
	history := FlowchartCall{Tool: ToolOwnershipHistory, WindowStart: start, WindowEnd: end}
	switch n := calls(history); {
	case n == 0:
		return history, true
	case n == 1 && f.Ownership != nil && !f.Ownership.Complete:
		return history, true
	}
	return FlowchartCall{}, false
}
