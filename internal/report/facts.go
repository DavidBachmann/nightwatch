package report

import (
	"encoding/json"
	"time"
)

// The evidence tools, as the evidence service names them.
const (
	ToolIdentityHistory   = "get_identity_history"
	ToolCompareActivity   = "compare_activity"
	ToolGetDeployment     = "get_deployment"
	ToolMatchJobs         = "match_jobs"
	ToolSummarizeExposure = "summarize_exposure"
	ToolCheckAdvisory     = "check_advisory"
)

// RequiredTools are the tools whose results an Expert report rests on.
// Facts.Missing names those without a fact.
func RequiredTools() []string {
	return []string{ToolMatchJobs, ToolSummarizeExposure, ToolCheckAdvisory}
}

// Facts is what a case's evidence establishes. Build it with BuildFacts.
// Each fact carries the ID of the evidence that produced it.
type Facts struct {
	// EvidenceIDs lists the evidence IDs that a report may cite: the
	// signal and every evidence item, facts or not.
	EvidenceIDs []string
	Signal      Signal
	// Jobs is the latest usable match_jobs result for the signal window.
	// Nil means there is none, and then attribution is unknown.
	Jobs       *Jobs
	Exposure   *Exposure
	Advisory   *Advisory
	Identity   *Identity
	Deployment *Deployment
	Activity   *Activity
	// Missing names the required tools that have no fact.
	Missing []string
}

// Signal is the window that opened the case. The first signal of a case is
// evidence E1.
type Signal struct {
	EvidenceID       string
	IntegrationRef   string
	WindowStart      time.Time
	WindowEnd        time.Time
	ObservedRequests int
	ExpectedRequests int
	RegionsObserved  int
	RegionsExpected  int
}

// Jobs is a match_jobs result: how many requests signed job receipts account
// for, and how much of the window the scheduler covers.
type Jobs struct {
	EvidenceID string
	Matched    int
	Unmatched  int
	Coverage   Coverage
}

// Exposure is a summarize_exposure result. DistinctRecords is nil when some
// responses did not list their records.
type Exposure struct {
	EvidenceID      string
	DistinctRecords *int
	RowsReturned    int
}

// Advisory is a check_advisory result. Several means more than one advisory
// applies to the window, so which one matters is unknown.
type Advisory struct {
	EvidenceID string
	Applies    bool
	Several    bool
}

// Identity is a get_identity_history result.
type Identity struct {
	EvidenceID   string
	AgeDays      int
	Status       string
	ScopeChanges int
}

// Deployment is a get_deployment result.
type Deployment struct {
	EvidenceID       string
	ReleasesInWindow int
}

// Activity is a compare_activity result.
type Activity struct {
	EvidenceID      string
	Observed        int
	Expected        int
	RegionsObserved int
	RegionsExpected int
}

// EvidenceItem is one evidence row: the tool, the window it used and the
// answer. The investigator builds items from the envelopes it gets, and
// Watchman from the rows of the operator projection, so both decide facts
// the same way.
type EvidenceItem struct {
	EvidenceID string
	Tool       string
	// WindowStart and WindowEnd are the window the tool used. Leave them
	// zero for a tool without a window, and when the window is unknown, as
	// after the service clamped a request.
	WindowStart time.Time
	WindowEnd   time.Time
	// Status is ok, missing, denied, ambiguous, timeout or invalid.
	Status   string
	Coverage string
	// Data is the strict projection of the result.
	Data json.RawMessage
}

// BuildFacts decides what the evidence establishes about the signal. Every
// item's evidence ID becomes citable. An item becomes a fact only when its
// status is ok (or ambiguous, for check_advisory), its data parses, and, for
// a tool with a window, its window equals the signal window. A result for
// another window stays citable evidence but never a fact, so a narrow or
// empty window cannot stand in for the window the signal is about. The
// latest fact of each tool wins.
func BuildFacts(signal Signal, items []EvidenceItem) Facts {
	f := Facts{Signal: signal}
	seen := map[string]bool{}
	cite := func(id string) {
		if evidenceIDPattern.MatchString(id) && !seen[id] {
			seen[id] = true
			f.EvidenceIDs = append(f.EvidenceIDs, id)
		}
	}
	cite(signal.EvidenceID)

	for _, it := range items {
		cite(it.EvidenceID)
		if !evidenceIDPattern.MatchString(it.EvidenceID) {
			continue
		}
		if it.Status != "ok" && !(it.Status == "ambiguous" && it.Tool == ToolCheckAdvisory) {
			continue
		}
		if hasWindow(it.Tool) && !(it.WindowStart.Equal(signal.WindowStart) && it.WindowEnd.Equal(signal.WindowEnd)) {
			continue
		}
		f.add(it)
	}
	for _, tool := range RequiredTools() {
		if !f.has(tool) {
			f.Missing = append(f.Missing, tool)
		}
	}
	return f
}

func hasWindow(tool string) bool {
	switch tool {
	case ToolCompareActivity, ToolMatchJobs, ToolSummarizeExposure, ToolCheckAdvisory:
		return true
	}
	return false
}

// add turns one qualified item into a fact. Data that does not parse, or
// that contradicts itself, adds nothing.
func (f *Facts) add(it EvidenceItem) {
	id := it.EvidenceID
	switch it.Tool {
	case ToolMatchJobs:
		var d struct {
			Matched   int      `json:"matched_requests"`
			Unmatched int      `json:"unmatched_requests"`
			Coverage  Coverage `json:"coverage"`
		}
		if json.Unmarshal(it.Data, &d) != nil || !validCoverage(d.Coverage) || string(d.Coverage) != it.Coverage ||
			d.Matched < 0 || d.Unmatched < 0 {
			return
		}
		f.Jobs = &Jobs{EvidenceID: id, Matched: d.Matched, Unmatched: d.Unmatched, Coverage: d.Coverage}
	case ToolSummarizeExposure:
		var d struct {
			DistinctRecords *int `json:"distinct_records"`
			RowsReturned    int  `json:"rows_returned"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return
		}
		f.Exposure = &Exposure{EvidenceID: id, DistinctRecords: d.DistinctRecords, RowsReturned: d.RowsReturned}
	case ToolCheckAdvisory:
		var d struct {
			Applies bool `json:"applies"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return
		}
		f.Advisory = &Advisory{EvidenceID: id, Applies: d.Applies, Several: it.Status == "ambiguous"}
	case ToolIdentityHistory:
		var d struct {
			AgeDays      int    `json:"age_days"`
			Status       string `json:"status"`
			ScopeChanges int    `json:"scope_changes_in_window"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return
		}
		f.Identity = &Identity{EvidenceID: id, AgeDays: d.AgeDays, Status: d.Status, ScopeChanges: d.ScopeChanges}
	case ToolGetDeployment:
		var d struct {
			ReleasesInWindow int `json:"releases_in_window"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return
		}
		f.Deployment = &Deployment{EvidenceID: id, ReleasesInWindow: d.ReleasesInWindow}
	case ToolCompareActivity:
		var d struct {
			Observed        int `json:"observed_requests"`
			Expected        int `json:"expected_requests"`
			RegionsObserved int `json:"regions_observed"`
			RegionsExpected int `json:"regions_expected"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return
		}
		f.Activity = &Activity{EvidenceID: id, Observed: d.Observed, Expected: d.Expected,
			RegionsObserved: d.RegionsObserved, RegionsExpected: d.RegionsExpected}
	}
}

// has reports whether a required tool has a fact.
func (f Facts) has(tool string) bool {
	switch tool {
	case ToolMatchJobs:
		return f.Jobs != nil
	case ToolSummarizeExposure:
		return f.Exposure != nil
	case ToolCheckAdvisory:
		return f.Advisory != nil
	}
	return false
}

func validCoverage(c Coverage) bool {
	return c == CoverageComplete || c == CoveragePartial || c == CoverageNone
}

// attribution returns the attribution that a report must state.
func (f Facts) attribution() Attribution {
	if f.Jobs == nil {
		return Attribution{Coverage: CoverageNone}
	}
	return Attribution{
		MatchedRequests:   f.Jobs.Matched,
		UnmatchedRequests: f.Jobs.Unmatched,
		Coverage:          f.Jobs.Coverage,
	}
}

// noRequestsSeen reports a signal that counted requests while the evidence
// for its window shows none.
func (f Facts) noRequestsSeen() bool {
	if f.Signal.ObservedRequests <= 0 {
		return false
	}
	return (f.Jobs != nil && f.Jobs.Matched+f.Jobs.Unmatched == 0) || (f.Activity != nil && f.Activity.Observed == 0)
}

// advisoryRuledOut reports an advisory check that answered, found one
// advisory at most, and found that none applies. Anything else leaves the
// advisory unknown or applicable.
func (f Facts) advisoryRuledOut() bool {
	return f.Advisory != nil && !f.Advisory.Applies && !f.Advisory.Several
}
