package report

import (
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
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
	Shape      *Shape
	// SessionLists holds every usable sessions_started result, in evidence
	// order. Sessions is the latest of them that lists every session, or
	// the latest filtered one when none does: a filtered list counts every
	// session but lists only some. SessionActivity holds the latest usable
	// session_activity result of each session. Only a case about failed
	// sign-ins has them.
	SessionLists    []SessionsStarted
	Sessions        *SessionsStarted
	SessionActivity map[string]SessionActivity
	// Missing names the required tools that have no fact.
	Missing []string
	// JobSourceMissing reports a match_jobs result with the code
	// CodeJobSourceNotConnected: no job history exists to check approval.
	JobSourceMissing bool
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
	// SuccessfulSignIns is the count of successful sign-ins in the window
	// of a sign-in case, from the detector's logs. Nil means that nobody
	// counted them.
	SuccessfulSignIns *int
	// Operation is the watched operation of a watch case. CallerWatched
	// reports that the watch names a caller, whose ref is then C1.
	// BuildWatchFacts reads both.
	Operation     string
	CallerWatched bool
	// Rule is what opened the case of a watch.
	Rule requestset.Trigger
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
// the detector from the rows of the operator projection, so both decide facts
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
	// Truncated reports a result that lists only part of its entries.
	Truncated bool
	// ErrorCode is the result's error code. BuildAccessFacts reads it to
	// see that job_activity withheld a job because its link changed.
	ErrorCode string
	// Args are the arguments of the call. BuildWatchFacts reads them,
	// because an answer of a request tool does not name its filter.
	Args json.RawMessage
	// Data is the strict projection of the result.
	Data json.RawMessage
}

// BuildFacts decides what the evidence establishes about the signal. Every
// item's evidence ID becomes citable. An item becomes a fact only when its
// status is ok (or ambiguous, for check_advisory), its data parses, and, for
// a tool with a window, its window equals the signal window. A result for
// another window stays citable evidence but never a fact, so a narrow or
// empty window cannot stand in for the window the signal is about. When
// several items qualify for one tool, the one with the highest evidence
// number wins, whatever the order of items, so every caller picks the same
// fact. A session_activity result is a fact for its session, so each
// session keeps its own. Every usable sessions_started result is a fact,
// and a list of every session wins over a filtered one.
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

	best := map[string]int{}
	bestSession := map[string]int{}
	for _, it := range items {
		cite(it.EvidenceID)
		if !evidenceIDPattern.MatchString(it.EvidenceID) {
			continue
		}
		if it.Tool == ToolMatchJobs && it.Status == "missing" && it.ErrorCode == CodeJobSourceNotConnected {
			f.JobSourceMissing = true
		}
		if it.Status != "ok" && !(it.Status == "ambiguous" && it.Tool == ToolCheckAdvisory) {
			continue
		}
		if hasWindow(it.Tool) && !(it.WindowStart.Equal(signal.WindowStart) && it.WindowEnd.Equal(signal.WindowEnd)) {
			continue
		}
		n := evidenceNumber(it.EvidenceID)
		switch it.Tool {
		case ToolSessionActivity:
			if a, ok := parseSessionActivity(it); ok && n > bestSession[a.SessionRef] {
				if f.SessionActivity == nil {
					f.SessionActivity = map[string]SessionActivity{}
				}
				f.SessionActivity[a.SessionRef], bestSession[a.SessionRef] = a, n
			}
			continue
		case ToolSessionsStarted:
			if s, ok := parseSessionsStarted(it); ok {
				f.SessionLists = append(f.SessionLists, *s)
			}
			continue
		}
		if n <= best[it.Tool] {
			continue
		}
		if f.add(it) {
			best[it.Tool] = n
		}
	}
	for _, tool := range RequiredTools() {
		if !f.has(tool) {
			f.Missing = append(f.Missing, tool)
		}
	}
	slices.SortStableFunc(f.SessionLists, func(a, b SessionsStarted) int {
		return evidenceNumber(a.EvidenceID) - evidenceNumber(b.EvidenceID)
	})
	for _, s := range f.SessionLists {
		if f.Sessions == nil || s.Filter == FilterAll || f.Sessions.Filter != FilterAll {
			f.Sessions = &s
		}
	}
	return f
}

func hasWindow(tool string) bool {
	switch tool {
	case ToolCompareActivity, ToolMatchJobs, ToolSummarizeExposure, ToolCheckAdvisory, ToolCompareResponseShape:
		return true
	}
	return false
}

// evidenceNumber returns n of an ID of the form En. The caller has checked
// the form.
func evidenceNumber(id string) int {
	n, _ := strconv.Atoi(id[1:])
	return n
}

// add turns one qualified item into a fact and reports whether it did. Data
// that does not parse, or that contradicts itself, adds nothing.
func (f *Facts) add(it EvidenceItem) bool {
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
			return false
		}
		f.Jobs = &Jobs{EvidenceID: id, Matched: d.Matched, Unmatched: d.Unmatched, Coverage: d.Coverage}
		return true
	case ToolSummarizeExposure:
		var d struct {
			DistinctRecords *int `json:"distinct_records"`
			RowsReturned    int  `json:"rows_returned"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return false
		}
		f.Exposure = &Exposure{EvidenceID: id, DistinctRecords: d.DistinctRecords, RowsReturned: d.RowsReturned}
		return true
	case ToolCheckAdvisory:
		var d struct {
			Applies bool `json:"applies"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return false
		}
		f.Advisory = &Advisory{EvidenceID: id, Applies: d.Applies, Several: it.Status == "ambiguous"}
		return true
	case ToolIdentityHistory:
		var d struct {
			AgeDays      int    `json:"age_days"`
			Status       string `json:"status"`
			ScopeChanges int    `json:"scope_changes_in_window"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return false
		}
		f.Identity = &Identity{EvidenceID: id, AgeDays: d.AgeDays, Status: d.Status, ScopeChanges: d.ScopeChanges}
		return true
	case ToolGetDeployment:
		var d struct {
			ReleasesInWindow int `json:"releases_in_window"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return false
		}
		f.Deployment = &Deployment{EvidenceID: id, ReleasesInWindow: d.ReleasesInWindow}
		return true
	case ToolCompareActivity:
		var d struct {
			Observed        int `json:"observed_requests"`
			Expected        int `json:"expected_requests"`
			RegionsObserved int `json:"regions_observed"`
			RegionsExpected int `json:"regions_expected"`
		}
		if json.Unmarshal(it.Data, &d) != nil {
			return false
		}
		f.Activity = &Activity{EvidenceID: id, Observed: d.Observed, Expected: d.Expected,
			RegionsObserved: d.RegionsObserved, RegionsExpected: d.RegionsExpected}
		return true
	case ToolCompareResponseShape:
		s, ok := parseShape(id, it.Data)
		if ok {
			f.Shape = s
		}
		return ok
	}
	return false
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

// shortfall reports that the evidence for the signal window holds fewer
// requests than the signal counted, by match_jobs or compare_activity,
// whichever exists. Then the evidence cannot account for every request.
func (f Facts) shortfall() bool {
	want := f.Signal.ObservedRequests
	return (f.Jobs != nil && f.Jobs.Matched+f.Jobs.Unmatched < want) || (f.Activity != nil && f.Activity.Observed < want)
}

// heldRequests returns the smallest request count that the evidence for
// the signal window reports, and false when no fact counts requests.
func (f Facts) heldRequests() (int, bool) {
	n, ok := 0, false
	if f.Jobs != nil {
		n, ok = f.Jobs.Matched+f.Jobs.Unmatched, true
	}
	if f.Activity != nil && (!ok || f.Activity.Observed < n) {
		n, ok = f.Activity.Observed, true
	}
	return n, ok
}

// advisoryRuledOut reports an advisory check that answered, found one
// advisory at most, and found that none applies. Anything else leaves the
// advisory unknown or applicable.
func (f Facts) advisoryRuledOut() bool {
	return f.Advisory != nil && !f.Advisory.Applies && !f.Advisory.Several
}
