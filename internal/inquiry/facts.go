package inquiry

import (
	"fmt"
	"slices"
	"time"
)

// Metric names what a fact measures. Counts other than observations and the
// outcome counts are over the successful members of a subset.
type Metric string

// Metrics of one window.
const (
	MetricObservations        Metric = "observations"
	MetricSuccessful          Metric = "successful"
	MetricDenied              Metric = "denied"
	MetricClientErrors        Metric = "client_errors"
	MetricServerErrors        Metric = "server_errors"
	MetricDistinctOperations  Metric = "distinct_operations"
	MetricCredentialKnown     Metric = "credential_known"
	MetricDistinctCredentials Metric = "distinct_credentials"
	MetricDistinctTenants     Metric = "distinct_tenants"
	MetricDistinctRecords     Metric = "distinct_records"
	MetricRows                Metric = "rows_returned"
	MetricFirstSuccess        Metric = "first_success"
	MetricLastSuccess         Metric = "last_success"
	MetricApprovalMatched     Metric = "approval_matched"
	MetricApprovalUnmatched   Metric = "approval_unmatched"
	MetricApprovalUnknown     Metric = "approval_unknown"
)

// Metrics over the comparison windows.
const (
	// MetricPriorWindowsObserved counts prior windows with any observation.
	MetricPriorWindowsObserved Metric = "prior_windows_observed"
	// MetricPriorWindowsPartial counts the observed prior windows that hold
	// the snapshot's first or last observation time.
	MetricPriorWindowsPartial Metric = "prior_windows_partial"
	// MetricPriorSuccessful sums successful counts over the observed prior
	// windows.
	MetricPriorSuccessful Metric = "prior_successful"
	// MetricPeriodsObserved, MetricPeriodsWithMatch and MetricMatching cover
	// the case window and the prior windows.
	MetricPeriodsObserved  Metric = "periods_observed"
	MetricPeriodsWithMatch Metric = "periods_with_match"
	MetricMatching         Metric = "matching"
	// MetricPriorOtherCredentials and MetricPriorWithoutCredential split the
	// earlier successful completions of a subset's operation, from any
	// credential, into those from another named credential and those with
	// no credential. Their facts name a subset that filters on a credential.
	MetricPriorOtherCredentials  Metric = "prior_other_credentials"
	MetricPriorWithoutCredential Metric = "prior_without_credential"
	// MetricFromEarlierCredentials counts the successful completions of a
	// subset's operation in the case window by named credentials, other
	// than the subset's, that an observed prior window shows on the
	// operation. Its fact names a subset that filters on a credential, and
	// it covers the case window and the prior windows.
	MetricFromEarlierCredentials Metric = "from_earlier_credentials"
)

// Metrics of the volume surge baseline. Only a surge subset records them:
// the headline of a volume surge, or a pair whose baseline is still
// learning. A prior window is ordinary for a subset when it is fully
// observed and none of the subset's successful completions in it is an
// exception: a completion that an earlier case already holds.
const (
	// MetricPriorExceptions counts the subset's successful completions in
	// one prior window that are exceptions.
	MetricPriorExceptions Metric = "prior_exceptions"
	// MetricPriorWindowsOrdinary counts the prior windows that are ordinary
	// for the subset.
	MetricPriorWindowsOrdinary Metric = "prior_windows_ordinary"
	// MetricPriorMedian is the median successful count of the ordinary
	// prior windows, the lower middle one for an even number. One or two
	// spikes cannot move it. It has no value while fewer than
	// MinPriorWindows windows are ordinary.
	MetricPriorMedian Metric = "prior_median_successful"
	// MetricSurgeThreshold is the count that a surge must reach: the
	// factor times the median, and at least the floor. While the baseline
	// is still learning, it is the floor alone.
	MetricSurgeThreshold Metric = "surge_threshold"
	// MetricNoCredential counts the subset's successful completions in the
	// case window that name no credential.
	MetricNoCredential Metric = "without_credential"
)

// Metrics of the volume surge rule. Their facts name a surge subset and no
// window.
const (
	// MetricSurgeFactor is how many times the median the case window must
	// hold.
	MetricSurgeFactor Metric = "surge_factor"
	// MetricSurgeFloor is the fewest successful completions the case window
	// must hold.
	MetricSurgeFloor Metric = "surge_floor"
)

// Metrics of the breadth baseline. Only the breadth subset records them:
// the headline of a breadth change, or a pair whose comparison lacks record
// refs. A prior window is ordinary under the same rule as for a surge, and
// the breadth subset records its exceptions and its ordinary windows with
// MetricPriorExceptions and MetricPriorWindowsOrdinary.
const (
	// MetricDistinctRecordsRead counts the distinct record refs of the
	// subset's successful completions in one window: the case window or a
	// prior window. It is 0 without successful completions, and it has no
	// value when some completion carries no record refs.
	MetricDistinctRecordsRead Metric = "distinct_records_read"
	// MetricWithoutRecordRefs counts the subset's successful completions
	// without record refs in the case window and the ordinary prior
	// windows. Above zero, the breadth rule makes no claim.
	MetricWithoutRecordRefs Metric = "without_record_refs"
	// MetricPriorMedianRecords is the median distinct count of the
	// ordinary prior windows, the lower middle one for an even number. It
	// has no value while fewer than MinPriorWindows windows are ordinary,
	// or when an ordinary window has a completion without record refs.
	MetricPriorMedianRecords Metric = "prior_median_distinct_records"
	// MetricBreadthThreshold is the distinct count that a breadth change
	// must reach: the factor times the median, and at least the floor. It
	// has a value only when the median has one.
	MetricBreadthThreshold Metric = "breadth_threshold"
)

// Metrics of the breadth rule. Their facts name the breadth subset and no
// window.
const (
	// MetricBreadthFactor is how many times the median the case window
	// must hold.
	MetricBreadthFactor Metric = "breadth_factor"
	// MetricBreadthFloor is the fewest distinct records the case window
	// must hold.
	MetricBreadthFloor Metric = "breadth_floor"
)

// Metrics of the whole snapshot. Their facts name no subset.
const (
	MetricOwnerConfirmedUnique Metric = "owner_confirmed_unique"
	MetricLines                Metric = "lines"
	MetricCompletions          Metric = "completion_lines"
	MetricAccepted             Metric = "accepted_lines"
	MetricIgnored              Metric = "ignored_lines"
	MetricRejected             Metric = "rejected_lines"
	MetricDuplicates           Metric = "duplicate_lines"
	MetricConflicts            Metric = "conflicting_lines"
	MetricPossibleOverlaps     Metric = "possible_overlaps"
	MetricSnapshotFirst        Metric = "first_observation"
	MetricSnapshotLast         Metric = "last_observation"
	// MetricNotUniqueRequests counts observations that do not name a unique
	// request.
	MetricNotUniqueRequests Metric = "observations_without_unique_request_id"
)

// MetricOperationInSnapshot counts a focus operation's observations, of any
// outcome, over the whole snapshot. Its fact names the headline subset.
const MetricOperationInSnapshot Metric = "operation_in_snapshot"

// Unit is the unit of a fact's value.
type Unit string

// Units. A count of completions is in UnitRequests only when the owner
// confirmed request IDs are unique and every observation in the count's
// scope names a unique request; otherwise one line may repeat a request,
// and the count is in UnitCompletionLines.
const (
	UnitRequests        Unit = "requests"
	UnitCompletionLines Unit = "completion_lines"
	UnitLines           Unit = "lines"
	UnitOperations      Unit = "operations"
	UnitFlag            Unit = "flag"
	UnitCredentials     Unit = "credentials"
	UnitTenants         Unit = "tenants"
	UnitRecords         Unit = "records"
	UnitRows            Unit = "rows"
	UnitUnixMillis      Unit = "unix_ms"
	UnitWindows         Unit = "windows"
	UnitPeriods         Unit = "periods"
	UnitRequestIDs      Unit = "request_ids"
	UnitTimes           Unit = "times"
)

var metricUnits = map[Metric]Unit{
	MetricDistinctOperations:   UnitOperations,
	MetricCredentialKnown:      UnitFlag,
	MetricDistinctCredentials:  UnitCredentials,
	MetricDistinctTenants:      UnitTenants,
	MetricDistinctRecords:      UnitRecords,
	MetricRows:                 UnitRows,
	MetricFirstSuccess:         UnitUnixMillis,
	MetricLastSuccess:          UnitUnixMillis,
	MetricPriorWindowsObserved: UnitWindows,
	MetricPriorWindowsPartial:  UnitWindows,
	MetricPeriodsObserved:      UnitPeriods,
	MetricPeriodsWithMatch:     UnitPeriods,
	MetricOwnerConfirmedUnique: UnitFlag,
	MetricLines:                UnitLines,
	MetricCompletions:          UnitLines,
	MetricAccepted:             UnitLines,
	MetricIgnored:              UnitLines,
	MetricRejected:             UnitLines,
	MetricDuplicates:           UnitLines,
	MetricConflicts:            UnitLines,
	MetricPossibleOverlaps:     UnitRequestIDs,
	MetricSnapshotFirst:        UnitUnixMillis,
	MetricSnapshotLast:         UnitUnixMillis,
	MetricNotUniqueRequests:    UnitCompletionLines,
	MetricSurgeFactor:          UnitTimes,
	MetricPriorWindowsOrdinary: UnitWindows,
	MetricDistinctRecordsRead:  UnitRecords,
	MetricPriorMedianRecords:   UnitRecords,
	MetricBreadthThreshold:     UnitRecords,
	MetricBreadthFactor:        UnitTimes,
	MetricBreadthFloor:         UnitRecords,
}

// countMetrics count completions, so their unit follows the identity rule.
var countMetrics = map[Metric]bool{
	MetricObservations: true, MetricSuccessful: true, MetricDenied: true, MetricClientErrors: true,
	MetricServerErrors: true, MetricApprovalMatched: true, MetricApprovalUnmatched: true,
	MetricApprovalUnknown: true, MetricPriorSuccessful: true, MetricMatching: true,
	MetricOperationInSnapshot: true, MetricPriorOtherCredentials: true, MetricPriorWithoutCredential: true,
	MetricFromEarlierCredentials: true, MetricPriorExceptions: true, MetricPriorMedian: true,
	MetricSurgeThreshold: true, MetricSurgeFloor: true, MetricNoCredential: true, MetricWithoutRecordRefs: true,
}

// unitOf is the unit of a metric. uniqueIDs says whether the owner
// confirmed request IDs are unique and every observation in the fact's
// scope names a unique request.
func unitOf(m Metric, uniqueIDs bool) (Unit, bool) {
	if countMetrics[m] {
		if uniqueIDs {
			return UnitRequests, true
		}
		return UnitCompletionLines, true
	}
	u, ok := metricUnits[m]
	return u, ok
}

// Coverage says how complete the evidence behind a fact is.
type Coverage string

// Coverage values. CoverageComplete, CoveragePartial and CoverageNoReceipts
// carry a value; the others leave it nil.
const (
	// CoverageComplete: every member in scope carries what the metric needs.
	CoverageComplete Coverage = "complete"
	// CoveragePartial: the window holds the snapshot's first or last
	// observation time, so the export may not cover all of it.
	CoveragePartial Coverage = "partly_observed"
	// CoverageIncomplete: some members lack the field.
	CoverageIncomplete Coverage = "incomplete"
	// CoverageNotRecorded: no member carries the field.
	CoverageNotRecorded Coverage = "not_recorded"
	// CoverageNotObserved: the source has no observations in the window.
	CoverageNotObserved Coverage = "not_observed"
	// CoverageNoMembers: the subset has no successful members.
	CoverageNoMembers Coverage = "no_members"
	// CoverageNoReceipts: no approval evidence was supplied, so every
	// request counts as unknown.
	CoverageNoReceipts Coverage = "no_receipts"
	// CoverageLearning: fewer than MinPriorWindows prior windows are
	// ordinary, so the surge or breadth baseline is still learning.
	CoverageLearning Coverage = "learning"
)

// Fact is one number in a case. It binds to the snapshot, a subset, the
// window it measures (the subset's own window or a comparison window), a
// metric, a unit and coverage. Value is nil when the evidence cannot give it.
// A snapshot fact names no subset and no window.
type Fact struct {
	ID       string
	Snapshot int64
	Subset   string
	Metric   Metric
	Unit     Unit
	Window   Interval
	Coverage Coverage
	Value    *int64
}

func (f Fact) known() bool { return f.Value != nil }

func (f Fact) int() int64 {
	if f.Value == nil {
		return 0
	}
	return *f.Value
}

// coverage is what a window's facts depend on besides the members: whether
// the source observed the window, and whether the window holds the
// snapshot's first or last observation time.
type coverage struct {
	observed bool
	partial  bool
}

// windowMetric derives a one-window metric from stats. A window the source
// did not observe gives no value. A known value in a partly observed window
// says so in its coverage.
func windowMetric(m Metric, st stats, cv coverage) (*int64, Coverage, error) {
	v, cov, err := windowValue(m, st, cv.observed)
	if cv.partial && cov == CoverageComplete {
		cov = CoveragePartial
	}
	return v, cov, err
}

func windowValue(m Metric, st stats, observed bool) (*int64, Coverage, error) {
	if !observed {
		return nil, CoverageNotObserved, nil
	}
	v := func(n int64) (*int64, Coverage, error) { return &n, CoverageComplete, nil }
	// field covers a metric that needs a field on every successful member.
	field := func(missing, n int64) (*int64, Coverage, error) {
		switch {
		case st.successes == 0:
			return nil, CoverageNoMembers, nil
		case missing == st.successes:
			return nil, CoverageNotRecorded, nil
		case missing > 0:
			return nil, CoverageIncomplete, nil
		}
		return &n, CoverageComplete, nil
	}
	switch m {
	case MetricObservations:
		return v(st.observations)
	case MetricSuccessful:
		return v(st.successes)
	case MetricDenied:
		return v(st.denied)
	case MetricClientErrors:
		return v(st.clientErrors)
	case MetricServerErrors:
		return v(st.serverErrors)
	case MetricDistinctOperations:
		return v(st.operations)
	case MetricCredentialKnown:
		if st.successes == 0 {
			return nil, CoverageNoMembers, nil
		}
		if st.noCredential == 0 {
			return v(1)
		}
		return v(0)
	case MetricDistinctCredentials:
		return field(st.noCredential, st.credentials)
	case MetricDistinctTenants:
		return field(st.noTenant, st.tenants)
	case MetricDistinctRecords:
		return field(st.notListed, st.records)
	case MetricDistinctRecordsRead:
		if st.successes == 0 {
			return v(0)
		}
		return field(st.notListed, st.records)
	case MetricRows:
		return field(st.noRows, st.rows)
	case MetricFirstSuccess, MetricLastSuccess:
		if st.successes == 0 {
			return nil, CoverageNoMembers, nil
		}
		t := st.first
		if m == MetricLastSuccess {
			t = st.last
		}
		return v(t.UnixMilli())
	case MetricApprovalMatched, MetricApprovalUnmatched:
		n := int64(0)
		return &n, CoverageNoReceipts, nil
	case MetricApprovalUnknown:
		n := st.successes
		return &n, CoverageNoReceipts, nil
	case MetricPriorExceptions:
		return v(st.exceptions)
	case MetricNoCredential:
		return v(st.noCredential)
	}
	return nil, "", fmt.Errorf("metric %s is not a window metric", m)
}

// window is one comparison window's coverage, its successful count for a
// selector, how many of those are exceptions, how many carry no record
// refs, and the distinct record refs of those that carry them.
type window struct {
	coverage
	successful int64
	exceptions int64
	noRefs     int64
	records    int64
}

// ordinary reports whether the window can set a surge baseline: it is fully
// observed, and no earlier case holds any of its successful completions.
func (w window) ordinary() bool { return w.observed && !w.partial && w.exceptions == 0 }

// spanMetric derives a metric over the comparison windows. priors are the
// prior windows, one period back first.
func spanMetric(m Metric, current window, priors []window) (*int64, Coverage, error) {
	var observed, partial, sum, periods, matched, matching int64
	for _, w := range priors {
		if w.observed {
			observed++
			sum += w.successful
			if w.partial {
				partial++
			}
		}
	}
	for _, w := range append([]window{current}, priors...) {
		if w.observed {
			periods++
			matching += w.successful
			if w.successful > 0 {
				matched++
			}
		}
	}
	v := func(n int64) (*int64, Coverage, error) { return &n, CoverageComplete, nil }
	switch m {
	case MetricPriorWindowsObserved:
		return v(observed)
	case MetricPriorWindowsPartial:
		return v(partial)
	case MetricPriorSuccessful:
		if observed == 0 {
			return nil, CoverageNotObserved, nil
		}
		return v(sum)
	case MetricPeriodsObserved:
		return v(periods)
	case MetricPeriodsWithMatch:
		return v(matched)
	case MetricMatching:
		if periods == 0 {
			return nil, CoverageNotObserved, nil
		}
		return v(matching)
	}
	return nil, "", fmt.Errorf("metric %s is not a span metric", m)
}

// surgeBaseline is what the ordinary prior windows set: how many there are,
// their median and the threshold of rule. learning is true with fewer than
// MinPriorWindows ordinary windows; the median is then zero and the
// threshold is the floor alone, so a large count still surges while
// exceptions or gaps keep the baseline learning.
func surgeBaseline(rule SurgeRule, priors []window) (ordinary, median, threshold int64, learning bool) {
	var counts []int64
	for _, w := range priors {
		if w.ordinary() {
			counts = append(counts, w.successful)
		}
	}
	median, threshold, learning = SurgeThreshold(rule, counts)
	return int64(len(counts)), median, threshold, learning
}

// SurgeThreshold applies rule to the counts of the ordinary prior windows,
// as the surge rule does: the median of the counts and the threshold.
// learning is true with fewer than MinPriorWindows counts; the median is
// then zero and the threshold is the floor alone. A caller that counts
// something other than successful completions, such as failed sign-ins,
// uses it to keep the same rule.
func SurgeThreshold(rule SurgeRule, ordinary []int64) (median, threshold int64, learning bool) {
	if len(ordinary) < MinPriorWindows {
		return 0, rule.Floor, true
	}
	counts := slices.Sorted(slices.Values(ordinary))
	median = counts[(len(counts)-1)/2]
	return median, max(rule.Floor, rule.Factor*median), false
}

// surgeMetric derives a surge baseline metric from the prior windows.
func surgeMetric(m Metric, rule SurgeRule, priors []window) (*int64, Coverage, error) {
	ordinary, median, threshold, learning := surgeBaseline(rule, priors)
	switch m {
	case MetricPriorWindowsOrdinary:
		return &ordinary, CoverageComplete, nil
	case MetricPriorMedian:
		if learning {
			return nil, CoverageLearning, nil
		}
		return &median, CoverageComplete, nil
	case MetricSurgeThreshold:
		return &threshold, CoverageComplete, nil
	}
	return nil, "", fmt.Errorf("metric %s is not a surge metric", m)
}

// breadthBaseline is what the ordinary prior windows set for the breadth
// rule: how many there are, how many of their successful completions carry
// no record refs, and their median distinct count and the threshold. cov
// is CoverageComplete when the median and threshold have values. It is
// CoverageLearning with fewer than MinPriorWindows ordinary windows, and
// CoverageIncomplete or CoverageNotRecorded when an ordinary window has a
// completion without record refs.
func breadthBaseline(rule BreadthRule, priors []window) (ordinary, noRefs, median, threshold int64, cov Coverage) {
	var counts []int64
	var successes int64
	for _, w := range priors {
		if w.ordinary() {
			counts = append(counts, w.records)
			noRefs += w.noRefs
			successes += w.successful
		}
	}
	ordinary = int64(len(counts))
	switch {
	case ordinary < MinPriorWindows:
		return ordinary, noRefs, 0, 0, CoverageLearning
	case noRefs > 0 && noRefs == successes:
		return ordinary, noRefs, 0, 0, CoverageNotRecorded
	case noRefs > 0:
		return ordinary, noRefs, 0, 0, CoverageIncomplete
	}
	slices.Sort(counts)
	median = counts[(len(counts)-1)/2]
	return ordinary, noRefs, median, max(rule.Floor, rule.Factor*median), CoverageComplete
}

// breadthMetric derives a breadth baseline metric from the case window and
// the prior windows.
func breadthMetric(m Metric, rule BreadthRule, current window, priors []window) (*int64, Coverage, error) {
	_, noRefs, median, threshold, cov := breadthBaseline(rule, priors)
	switch m {
	case MetricWithoutRecordRefs:
		n := noRefs + current.noRefs
		return &n, CoverageComplete, nil
	case MetricPriorMedianRecords:
		if cov != CoverageComplete {
			return nil, cov, nil
		}
		return &median, cov, nil
	case MetricBreadthThreshold:
		if cov != CoverageComplete {
			return nil, cov, nil
		}
		return &threshold, cov, nil
	}
	return nil, "", fmt.Errorf("metric %s is not a breadth metric", m)
}

// breadthChange reports whether a lead's case window reaches the breadth
// threshold that its ordinary prior windows set, with record refs on every
// successful completion in those windows.
func breadthChange(rule BreadthRule, current window, priors []window) bool {
	_, _, _, threshold, cov := breadthBaseline(rule, priors)
	return cov == CoverageComplete && current.successful > 0 && current.noRefs == 0 && current.records >= threshold
}

// breadthUnknown reports whether missing record refs keep the breadth rule
// from comparing a lead: enough prior windows are ordinary, some
// successful completion in the case window or an ordinary prior window
// carries no record refs, and the refs that the case window holds already
// reach the floor. Logs without any record refs never reach it.
func breadthUnknown(rule BreadthRule, current window, priors []window) bool {
	ordinary, noRefs, _, _, _ := breadthBaseline(rule, priors)
	return ordinary >= MinPriorWindows && noRefs+current.noRefs > 0 && current.records >= rule.Floor
}

// isBreadthMetric reports whether m is a breadth baseline metric that
// breadthMetric derives.
func isBreadthMetric(m Metric) bool {
	return m == MetricWithoutRecordRefs || m == MetricPriorMedianRecords || m == MetricBreadthThreshold
}

// sharedBaselineFact reports whether a breadth subset records facts of m,
// a surge metric, because the ordinary-window rule is the same. The median
// successful count gives the job of a breadth case its expected requests.
func sharedBaselineFact(m Metric) bool {
	return m == MetricPriorExceptions || m == MetricPriorWindowsOrdinary || m == MetricPriorMedian
}

// breadthFact reports whether only the breadth subset records facts of m.
func breadthFact(m Metric) bool {
	return isBreadthMetric(m) || m == MetricDistinctRecordsRead || m == MetricBreadthFactor || m == MetricBreadthFloor
}

// isSurgeMetric reports whether m is a surge baseline metric over the prior
// windows.
func isSurgeMetric(m Metric) bool {
	return m == MetricPriorWindowsOrdinary || m == MetricPriorMedian || m == MetricSurgeThreshold
}

// surgeFact reports whether only a surge subset records facts of m.
func surgeFact(m Metric) bool {
	return isSurgeMetric(m) || m == MetricPriorExceptions || m == MetricSurgeFactor || m == MetricSurgeFloor ||
		m == MetricNoCredential
}

// spanWindow is the interval a span metric covers, with prior windows one
// period apart.
func spanWindow(m Metric, w Interval, period time.Duration) Interval {
	oldest := w.Prior(PriorDays, period)
	if priorOnly(m) {
		return Interval{From: oldest.From, To: w.Prior(1, period).To}
	}
	return Interval{From: oldest.From, To: w.To}
}

// priorOnly reports whether a span metric covers the prior windows alone,
// without the case window.
func priorOnly(m Metric) bool {
	switch m {
	case MetricPriorWindowsObserved, MetricPriorWindowsPartial, MetricPriorSuccessful,
		MetricPriorOtherCredentials, MetricPriorWithoutCredential,
		MetricPriorWindowsOrdinary, MetricPriorMedian, MetricSurgeThreshold,
		MetricPriorMedianRecords, MetricBreadthThreshold:
		return true
	}
	return false
}

func isSpanMetric(m Metric) bool {
	switch m {
	case MetricPriorWindowsObserved, MetricPriorWindowsPartial, MetricPriorSuccessful, MetricPeriodsObserved,
		MetricPeriodsWithMatch, MetricMatching, MetricPriorOtherCredentials, MetricPriorWithoutCredential,
		MetricFromEarlierCredentials, MetricPriorWindowsOrdinary, MetricPriorMedian, MetricSurgeThreshold,
		MetricWithoutRecordRefs, MetricPriorMedianRecords, MetricBreadthThreshold:
		return true
	}
	return false
}

// callerWindow is one prior window's split of an operation's successful
// completions by caller, relative to one credential.
type callerWindow struct {
	observed     bool
	other        int64
	unidentified int64
}

// callerMetric sums a caller split over the observed prior windows.
func callerMetric(m Metric, priors []callerWindow) (*int64, Coverage, error) {
	var observed, other, unidentified int64
	for _, w := range priors {
		if w.observed {
			observed++
			other += w.other
			unidentified += w.unidentified
		}
	}
	if observed == 0 {
		return nil, CoverageNotObserved, nil
	}
	switch m {
	case MetricPriorOtherCredentials:
		return &other, CoverageComplete, nil
	case MetricPriorWithoutCredential:
		return &unidentified, CoverageComplete, nil
	}
	return nil, "", fmt.Errorf("metric %s is not a caller metric", m)
}

// earlierMetric gives MetricFromEarlierCredentials from the coverage of the
// case window, cov[0], and of each prior window. Without observations in the
// case window or in any prior window, no credential counts as earlier, so
// the fact has no value. A partly observed window can miss a request or an
// earlier credential, so the value is then partly observed too.
func earlierMetric(cov [PriorDays + 1]coverage, n int64) (*int64, Coverage) {
	observed, partial := false, cov[0].partial
	for _, w := range cov[1:] {
		observed = observed || w.observed
		partial = partial || w.partial
	}
	switch {
	case !cov[0].observed || !observed:
		return nil, CoverageNotObserved
	case partial:
		return &n, CoveragePartial
	}
	return &n, CoverageComplete
}

// snapshotMetrics are the facts every case records about its snapshot.
var snapshotMetrics = []Metric{MetricOwnerConfirmedUnique, MetricLines, MetricCompletions, MetricAccepted,
	MetricIgnored, MetricRejected, MetricDuplicates, MetricConflicts, MetricPossibleOverlaps,
	MetricSnapshotFirst, MetricSnapshotLast, MetricNotUniqueRequests}
