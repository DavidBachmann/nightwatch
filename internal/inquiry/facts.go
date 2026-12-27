package inquiry

import "fmt"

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
}

// countMetrics count completions, so their unit follows the identity rule.
var countMetrics = map[Metric]bool{
	MetricObservations: true, MetricSuccessful: true, MetricDenied: true, MetricClientErrors: true,
	MetricServerErrors: true, MetricApprovalMatched: true, MetricApprovalUnmatched: true,
	MetricApprovalUnknown: true, MetricPriorSuccessful: true, MetricMatching: true,
	MetricOperationInSnapshot: true, MetricPriorOtherCredentials: true, MetricPriorWithoutCredential: true,
	MetricFromEarlierCredentials: true,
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
	}
	return nil, "", fmt.Errorf("metric %s is not a window metric", m)
}

// window is one comparison window's coverage and its successful count for
// a selector.
type window struct {
	coverage
	successful int64
}

// spanMetric derives a metric over the comparison windows. priors are the
// prior windows, one date back first.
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

// spanWindow is the interval a span metric covers.
func spanWindow(m Metric, w Interval) Interval {
	oldest := w.Prior(PriorDays)
	if priorOnly(m) {
		return Interval{From: oldest.From, To: w.Prior(1).To}
	}
	return Interval{From: oldest.From, To: w.To}
}

// priorOnly reports whether a span metric covers the prior windows alone,
// without the case window.
func priorOnly(m Metric) bool {
	switch m {
	case MetricPriorWindowsObserved, MetricPriorWindowsPartial, MetricPriorSuccessful,
		MetricPriorOtherCredentials, MetricPriorWithoutCredential:
		return true
	}
	return false
}

func isSpanMetric(m Metric) bool {
	switch m {
	case MetricPriorWindowsObserved, MetricPriorWindowsPartial, MetricPriorSuccessful, MetricPeriodsObserved,
		MetricPeriodsWithMatch, MetricMatching, MetricPriorOtherCredentials, MetricPriorWithoutCredential,
		MetricFromEarlierCredentials:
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
