package inquiry

import (
	"fmt"
	"strings"
	"time"
)

// HeadlineKind says why the headline leads with its subset.
type HeadlineKind string

// Headline kinds, in priority order.
const (
	// HeadlineFocus: the operator named an operation.
	HeadlineFocus HeadlineKind = "focus"
	// HeadlineWatch: an approved watch rule matched in the window.
	HeadlineWatch HeadlineKind = "watch"
	// HeadlineNewOperation: an operation has successful completions now and
	// none, from any credential, in every observed prior window.
	HeadlineNewOperation HeadlineKind = "new_operation"
	// HeadlineVolumeSurge: an operation and named credential, or an
	// operation whose completions in the window name no credential, reaches
	// the threshold that its ordinary prior windows set under the case's
	// surge rule.
	HeadlineVolumeSurge HeadlineKind = "volume_surge"
	// HeadlineBreadthChange: an operation and named credential, or an
	// operation's completions without a credential, read at least the
	// threshold of distinct records that the ordinary prior windows set
	// under the case's breadth rule. Every successful completion in those
	// windows carries record refs.
	HeadlineBreadthChange HeadlineKind = "breadth_change"
	// HeadlineNewCaller: a named credential made successful completions of
	// a known operation, and every earlier success on it names another
	// credential. Other credentials may share the operation in the window.
	HeadlineNewCaller HeadlineKind = "new_caller"
	// HeadlineCallerChange: a named credential made successful completions
	// of a known operation and none of the earlier successes that name a
	// credential, but the evidence cannot support a new-caller claim: some
	// earlier success names no credential, or too few prior windows are
	// fully observed.
	HeadlineCallerChange HeadlineKind = "caller_change"
	// HeadlineObservedCounts: nothing above applies, so the case leads with
	// the window's counts and makes no novelty claim.
	HeadlineObservedCounts HeadlineKind = "observed_counts"
)

// Headline is the strongest observed fact. Subset is what the case leads
// with; Operation is the subset of its operation from any credential, which
// the novelty claim compares. They are the same subset when the headline
// names no credential. Caller is the subset whose credential the caller
// comparison checks: the headline subset when it names a credential, or a
// credential on the headline's operation that the prior windows do not
// show on it. It is empty when there is none. Breadth lists the subsets
// whose distinct records the case compares with the ordinary prior
// windows: the headline subset of a breadth change, every pair that a
// surge covers with a breadth change or a comparison that lacks record
// refs, or, in a case led by the window, the first pair whose comparison
// lacks record refs. Novel is true only when the case claims that the
// operation is new.
type Headline struct {
	Kind      HeadlineKind
	Subset    string
	Operation string
	Caller    string
	Breadth   []string
	Novel     bool
}

// Subset is a recorded, immutable selection of a case's observations.
// Members counts every outcome; facts count the successful members.
type Subset struct {
	Ref      string
	Selector Selector
	Members  int64
}

// Finding is one fixed template applied to a subset. Evidence lists the
// facts that the template's text reads, in order.
type Finding struct {
	Template string
	Subset   string
	Evidence []string
}

// Finding templates.
const (
	TemplateActivity       = "activity"
	TemplateChange         = "change"
	TemplateSurge          = "volume_surge"
	TemplateBreadth        = "breadth_change"
	TemplateBreadthUnknown = "breadth_unknown"
	TemplateNewCredential  = "new_credential"
	TemplateEarlierCallers = "earlier_callers"
	TemplateCallerSplit    = "caller_split"
	TemplateTenants        = "tenants"
	TemplateCredential     = "credential"
	TemplateNoNewOperation = "no_new_operation"
	TemplateIdentity       = "identity"
	TemplatePartialCase    = "partial_case_window"
	TemplatePartialPrior   = "partial_prior_windows"
	TemplateSkippedWindows = "skipped_windows"
	TemplateExcluded       = "excluded"
)

// Authorization keeps matched, unmatched and unknown completions apart. The
// fields name facts. Without approval evidence every completion is unknown,
// and the remainder never counts as unapproved.
type Authorization struct {
	Conclusion string
	Assessment string
	Subset     string
	Matched    string
	Unmatched  string
	Unknown    string
}

// ExposureStatus says what the case knows about returned data.
type ExposureStatus string

// Exposure statuses.
const (
	ExposureDistinctRecords ExposureStatus = "distinct_records"
	ExposureRows            ExposureStatus = "rows"
	ExposureIncomplete      ExposureStatus = "incomplete"
	ExposureNotRecorded     ExposureStatus = "not_recorded"
	ExposureNoMembers       ExposureStatus = "no_members"
)

// Exposure is what the app returned, for a stated subset. Rows and Records
// name facts.
type Exposure struct {
	Status  ExposureStatus
	Subset  string
	Rows    string
	Records string
}

// Unknown is one question the evidence cannot answer. Subset names the
// breadth subset of an UnknownBreadth, and is empty for the other codes.
type Unknown struct {
	Code     string
	Subset   string
	Evidence []string
}

// Unknown codes.
const (
	UnknownOperator   = "operator"
	UnknownCredential = "credential"
	UnknownTenants    = "tenants"
	UnknownApproval   = "approval"
	UnknownExposure   = "exposure"
	UnknownRetention  = "retention"
	UnknownDuplicates = "duplicates"
	UnknownHistory    = "history"
	UnknownPartial    = "partly_observed"
	UnknownSkipped    = "skipped_windows"
	UnknownCoverage   = "coverage"
	UnknownBreadth    = "breadth"
)

// NextAction is the one next step and who should take it.
type NextAction struct {
	Who      string
	Code     string
	Evidence []string
}

// Next action codes.
const (
	ActionReconcile     = "reconcile_with_owner"
	ActionAskOwner      = "ask_owner_by_time"
	ActionCheckSchedule = "check_scheduled_jobs"
	ActionCheckFocus    = "check_operation_name"
	ActionKeepExport    = "keep_export"
	ActionMoreHistory   = "export_more_history"
	ActionCheckExport   = "check_export"
)

// Case is one checked investigation of a window. Every number in its text
// comes from Facts, and Verify recomputes each fact from the store.
type Case struct {
	ID       string
	Snapshot int64
	Scope    Scope
	Window   Interval
	// Period is how far apart the comparison windows are.
	Period time.Duration
	// Surge is the volume surge rule that the headline applied.
	Surge SurgeRule
	// Breadth is the breadth rule that the headline applied.
	Breadth BreadthRule
	// Lead is the break that the question asked the case to lead with, or
	// nil for the first break.
	Lead *Lead
	// FromFeed says that the snapshot comes from a live feed's store, so
	// its coverage comes from the feed's gaps, not an export's edges.
	FromFeed bool
	Focus    string
	// FocusCredential narrows the focus to one credential on its operation.
	FocusCredential string
	Operator        string
	// Rules are the approved watch rules the headline considered.
	Rules []Rule

	Headline      Headline
	Findings      []Finding
	Authorization Authorization
	Exposure      Exposure
	Unknowns      []Unknown
	NextAction    NextAction

	Subsets []Subset
	// Breakdown lists the subsets of the other operations in the window,
	// most successful completions first.
	Breakdown []string
	// Tenants lists the first MaxTenants tenant refs of the headline
	// subset, in order, when every successful member names one.
	Tenants []string
	Facts   []Fact
	// Watch is the proposed rule, or nil when the case proposes none.
	Watch *WatchPreview
	// Unapproved says that the headline subset holds completions on a
	// route that the owner has not approved. No watch matches them, so the
	// case proposes none.
	Unapproved bool
}

func (c *Case) subset(ref string) (Subset, bool) {
	for _, s := range c.Subsets {
		if s.Ref == ref {
			return s, true
		}
	}
	return Subset{}, false
}

const windowSubset = "S1"

// period is the case's comparison period. A case built before periods
// existed compares dates.
func (c *Case) period() time.Duration {
	if c.Period == 0 {
		return DefaultPeriod
	}
	return c.Period
}

// prior is the window k periods before the case window.
func (c *Case) prior(k int) Interval { return c.Window.Prior(k, c.period()) }

// span is the interval that a span metric of the case covers.
func (c *Case) span(m Metric) Interval { return spanWindow(m, c.Window, c.period()) }

// daily reports whether the comparison windows fall on earlier dates.
func (c *Case) daily() bool { return c.period()%DefaultPeriod == 0 }

// periodNouns are the words for one and many comparison periods.
func (c *Case) periodNouns() (one, many string) {
	switch c.period() {
	case DefaultPeriod:
		return "day", "days"
	case time.Hour:
		return "hour", "hours"
	case 7 * DefaultPeriod:
		return "week", "weeks"
	}
	return "period", "periods"
}

// earlierPeriods is a count of earlier periods with its preposition, such
// as "on 7 earlier days" or "in 7 earlier hours".
func (c *Case) earlierPeriods(n int64) string {
	one, many := c.periodNouns()
	text := plural(n, "earlier "+one, "earlier "+many)
	if c.period() == DefaultPeriod {
		return "on " + text
	}
	return "in " + text
}

// sourceNoun names where the observations come from.
func (c *Case) sourceNoun() string {
	if c.FromFeed {
		return "feed snapshot"
	}
	return "export"
}

// windowLabel names one comparison window: its date for a daily
// comparison, and its date and start time otherwise.
func (c *Case) windowLabel(w Interval) string {
	if c.daily() {
		return dateOf(w.From)
	}
	return dateOf(w.From) + " " + w.From.UTC().Format("15:04")
}

// reader looks facts up for templates and records which facts it read.
type reader struct {
	c    *Case
	idx  map[factKey]int
	used []string
	err  error
}

type factKey struct {
	subset string
	metric Metric
	from   int64
}

func newReader(c *Case) *reader {
	r := &reader{c: c, idx: make(map[factKey]int, len(c.Facts))}
	for i, f := range c.Facts {
		r.idx[keyOf(f.Subset, f.Metric, f.Window.From)] = i
	}
	return r
}

func keyOf(subset string, m Metric, from time.Time) factKey {
	k := factKey{subset: subset, metric: m}
	if !from.IsZero() {
		k.from = from.UnixNano()
	}
	return k
}

func (r *reader) lookup(subset string, m Metric, from time.Time) Fact {
	i, ok := r.idx[keyOf(subset, m, from)]
	if !ok {
		if r.err == nil {
			r.err = fmt.Errorf("case has no %s fact for %q at %s", m, subset, from.UTC().Format(time.RFC3339))
		}
		return Fact{}
	}
	f := r.c.Facts[i]
	for _, id := range r.used {
		if id == f.ID {
			return f
		}
	}
	r.used = append(r.used, f.ID)
	return f
}

// fact returns a subset's fact for the case window, or for the comparison
// span when m is a span metric.
func (r *reader) fact(subset string, m Metric) Fact {
	from := r.c.Window.From
	if isSpanMetric(m) {
		from = r.c.span(m).From
	}
	return r.lookup(subset, m, from)
}

// prior returns a subset's fact for the window k periods back.
func (r *reader) prior(subset string, m Metric, k int) Fact {
	return r.lookup(subset, m, r.c.prior(k).From)
}

// ruleFact returns a rule fact of a surge or breadth subset.
func (r *reader) ruleFact(subset string, m Metric) Fact { return r.lookup(subset, m, time.Time{}) }

// has reports whether the case holds a fact without recording a use.
func (r *reader) has(subset string, m Metric, from time.Time) (Fact, bool) {
	i, ok := r.idx[keyOf(subset, m, from)]
	if !ok {
		return Fact{}, false
	}
	return r.c.Facts[i], true
}

// snapshotFact returns a fact about the whole snapshot.
func (r *reader) snapshotFact(m Metric) Fact { return r.lookup("", m, time.Time{}) }

// wholeSnapshot returns a subset's fact over the whole snapshot.
func (r *reader) wholeSnapshot(subset string, m Metric) Fact { return r.lookup(subset, m, time.Time{}) }

// lookupID returns the fact with the given ID and records it.
func (r *reader) lookupID(id string) Fact {
	for _, f := range r.c.Facts {
		if f.ID == id {
			return r.lookup(f.Subset, f.Metric, f.Window.From)
		}
	}
	if r.err == nil {
		r.err = fmt.Errorf("case has no fact %s", id)
	}
	return Fact{}
}

func (r *reader) selector(ref string) Selector {
	s, ok := r.c.subset(ref)
	if !ok && r.err == nil {
		r.err = fmt.Errorf("case has no subset %s", ref)
	}
	return s.Selector
}

// ownerConfirmed reports whether the owner confirmed that request IDs are
// unique, as a fact.
func (r *reader) ownerConfirmed() bool { return r.snapshotFact(MetricOwnerConfirmedUnique).int() == 1 }

// countsAreLines reports whether some counts are in completion lines: the
// owner did not confirm unique IDs, or some observations do not name a
// unique request.
func (r *reader) countsAreLines() bool {
	return !r.ownerConfirmed() || r.snapshotFact(MetricNotUniqueRequests).int() > 0
}

// callerChange reports whether the caller subset names a credential that
// made none of the earlier successes on a known operation. newCaller says
// whether the facts support calling that credential new: every earlier
// success names a credential, and enough prior windows are fully observed.
func (r *reader) callerChange() (change, newCaller bool) {
	ref, opRef := r.c.Headline.Caller, r.c.Headline.Operation
	if ref == "" || ref == opRef || r.fact(ref, MetricSuccessful).int() == 0 {
		return false, false
	}
	cred, op := r.fact(ref, MetricPriorSuccessful), r.fact(opRef, MetricPriorSuccessful)
	if !cred.known() || cred.int() != 0 || op.int() == 0 {
		return false, false
	}
	unidentified := r.fact(ref, MetricPriorWithoutCredential)
	return true, unidentified.known() && unidentified.int() == 0 && r.fullyObserved() >= MinPriorWindows
}

// callerSplit reports whether the caller subset names a credential, other
// callers also used its operation in the window, and prior windows tell
// which of those callers are earlier ones.
func (r *reader) callerSplit() bool {
	ref, opRef := r.c.Headline.Caller, r.c.Headline.Operation
	if ref == "" || ref == opRef {
		return false
	}
	n := r.fact(ref, MetricSuccessful)
	return n.int() > 0 && r.fact(opRef, MetricSuccessful).int() > n.int() &&
		r.fact(ref, MetricFromEarlierCredentials).known()
}

// ownCaller reports whether the headline subset is the caller subset and
// the caller comparison finds a change on it. A watch keeps its own words.
func (r *reader) ownCaller() (change, newCaller bool) {
	if r.c.Headline.Caller != r.c.Headline.Subset || r.c.Headline.Kind == HeadlineWatch {
		return false, false
	}
	return r.callerChange()
}

// fullyObserved is the number of prior windows the source observed with no
// export edge inside them.
func (r *reader) fullyObserved() int64 {
	return r.fact(windowSubset, MetricPriorWindowsObserved).int() - r.fact(windowSubset, MetricPriorWindowsPartial).int()
}

// focusAbsent reports whether the focus operation appears nowhere in the
// snapshot.
func (r *reader) focusAbsent() bool {
	return r.c.Headline.Kind == HeadlineFocus && r.wholeSnapshot(r.c.Headline.Subset, MetricOperationInSnapshot).int() == 0
}

// narrative is the part of a case that follows from its facts alone.
type narrative struct {
	Novel         bool
	Findings      []Finding
	Authorization Authorization
	Exposure      Exposure
	Unknowns      []Unknown
	NextAction    NextAction
}

// narrate derives the findings, authorization, exposure, unknowns and next
// action from the case's facts. Verify runs it again and compares.
func narrate(c *Case) (narrative, error) {
	r := newReader(c)
	head, opRef := c.Headline.Subset, c.Headline.Operation
	n := r.fact(head, MetricSuccessful)
	observedPriors := r.fact(windowSubset, MetricPriorWindowsObserved).int()
	full := r.fullyObserved()
	var nv narrative
	if c.Headline.Kind != HeadlineObservedCounts {
		opPrior := r.fact(opRef, MetricPriorSuccessful)
		nv.Novel = n.int() > 0 && full >= MinPriorWindows && opPrior.known() && opPrior.int() == 0
	}

	add := func(template, subset string) {
		nv.Findings = append(nv.Findings, Finding{Template: template, Subset: subset})
	}
	windowObserved := r.fact(windowSubset, MetricObservations).known()
	focusAbsent := r.focusAbsent()
	if windowObserved {
		add(TemplateActivity, windowSubset)
		switch {
		case head == windowSubset:
			add(TemplateNoNewOperation, windowSubset)
			for _, ref := range c.Headline.Breadth {
				add(TemplateBreadthUnknown, ref)
			}
		case !focusAbsent:
			add(TemplateChange, head)
			switch c.Headline.Kind {
			case HeadlineVolumeSurge:
				add(TemplateSurge, head)
				for _, ref := range c.Headline.Breadth {
					if r.breadthChange(ref) {
						add(TemplateBreadth, ref)
					} else {
						add(TemplateBreadthUnknown, ref)
					}
				}
			case HeadlineBreadthChange:
				add(TemplateBreadth, head)
			}
			if r.callerSplit() {
				add(TemplateCallerSplit, c.Headline.Caller)
			}
			if change, newCaller := r.callerChange(); newCaller {
				add(TemplateNewCredential, c.Headline.Caller)
			} else if change {
				add(TemplateEarlierCallers, c.Headline.Caller)
			}
			if n.int() > 0 {
				add(TemplateTenants, head)
				if r.selector(head).Credential == "" {
					add(TemplateCredential, head)
				}
			}
		}
	}
	if r.countsAreLines() {
		add(TemplateIdentity, "")
	}
	if r.fact(windowSubset, MetricObservations).Coverage == CoveragePartial {
		add(TemplatePartialCase, windowSubset)
	}
	var skipped bool
	for k := 1; k <= PriorDays; k++ {
		if !r.prior(windowSubset, MetricObservations, k).known() {
			skipped = true
		}
	}
	if r.fact(windowSubset, MetricPriorWindowsPartial).int() > 0 {
		add(TemplatePartialPrior, windowSubset)
	}
	if skipped && observedPriors > 0 {
		add(TemplateSkippedWindows, windowSubset)
	}
	excluded := r.fact(windowSubset, MetricDenied).int() + r.fact(windowSubset, MetricClientErrors).int() +
		r.fact(windowSubset, MetricServerErrors).int()
	if excluded > 0 {
		add(TemplateExcluded, windowSubset)
	}
	if r.err != nil {
		return narrative{}, r.err
	}
	for i := range nv.Findings {
		fr := newReader(c)
		findingText(fr, c, nv.Findings[i])
		if fr.err != nil {
			return narrative{}, fr.err
		}
		nv.Findings[i].Evidence = fr.used
	}

	nv.Authorization = Authorization{
		Conclusion: "unknown",
		Assessment: "insufficient_evidence",
		Subset:     head,
		Matched:    r.fact(head, MetricApprovalMatched).ID,
		Unmatched:  r.fact(head, MetricApprovalUnmatched).ID,
		Unknown:    r.fact(head, MetricApprovalUnknown).ID,
	}

	rows, records := r.fact(head, MetricRows), r.fact(head, MetricDistinctRecords)
	nv.Exposure = Exposure{Subset: head, Rows: rows.ID, Records: records.ID}
	switch {
	case records.known():
		nv.Exposure.Status = ExposureDistinctRecords
	case rows.known():
		nv.Exposure.Status = ExposureRows
	case n.int() == 0:
		nv.Exposure.Status = ExposureNoMembers
	case rows.Coverage == CoverageNotRecorded && records.Coverage == CoverageNotRecorded:
		nv.Exposure.Status = ExposureNotRecorded
	default:
		nv.Exposure.Status = ExposureIncomplete
	}

	unknown := func(code string) { nv.Unknowns = append(nv.Unknowns, Unknown{Code: code}) }
	if n.int() > 0 {
		if r.fact(head, MetricDistinctCredentials).known() {
			unknown(UnknownOperator)
		} else {
			unknown(UnknownCredential)
		}
		if !r.fact(head, MetricDistinctTenants).known() {
			unknown(UnknownTenants)
		}
		unknown(UnknownApproval)
		if nv.Exposure.Status != ExposureDistinctRecords {
			unknown(UnknownExposure)
		}
		unknown(UnknownRetention)
	}
	for _, ref := range c.Headline.Breadth {
		if !r.breadthChange(ref) {
			nv.Unknowns = append(nv.Unknowns, Unknown{Code: UnknownBreadth, Subset: ref})
		}
	}
	if r.countsAreLines() {
		unknown(UnknownDuplicates)
	}
	if full < MinPriorWindows {
		unknown(UnknownHistory)
	}
	if r.fact(windowSubset, MetricObservations).Coverage == CoveragePartial ||
		r.fact(windowSubset, MetricPriorWindowsPartial).int() > 0 {
		unknown(UnknownPartial)
	}
	if skipped && observedPriors > 0 {
		unknown(UnknownSkipped)
	}
	unknown(UnknownCoverage)
	for i := range nv.Unknowns {
		ur := newReader(c)
		unknownText(ur, c, nv.Unknowns[i])
		if ur.err != nil {
			return narrative{}, ur.err
		}
		nv.Unknowns[i].Evidence = ur.used
	}

	nv.NextAction = NextAction{Who: c.Operator}
	credential := head != windowSubset && r.selector(head).Credential != ""
	switch {
	case !windowObserved:
		nv.NextAction.Code = ActionCheckExport
	case focusAbsent:
		nv.NextAction.Code = ActionCheckFocus
	case n.int() > 0 && credential && n.Unit == UnitRequests:
		nv.NextAction.Code = ActionReconcile
	case n.int() > 0 && credential:
		nv.NextAction.Code = ActionAskOwner
	case n.int() > 0 && head != windowSubset:
		nv.NextAction.Code = ActionCheckSchedule
	case full < MinPriorWindows:
		nv.NextAction.Code = ActionMoreHistory
	default:
		nv.NextAction.Code = ActionKeepExport
	}
	ar := newReader(c)
	actionText(ar, c, nv.NextAction)
	if ar.err != nil {
		return narrative{}, ar.err
	}
	nv.NextAction.Evidence = ar.used
	if r.err != nil {
		return narrative{}, r.err
	}
	return nv, nil
}

func (c *Case) apply(nv narrative) {
	c.Headline.Novel = nv.Novel
	c.Findings = nv.Findings
	c.Authorization = nv.Authorization
	c.Exposure = nv.Exposure
	c.Unknowns = nv.Unknowns
	c.NextAction = nv.NextAction
}

// Text helpers. Templates read every number from a fact, and the noun for a
// count from the fact's unit.

func clockText(ms int64) string { return time.UnixMilli(ms).UTC().Format("15:04:05") }

func dateOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

func windowText(w Interval) string {
	from, to := w.From.UTC(), w.To.UTC()
	end := to.Format("15:04")
	if to.Equal(from.Truncate(24 * time.Hour).Add(24 * time.Hour)) {
		end = "24:00"
	}
	if dateOf(from) == dateOf(to) || end == "24:00" {
		return dateOf(from) + " " + from.Format("15:04") + " to " + end + " UTC"
	}
	return dateOf(from) + " " + from.Format("15:04") + " to " + dateOf(to) + " " + end + " UTC"
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// nouns are the words for a count in unit u.
func nouns(u Unit) (one, many string) {
	if u == UnitRequests {
		return "request", "requests"
	}
	return "completion line", "completion lines"
}

// count renders n with the words of unit u, such as "47 successful
// requests" or "48 successful completion lines".
func count(n int64, u Unit, adjective string) string {
	one, many := nouns(u)
	if adjective != "" {
		one, many = adjective+" "+one, adjective+" "+many
	}
	return plural(n, one, many)
}

// manyOf is the plural noun of unit u.
func manyOf(u Unit) string {
	_, many := nouns(u)
	return many
}

// headlineText is the case's first sentence.
func headlineText(r *reader, c *Case) string {
	head := c.Headline.Subset
	n := r.fact(head, MetricSuccessful)
	if !n.known() {
		return "The source has no observations from " + windowText(c.Window) + "."
	}
	successful := count(n.int(), n.Unit, "successful")
	if c.Headline.Kind == HeadlineObservedCounts {
		return "The window holds " + successful + "."
	}
	op := r.selector(head).Operation
	change, newCaller := r.ownCaller()
	verb := "come"
	if n.int() == 1 {
		verb = "comes"
	}
	switch {
	case r.focusAbsent():
		return "No date in this export has " + manyOf(n.Unit) + " for " + op + ". Check the operation name."
	case n.int() == 0:
		return "The window holds no successful " + manyOf(n.Unit) + " for " + op + "."
	case c.Headline.Kind == HeadlineVolumeSurge:
		return surgeHeadline(r, c, successful, op, verb)
	case c.Headline.Kind == HeadlineBreadthChange:
		return breadthHeadline(r, c, successful, op, verb)
	case newCaller:
		return fmt.Sprintf("%s for %s %s from credential %s, which is new to this operation.",
			successful, op, verb, r.selector(head).Credential)
	case change:
		return fmt.Sprintf("%s for %s %s from credential %s, which the observed prior windows do not show for this operation.",
			successful, op, verb, r.selector(head).Credential)
	case c.Headline.Kind == HeadlineWatch && n.int() == 1:
		return successful + " for " + op + " matches an approved watch rule."
	case c.Headline.Kind == HeadlineWatch:
		return successful + " for " + op + " match an approved watch rule."
	case c.Headline.Novel && n.int() == 1:
		return successful + " for " + op + " needs review."
	case c.Headline.Novel:
		return successful + " for " + op + " need review."
	}
	return "The window holds " + successful + " for " + op + "."
}

// surgeHeadline leads a volume surge case with the count and the threshold
// that the ordinary prior windows set.
func surgeHeadline(r *reader, c *Case, successful, op, verb string) string {
	head := c.Headline.Subset
	threshold := r.fact(head, MetricSurgeThreshold)
	sel := r.selector(head)
	if cred := sel.Credential; cred != "" {
		return fmt.Sprintf("%s for %s %s from credential %s, at or above the surge threshold of %d that the ordinary prior windows set.",
			successful, op, verb, cred, threshold.int())
	}
	if sel.NoCredential {
		name := "name"
		if verb == "comes" {
			name = "names"
		}
		return fmt.Sprintf("%s for %s %s no credential, at or above the surge threshold of %d that their ordinary prior windows set.",
			successful, op, name, threshold.int())
	}
	return fmt.Sprintf("The window holds %s for %s, at or above the surge threshold of %d that the ordinary prior windows set.",
		successful, op, threshold.int())
}

// breadthHeadline leads a breadth change case with the distinct records
// and the threshold that the ordinary prior windows set.
func breadthHeadline(r *reader, c *Case, successful, op, verb string) string {
	head := c.Headline.Subset
	records, threshold := r.fact(head, MetricDistinctRecordsRead), r.fact(head, MetricBreadthThreshold)
	sel := r.selector(head)
	who, set := "", "the ordinary prior windows set"
	switch {
	case sel.Credential != "":
		who = " from credential " + sel.Credential
	case sel.NoCredential && verb == "comes":
		who, set = " that names no credential", "its ordinary prior windows set"
	case sel.NoCredential:
		who, set = " that name no credential", "their ordinary prior windows set"
	}
	return fmt.Sprintf("%s for %s%s read %s, at or above the breadth threshold of %d that %s.",
		successful, op, who, plural(records.int(), "distinct record", "distinct records"), threshold.int(), set)
}

// breadthWho names a breadth subset inside a sentence, such as "credential
// key_1 on GET /a".
func breadthWho(sel Selector) string {
	switch {
	case sel.Credential != "":
		return "credential " + sel.Credential + " on " + sel.Operation
	case sel.NoCredential:
		return "the completions on " + sel.Operation + " that name no credential"
	}
	return sel.Operation
}

// breadthChange reports whether the facts of a breadth subset show a
// breadth change: its distinct records in the case window reach the
// threshold, and both are known, so every compared completion carries
// record refs.
func (r *reader) breadthChange(ref string) bool {
	records, threshold := r.fact(ref, MetricDistinctRecordsRead), r.fact(ref, MetricBreadthThreshold)
	return records.known() && threshold.known() && records.int() >= threshold.int()
}

// breadthText credits a breadth change to the breadth rule: how the
// ordinary prior windows set the threshold that the subset's distinct
// records reach. A subset that a surge covers opens no case of its own.
func breadthText(r *reader, c *Case, s string) string {
	records := r.fact(s, MetricDistinctRecordsRead)
	ordinary := r.fact(s, MetricPriorWindowsOrdinary)
	median, threshold := r.fact(s, MetricPriorMedianRecords), r.fact(s, MetricBreadthThreshold)
	factor, floor := r.ruleFact(s, MetricBreadthFactor), r.ruleFact(s, MetricBreadthFloor)
	missing := r.fact(s, MetricWithoutRecordRefs)
	sel := r.selector(s)
	who := "this operation"
	switch {
	case sel.Credential != "":
		who = "credential " + sel.Credential + " on this operation"
	case sel.NoCredential:
		who = "the completions on this operation that name no credential"
	}
	one, _ := nouns(missing.Unit)
	out := fmt.Sprintf("Under the breadth rule, %s ordinary for %s, and their median is %s. The breadth threshold is "+
		"%d times the median and at least %d, so it is %d. In the window, %s read %s. Every successful %s in these "+
		"windows carries record refs.",
		plural(ordinary.int(), "prior window is", "prior windows are"), who,
		plural(median.int(), "distinct record", "distinct records"), factor.int(), floor.int(), threshold.int(), who,
		plural(records.int(), "distinct record", "distinct records"), one)
	out += exceptionClause(exceptionWindows(r, s))
	if c.Headline.Kind == HeadlineVolumeSurge {
		out += " The surge already covers these requests, so the breadth change opens no case of its own."
	}
	return out + " Broader access needs review. An approved job, such as an indexer, can explain it."
}

// breadthUnknownText says that missing record refs keep the breadth rule
// from comparing a subset, with how many completions lack them.
func breadthUnknownText(r *reader, s string) string {
	missing := r.fact(s, MetricWithoutRecordRefs)
	ordinary := r.fact(s, MetricPriorWindowsOrdinary)
	records := r.fact(s, MetricDistinctRecordsRead)
	r.fact(s, MetricPriorMedianRecords)
	verb := "carry"
	if missing.int() == 1 {
		verb = "carries"
	}
	out := fmt.Sprintf("For %s, %s in the case window and the %s %s no record refs.", breadthWho(r.selector(s)),
		count(missing.int(), missing.Unit, "successful"),
		plural(ordinary.int(), "ordinary prior window", "ordinary prior windows"), verb)
	if records.known() {
		out += " The case window holds " + plural(records.int(), "distinct record", "distinct records") + "."
	}
	return out + " The logs lack the references to compare distinct records with earlier windows, so this case makes no breadth claim."
}

// exceptionWindows counts the prior windows in which an earlier case holds
// some of the subset's successful completions.
func exceptionWindows(r *reader, s string) int64 {
	var n int64
	for k := 1; k <= PriorDays; k++ {
		if r.prior(s, MetricPriorExceptions, k).int() > 0 {
			n++
		}
	}
	return n
}

// exceptionClause says which prior windows are exceptions, or nothing.
func exceptionClause(n int64) string {
	switch n {
	case 0:
		return ""
	case 1:
		return " 1 prior window is an exception: an earlier case already holds completions in it, so it does not set the threshold."
	}
	return fmt.Sprintf(" %d prior windows are exceptions: an earlier case already holds completions in them, so they do not set the threshold.", n)
}

// surgeText shows how the ordinary prior windows set the threshold that the
// headline count reaches. While too few windows are ordinary, the
// threshold is the floor alone.
func surgeText(r *reader, s string) string {
	n := r.fact(s, MetricSuccessful)
	ordinary := r.fact(s, MetricPriorWindowsOrdinary)
	median, threshold := r.fact(s, MetricPriorMedian), r.fact(s, MetricSurgeThreshold)
	factor, floor := r.ruleFact(s, MetricSurgeFactor), r.ruleFact(s, MetricSurgeFloor)
	sel := r.selector(s)
	cred := sel.Credential
	who := "this operation"
	switch {
	case cred != "":
		who = "credential " + cred + " on this operation"
	case sel.NoCredential:
		who = "the completions on this operation that name no credential"
	}
	var out string
	if median.known() {
		out = fmt.Sprintf("%s ordinary for %s, and their median is %d. The surge threshold is %d times the median "+
			"and at least %d, so it is %d. The window holds %d.",
			plural(ordinary.int(), "prior window is", "prior windows are"), who, median.int(), factor.int(), floor.int(),
			threshold.int(), n.int())
	} else {
		out = fmt.Sprintf("Only %s ordinary for %s, so its baseline is still learning, and the surge threshold is "+
			"the floor alone, %d. The window holds %d.",
			plural(ordinary.int(), "prior window is", "prior windows are"), who, threshold.int(), n.int())
	}
	// A surge of a whole operation names no caller. It says how many of its
	// completions name no credential, so a gap in caller logging shows.
	if none := r.fact(s, MetricNoCredential); cred == "" && !sel.NoCredential && none.int() > 0 {
		out += fmt.Sprintf(" %d of the %d name no credential.", none.int(), n.int())
	}
	return out + exceptionClause(exceptionWindows(r, s))
}

func findingText(r *reader, c *Case, f Finding) string {
	switch f.Template {
	case TemplateActivity:
		return activityText(r, f.Subset)
	case TemplateChange:
		return changeText(r, c, f.Subset)
	case TemplateSurge:
		return surgeText(r, f.Subset)
	case TemplateBreadth:
		return breadthText(r, c, f.Subset)
	case TemplateBreadthUnknown:
		return breadthUnknownText(r, f.Subset)
	case TemplateNewCredential:
		r.fact(f.Subset, MetricPriorSuccessful)
		other := r.fact(f.Subset, MetricPriorOtherCredentials)
		r.fact(f.Subset, MetricPriorWithoutCredential)
		return fmt.Sprintf("Credential %s is new to this operation. The %s show none from it and %d from other credentials. "+
			"Every earlier success names a credential.", r.selector(f.Subset).Credential, observedPriorsText(r), other.int())
	case TemplateEarlierCallers:
		cred := r.selector(f.Subset).Credential
		mine := r.fact(f.Subset, MetricPriorSuccessful)
		other := r.fact(f.Subset, MetricPriorOtherCredentials)
		unidentified := r.fact(f.Subset, MetricPriorWithoutCredential)
		out := fmt.Sprintf("The %s show %d from credential %s, %d from other credentials and %d with no credential.",
			observedPriorsText(r), mine.int(), cred, other.int(), unidentified.int())
		if unidentified.int() > 0 {
			return out + " So this case does not claim that credential " + cred + " is new to this operation."
		}
		return out + " Too few prior windows are fully observed, so this case does not claim that credential " +
			cred + " is new to this operation."
	case TemplateCallerSplit:
		sel := r.selector(f.Subset)
		all := r.fact(c.Headline.Operation, MetricSuccessful)
		n := r.fact(f.Subset, MetricSuccessful)
		earlier := r.fact(f.Subset, MetricFromEarlierCredentials)
		verb := "come"
		if n.int() == 1 {
			verb = "comes"
		}
		out := fmt.Sprintf("Of the %s for %s in the window, %d %s from credential %s and %d from credentials that the %s show on this operation.",
			count(all.int(), all.Unit, "successful"), sel.Operation, n.int(), verb, sel.Credential, earlier.int(), observedPriorsText(r))
		if all.int() > n.int()+earlier.int() {
			out += " The others come from credentials that the observed prior windows do not show, or name no credential."
		}
		return out
	case TemplateTenants:
		n := r.fact(f.Subset, MetricSuccessful)
		t := r.fact(f.Subset, MetricDistinctTenants)
		in := count(n.int(), n.Unit, "")
		switch {
		case t.known():
			ids := plural(t.int(), "tenant ID appears", "tenant IDs appear")
			return ids + " in the " + in + ": " + tenantList(c.Tenants, t.int()) + "."
		case t.Coverage == CoverageIncomplete:
			return "Some of the " + in + " have no tenant ID, so the tenant count is unknown."
		}
		return "These logs cannot identify the tenants."
	case TemplateCredential:
		n := r.fact(f.Subset, MetricSuccessful)
		k := r.fact(f.Subset, MetricDistinctCredentials)
		switch {
		case k.known():
			return plural(k.int(), "credential appears", "credentials appear") + " in the " + count(n.int(), n.Unit, "") + "."
		case k.Coverage == CoverageIncomplete:
			return "Some of the " + count(n.int(), n.Unit, "") + " have no credential ID."
		}
		return "These logs cannot identify the credential."
	case TemplateNoNewOperation:
		if r.fullyObserved() >= MinPriorWindows {
			return "No operation in the window is new compared with the " + observedPriorsText(r) + "."
		}
		return noNoveltyText(r)
	case TemplateIdentity:
		if r.ownerConfirmed() {
			missing := r.snapshotFact(MetricNotUniqueRequests)
			return fmt.Sprintf("Request IDs are confirmed unique, but %s no unique request ID. "+
				"Counts that include such a line are in completion lines, and no request ID list includes them.",
				plural(missing.int(), "completion line has", "completion lines have"))
		}
		out := "Each completion line counts once, because request IDs are not confirmed unique."
		if o := r.snapshotFact(MetricPossibleOverlaps); o.int() > 0 {
			out += fmt.Sprintf(" In the whole %s, %s on more than one line, so some lines may repeat a request.",
				c.sourceNoun(), plural(o.int(), "request ID appears", "request IDs appear"))
		}
		return out + " Nightwatch withholds the request ID list."
	case TemplatePartialCase:
		if c.FromFeed {
			return "A gap in the feed overlaps the case window, so the counts may miss activity in it."
		}
		var parts []string
		if first := r.snapshotFact(MetricSnapshotFirst); c.Window.contains(time.UnixMilli(first.int())) {
			parts = append(parts, "The export starts inside the case window, at "+clockText(first.int())+
				" UTC, so earlier activity in the window is not covered.")
		}
		if last := r.snapshotFact(MetricSnapshotLast); c.Window.contains(time.UnixMilli(last.int())) {
			parts = append(parts, "The export ends inside the case window, at "+clockText(last.int())+
				" UTC, so later activity in the window is not covered.")
		}
		return strings.Join(parts, " ")
	case TemplatePartialPrior:
		var dates []string
		for k := PriorDays; k >= 1; k-- {
			if r.prior(windowSubset, MetricObservations, k).Coverage == CoveragePartial {
				dates = append(dates, c.windowLabel(c.prior(k)))
			}
		}
		why := "The export starts or ends inside these prior windows"
		if c.FromFeed {
			why = "A gap in the feed, or the time before the feed's coverage, overlaps these prior windows"
		}
		return why + ", so they are only partly observed: " + strings.Join(dates, ", ") + "."
	case TemplateSkippedWindows:
		var dates []string
		for k := PriorDays; k >= 1; k-- {
			if !r.prior(windowSubset, MetricObservations, k).known() {
				dates = append(dates, c.windowLabel(c.prior(k)))
			}
		}
		return "These prior windows have no observations: " + strings.Join(dates, ", ") +
			". The case counts them as unknown, not as zero."
	case TemplateExcluded:
		d := r.fact(windowSubset, MetricDenied)
		ce := r.fact(windowSubset, MetricClientErrors).int()
		se := r.fact(windowSubset, MetricServerErrors).int()
		return fmt.Sprintf("The window also holds %d denied, %d client error and %d server error %s. Success counts exclude them.",
			d.int(), ce, se, manyOf(d.Unit))
	}
	if r.err == nil {
		r.err = fmt.Errorf("unknown finding template %q", f.Template)
	}
	return ""
}

// tenantList names the first tenants and how many more there are.
func tenantList(listed []string, total int64) string {
	out := strings.Join(listed, ", ")
	if more := total - int64(len(listed)); more > 0 {
		out += fmt.Sprintf(", and %d more", more)
	}
	return out
}

func observedPriorsText(r *reader) string {
	return plural(r.fact(windowSubset, MetricPriorWindowsObserved).int(), "observed prior window", "observed prior windows")
}

// noNoveltyText says why the case makes no novelty claim.
func noNoveltyText(r *reader) string {
	observed := r.fact(windowSubset, MetricPriorWindowsObserved).int()
	full := r.fullyObserved()
	switch {
	case observed == 0:
		return "No prior window has observations, so this case makes no novelty claim and reports only what the window shows."
	case full < observed:
		return fullyObservedText(full, r) + ", so this case makes no novelty claim."
	}
	return fmt.Sprintf("Only %s, so this case makes no novelty claim.",
		plural(observed, "prior window has observations", "prior windows have observations"))
}

// fullyObservedText says how many of the observed prior windows are fully
// observed, such as "Only 1 of the 2 observed prior windows is fully
// observed".
func fullyObservedText(full int64, r *reader) string {
	verb := "are"
	if full == 1 {
		verb = "is"
	}
	return fmt.Sprintf("Only %d of the %s %s fully observed", full, observedPriorsText(r), verb)
}

func activityText(r *reader, s string) string {
	n := r.fact(s, MetricSuccessful)
	if n.int() == 0 {
		return "The window has observations but no successful " + manyOf(n.Unit) + "."
	}
	first, last := r.fact(s, MetricFirstSuccess), r.fact(s, MetricLastSuccess)
	from := ""
	if k := r.fact(s, MetricDistinctCredentials); k.known() {
		from = " from " + plural(k.int(), "credential", "credentials")
	}
	out := fmt.Sprintf("Between %s and %s UTC, the logs show %s%s.", clockText(first.int()), clockText(last.int()),
		count(n.int(), n.Unit, "successful"), from)

	var values []int64
	for k := 1; k <= PriorDays; k++ {
		if p := r.prior(s, MetricSuccessful, k); p.known() {
			values = append(values, p.int())
		}
	}
	// Without observed prior windows, the change or no-new-operation
	// finding says so.
	if len(values) == 0 {
		return out
	}
	lo, hi := values[0], values[0]
	for _, v := range values {
		lo, hi = min(lo, v), max(hi, v)
	}
	switch {
	case lo == n.int() && hi == n.int():
		return out + " Each of the " + observedPriorsText(r) + " had the same total."
	case lo == hi:
		return out + fmt.Sprintf(" Each of the %s had %d.", observedPriorsText(r), lo)
	}
	return out + fmt.Sprintf(" The %s had between %d and %d.", observedPriorsText(r), lo, hi)
}

// changeText describes the headline subset and compares its operation, from
// any credential, with the prior windows.
func changeText(r *reader, c *Case, s string) string {
	sel := r.selector(s)
	n := r.fact(s, MetricSuccessful)
	var out string
	if n.int() == 0 {
		out = "The logs show no successful " + manyOf(n.Unit) + " for " + sel.Operation + " in the window."
	} else {
		from := ""
		switch {
		case sel.Credential != "":
			from = " from credential " + sel.Credential
		case sel.NoCredential:
			from = " without a credential"
		}
		first, last := r.fact(s, MetricFirstSuccess), r.fact(s, MetricLastSuccess)
		out = fmt.Sprintf("The logs show %s for %s%s between %s and %s UTC.", count(n.int(), n.Unit, "successful"),
			sel.Operation, from, clockText(first.int()), clockText(last.int()))
	}
	scope := " for this operation"
	if sel.Credential != "" || sel.NoCredential {
		scope = " for this operation from any credential"
	}
	prior := r.fact(c.Headline.Operation, MetricPriorSuccessful)
	switch {
	case !prior.known():
		return out + " " + noNoveltyText(r)
	case prior.int() == 0 && n.int() > 0 && r.fullyObserved() < MinPriorWindows:
		return out + " The " + observedPriorsText(r) + " show none" + scope + ". " + noNoveltyText(r)
	case prior.int() == 0:
		return out + " The " + observedPriorsText(r) + " show none" + scope + "."
	}
	return out + fmt.Sprintf(" The %s show %d%s.", observedPriorsText(r), prior.int(), scope)
}

func authorizationText(r *reader, c *Case) string {
	a := c.Authorization
	m := r.lookupID(a.Matched)
	u := r.lookupID(a.Unmatched)
	k := r.lookupID(a.Unknown)
	return fmt.Sprintf("Unknown. No approval records were supplied. %d matched, %d unmatched, %d unknown.", m.int(), u.int(), k.int())
}

func exposureText(r *reader, c *Case) string {
	e := c.Exposure
	n := r.fact(e.Subset, MetricSuccessful)
	switch e.Status {
	case ExposureDistinctRecords:
		return fmt.Sprintf("The responses in the %s returned %s.", count(n.int(), n.Unit, "successful"),
			plural(r.lookupID(e.Records).int(), "distinct record", "distinct records"))
	case ExposureRows:
		return fmt.Sprintf("The responses in the %s returned %s. The logs do not list which records.",
			count(n.int(), n.Unit, "successful"), plural(r.lookupID(e.Rows).int(), "row", "rows"))
	case ExposureNoMembers:
		return "No successful " + manyOf(n.Unit) + " are in scope."
	case ExposureNotRecorded:
		return "Not recorded. The logs hold no row counts or record refs for the " + count(n.int(), n.Unit, "successful") + "."
	}
	return "Incomplete. Some of the " + count(n.int(), n.Unit, "successful") + " lack row counts or record refs."
}

func unknownText(r *reader, c *Case, u Unknown) string {
	head := c.Headline.Subset
	switch u.Code {
	case UnknownOperator:
		return "Who operated the credential."
	case UnknownCredential:
		if r.fact(head, MetricDistinctCredentials).Coverage == CoverageIncomplete {
			return "Which credential made some of the completions. They have no credential ID."
		}
		return "Which credential made the completions. These logs cannot identify it."
	case UnknownTenants:
		if r.fact(head, MetricDistinctTenants).Coverage == CoverageIncomplete {
			return "Which tenants some of the completions concern. They have no tenant ID."
		}
		return "Which tenants the completions concern. These logs cannot identify them."
	case UnknownApproval:
		return "Whether anyone approved the requests. No approval records were supplied."
	case UnknownExposure:
		return "Which records the responses held."
	case UnknownRetention:
		return "What the recipient kept. Server logs cannot show retention."
	case UnknownDuplicates:
		if r.ownerConfirmed() {
			return "Whether a completion line without a unique request ID repeats another request."
		}
		if o := r.snapshotFact(MetricPossibleOverlaps); o.int() > 0 {
			return fmt.Sprintf("Whether some completion lines repeat a request. %s on more than one line.",
				plural(o.int(), "request ID appears", "request IDs appear"))
		}
		return "Whether some completion lines repeat a request. Request IDs are not confirmed unique."
	case UnknownHistory:
		observed := r.fact(windowSubset, MetricPriorWindowsObserved).int()
		if observed == 0 {
			return "Whether this activity is new. No prior window has observations."
		}
		if full := r.fullyObserved(); full < observed {
			return "Whether this activity is new. " + fullyObservedText(full, r) + "."
		}
		return "Whether this activity is new. Only " +
			plural(observed, "prior window has observations.", "prior windows have observations.")
	case UnknownPartial:
		if c.FromFeed {
			return "What happened in the parts of windows that the feed did not cover."
		}
		return "What happened in the parts of windows that the export does not cover."
	case UnknownSkipped:
		return "What happened in the prior windows without observations."
	case UnknownBreadth:
		ref := u.Subset
		missing := r.fact(ref, MetricWithoutRecordRefs)
		return fmt.Sprintf("Whether %s read more distinct records than before. The logs lack record refs on %s.",
			breadthWho(r.selector(ref)), count(missing.int(), missing.Unit, "successful"))
	case UnknownCoverage:
		if c.FromFeed {
			return "Whether the feed delivered every request. Nightwatch cannot verify full coverage."
		}
		return "Whether the export holds every request. Nightwatch cannot verify full coverage."
	}
	if r.err == nil {
		r.err = fmt.Errorf("unknown code %q", u.Code)
	}
	return ""
}

func actionText(r *reader, c *Case, a NextAction) string {
	head := c.Headline.Subset
	switch a.Code {
	case ActionReconcile:
		n := r.fact(head, MetricSuccessful)
		return fmt.Sprintf("Preserve the logs. Ask the credential's owner to reconcile the %s against its job history.",
			plural(n.int(), "request ID", "request IDs"))
	case ActionAskOwner:
		first, last := r.fact(head, MetricFirstSuccess), r.fact(head, MetricLastSuccess)
		return fmt.Sprintf("Preserve the logs. Ask the credential's owner to check its job history from %s to %s UTC.",
			clockText(first.int()), clockText(last.int()))
	case ActionCheckSchedule:
		first, last := r.fact(head, MetricFirstSuccess), r.fact(head, MetricLastSuccess)
		return fmt.Sprintf("Preserve the logs. Ask the team that runs scheduled jobs on this app to check the completions from %s to %s UTC.",
			clockText(first.int()), clockText(last.int()))
	case ActionCheckFocus:
		return "Check the operation name against the export. Then run the investigation again."
	case ActionMoreHistory:
		if c.period() == DefaultPeriod {
			return fmt.Sprintf("Export logs for the %d dates before the window. Then run the investigation again.", PriorDays)
		}
		_, many := c.periodNouns()
		return fmt.Sprintf("Export logs for the %d %s before the window. Then run the investigation again.", PriorDays, many)
	case ActionCheckExport:
		return "Check that the export covers the window. Then run the investigation again."
	case ActionKeepExport:
		if c.Focus == "" {
			return "Keep the log export with this case. If the notice names an operation, run the investigation again with that focus."
		}
		return "Keep the log export with this case."
	}
	if r.err == nil {
		r.err = fmt.Errorf("unknown action %q", a.Code)
	}
	return ""
}

// who names the person for use inside a sentence.
func (a NextAction) who() string {
	if a.Who == "" {
		return "the operator"
	}
	return a.Who
}
