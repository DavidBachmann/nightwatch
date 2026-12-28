package inquiry

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Summary holds the case's key numbers for machines. The focus keys
// describe the headline subset; they are nil when the case leads with the
// whole window. A nil value means the evidence cannot give it. Counts are in
// the unit of the case's identity rule.
type Summary struct {
	SuccessfulReads        *int64 `json:"successful_reads"`
	FocusReads             *int64 `json:"focus_reads"`
	DistinctTenantsInFocus *int64 `json:"distinct_tenants_in_focus"`
	CredentialKnown        bool   `json:"credential_known"`
	PriorWindowsObserved   int64  `json:"prior_windows_observed"`
	PriorFocusReads        *int64 `json:"prior_focus_reads"`
	Authorization          string `json:"authorization"`
	DistinctRecordsInFocus *int64 `json:"distinct_records_in_focus"`
}

func (c *Case) summary(r *reader) Summary {
	s := Summary{
		SuccessfulReads:      r.fact(windowSubset, MetricSuccessful).Value,
		CredentialKnown:      r.fact(windowSubset, MetricCredentialKnown).int() == 1,
		PriorWindowsObserved: r.fact(windowSubset, MetricPriorWindowsObserved).int(),
		Authorization:        c.Authorization.Conclusion,
	}
	if head := c.Headline.Subset; head != windowSubset {
		s.FocusReads = r.fact(head, MetricSuccessful).Value
		s.DistinctTenantsInFocus = r.fact(head, MetricDistinctTenants).Value
		s.PriorFocusReads = r.fact(head, MetricPriorSuccessful).Value
		s.DistinctRecordsInFocus = r.fact(head, MetricDistinctRecords).Value
	}
	return s
}

// Summary returns the case's key numbers.
func (c *Case) Summary() (Summary, error) {
	r := newReader(c)
	s := c.summary(r)
	return s, r.err
}

// answer is the text a reader sees first: the headline, what changed, the
// limits and the next step.
type answer struct {
	headline string
	change   []string
	limits   []string
	next     string
}

func (c *Case) answer(r *reader) answer {
	a := answer{headline: headlineText(r, c)}
	for _, f := range c.Findings {
		switch f.Template {
		case TemplateActivity, TemplateChange, TemplateSurge, TemplateBreadth, TemplateBreadthUnknown, TemplateCallerSplit,
			TemplateNewCredential, TemplateEarlierCallers, TemplateTenants, TemplateCredential, TemplateNoNewOperation,
			TemplatePartialPrior, TemplateSkippedWindows:
			a.change = append(a.change, findingText(r, c, f))
		case TemplateIdentity, TemplatePartialCase:
			a.limits = append(a.limits, findingText(r, c, f))
		}
	}
	head := c.Headline.Subset
	if r.fact(head, MetricSuccessful).int() > 0 {
		switch c.Exposure.Status {
		case ExposureDistinctRecords, ExposureRows:
			a.limits = append(a.limits, exposureText(r, c))
		default:
			a.limits = append(a.limits, "The logs do not show which records the responses held.")
		}
		if r.fact(head, MetricDistinctCredentials).known() {
			a.limits = append(a.limits, "Nightwatch cannot tell who operated the credential or whether anyone approved the requests.")
		} else {
			a.limits = append(a.limits, "Nightwatch cannot tell whether anyone approved the requests.")
		}
	}
	a.next = actionText(r, c, c.NextAction)
	return a
}

// Text renders the case for a terminal, answer first.
func (c *Case) Text() (string, error) {
	r := newReader(c)
	var b strings.Builder
	a := c.answer(r)
	b.WriteString(a.headline + "\n\n")
	if len(a.change) > 0 {
		b.WriteString(strings.Join(a.change, " ") + "\n\n")
	}
	if len(a.limits) > 0 {
		b.WriteString(strings.Join(a.limits, " ") + "\n\n")
	}
	fmt.Fprintf(&b, "Next step for %s: %s\n\n", c.NextAction.who(), a.next)

	b.WriteString(strings.Repeat("-", 72) + "\n")
	fmt.Fprintf(&b, "%-14s %s\n", "Case", c.ID+" · snapshot "+fmt.Sprint(c.Snapshot))
	fmt.Fprintf(&b, "%-14s %s\n", "App", scopeText(c.Scope))
	fmt.Fprintf(&b, "%-14s %s\n", "Window", windowText(c.Window))
	if c.period() != DefaultPeriod {
		fmt.Fprintf(&b, "%-14s %s\n", "Period", periodText(c.period()))
	}
	if c.Focus != "" {
		fmt.Fprintf(&b, "%-14s %s\n", "Focus", c.focusText())
	}
	fmt.Fprintf(&b, "%-14s %s\n", "Headline", c.Headline.Subset+", "+subsetText(c, c.Headline.Subset))
	fmt.Fprintf(&b, "%-14s %s\n", "Counts", identityText(r))
	fmt.Fprintf(&b, "%-14s %s\n", "Lines", linesText(r, c))

	b.WriteString("\nFindings\n")
	for _, f := range c.Findings {
		fmt.Fprintf(&b, "  %s  [%s]\n", findingText(r, c, f), strings.Join(f.Evidence, " "))
	}

	b.WriteString("\nComparison, " + c.comparisonText() + "\n")
	rows := c.comparisonRows(r)
	width := 18
	for _, row := range rows {
		width = max(width, len(row[0])+1)
	}
	for _, row := range rows {
		line := fmt.Sprintf("  %-*s %-14s %-14s", width, row[0], row[1], row[2])
		for _, cell := range row[3:] {
			line += fmt.Sprintf(" %-14s", cell)
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	for _, l := range c.columnLabels() {
		b.WriteString("  " + l + "\n")
	}

	if len(c.Breakdown) > 0 || c.unlisted(r) > 0 {
		b.WriteString("\nOther operations in the window\n")
		for _, row := range c.breakdownRows(r) {
			fmt.Fprintf(&b, "  %-4s %s\n", row[0], row[1])
		}
		if n := c.unlisted(r); n > 0 {
			fmt.Fprintf(&b, "  %s\n", unlistedText(n))
		}
	}

	fmt.Fprintf(&b, "\n%-14s %s\n", "Authorization", authorizationText(r, c))
	fmt.Fprintf(&b, "%-14s %s\n", "Exposure", exposureText(r, c))

	b.WriteString("\nUnknowns\n")
	for _, u := range c.Unknowns {
		fmt.Fprintf(&b, "  - %s\n", unknownText(r, c, u))
	}

	b.WriteString("\nWatch for this again\n")
	var w strings.Builder
	c.writeWatch(&w, r)
	for _, l := range strings.Split(strings.TrimRight(w.String(), "\n"), "\n") {
		b.WriteString("  " + l + "\n")
	}
	if r.err != nil {
		return "", r.err
	}
	return b.String(), nil
}

// Markdown renders the case as a Markdown document, answer first.
func (c *Case) Markdown() (string, error) {
	r := newReader(c)
	var b strings.Builder
	a := c.answer(r)
	b.WriteString("# " + md(a.headline) + "\n\n")
	if len(a.change) > 0 {
		b.WriteString(md(strings.Join(a.change, " ")) + "\n\n")
	}
	if len(a.limits) > 0 {
		b.WriteString(md(strings.Join(a.limits, " ")) + "\n\n")
	}
	b.WriteString("**Next step for " + md(c.NextAction.who()) + ":** " + md(a.next) + "\n\n")

	b.WriteString("## Case\n\n| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Case | %s · snapshot %d |\n", md(c.ID), c.Snapshot)
	fmt.Fprintf(&b, "| App | %s |\n", md(scopeText(c.Scope)))
	fmt.Fprintf(&b, "| Window | %s |\n", md(windowText(c.Window)))
	if c.period() != DefaultPeriod {
		fmt.Fprintf(&b, "| Period | %s |\n", md(periodText(c.period())))
	}
	if c.Focus != "" {
		fmt.Fprintf(&b, "| Focus | `%s` |\n", strings.ReplaceAll(c.focusText(), "`", "'"))
	}
	fmt.Fprintf(&b, "| Headline | %s |\n", md(c.Headline.Subset+", "+subsetText(c, c.Headline.Subset)))
	fmt.Fprintf(&b, "| Counts | %s |\n", md(identityText(r)))
	fmt.Fprintf(&b, "| Lines | %s |\n", md(linesText(r, c)))

	b.WriteString("\n## Findings\n\n")
	for _, f := range c.Findings {
		fmt.Fprintf(&b, "- %s (%s)\n", md(findingText(r, c, f)), strings.Join(f.Evidence, ", "))
	}

	comparison := c.comparisonText()
	b.WriteString("\n## Comparison\n\n" + strings.ToUpper(comparison[:1]) + comparison[1:] + ".\n\n")
	for i, row := range c.comparisonRows(r) {
		cells := make([]string, len(row))
		for j, cell := range row {
			cells[j] = md(cell)
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		if i == 0 {
			b.WriteString(strings.Repeat("|---", len(row)) + "|\n")
		}
	}
	if labels := c.columnLabels(); len(labels) > 0 {
		b.WriteString("\n")
		for _, l := range labels {
			b.WriteString("- " + md(l) + "\n")
		}
	}

	if len(c.Breakdown) > 0 || c.unlisted(r) > 0 {
		b.WriteString("\n## Other operations in the window\n\n")
		for _, row := range c.breakdownRows(r) {
			fmt.Fprintf(&b, "- %s: %s\n", md(row[0]), md(row[1]))
		}
		if n := c.unlisted(r); n > 0 {
			b.WriteString("- " + md(unlistedText(n)) + "\n")
		}
	}

	b.WriteString("\n## Authorization\n\n" + md(authorizationText(r, c)) + "\n")
	b.WriteString("\n## Exposure\n\n" + md(exposureText(r, c)) + "\n")
	b.WriteString("\n## Unknowns\n\n")
	for _, u := range c.Unknowns {
		b.WriteString("- " + md(unknownText(r, c, u)) + "\n")
	}
	b.WriteString("\n## Watch for this again\n\n```text\n")
	c.writeWatch(&b, r)
	b.WriteString("```\n")
	if r.err != nil {
		return "", r.err
	}
	return b.String(), nil
}

// Briefing is three sentences for someone outside engineering: the observed
// change, its limits and the next step. It holds no internal IDs and lists
// no tenants.
func (c *Case) Briefing() (string, error) {
	r := newReader(c)
	head := c.Headline.Subset
	n := r.fact(head, MetricSuccessful)
	observed := r.fact(windowSubset, MetricPriorWindowsObserved).int()
	compared := c.Headline.Operation
	if head == windowSubset {
		compared = head
	}
	successful := count(n.int(), n.Unit, "successful")
	op := ""
	if s, ok := c.subset(head); ok && s.Selector.Operation != "" {
		op = " for " + s.Selector.Operation
	}
	what, fromIt := successful+op, ""
	// One credential's count compares only with its own earlier count,
	// unless it is every successful completion of the operation.
	if all := r.fact(compared, MetricSuccessful); compared != head && all.int() != n.int() {
		what = fmt.Sprintf("%d of the %s%s from one credential", n.int(), count(all.int(), all.Unit, "successful"), op)
		compared, fromIt = head, " from it"
	}
	prior := r.fact(compared, MetricPriorSuccessful)
	unique := n.Unit == UnitRequests
	callerChange, newCaller := r.callerChange()
	own := callerChange && c.Headline.Caller == head
	one, many := c.periodNouns()
	days := plural(observed, "earlier "+one, "earlier "+many)
	if callerChange && !own {
		k := r.fact(c.Headline.Caller, MetricSuccessful)
		from := "a credential that the earlier " + many + " do not show on this operation"
		if newCaller {
			from = "a newly seen credential"
		}
		what += fmt.Sprintf(", %d of them from %s", k.int(), from)
	}

	var change string
	switch {
	case !n.known():
		change = "Our logs hold nothing from " + windowText(c.Window) + "."
	case r.focusAbsent():
		change = "Our logs hold no " + manyOf(n.Unit) + op + " on any date in the export."
	case n.int() == 0:
		change = "Our logs show no successful " + manyOf(n.Unit) + op + " from " + windowText(c.Window) + "."
	default:
		first := time.UnixMilli(r.fact(head, MetricFirstSuccess).int()).UTC().Truncate(time.Minute)
		last := time.UnixMilli(r.fact(head, MetricLastSuccess).int()).UTC()
		if !last.Equal(last.Truncate(time.Minute)) {
			last = last.Truncate(time.Minute).Add(time.Minute)
		}
		if !last.After(first) {
			last = first.Add(time.Minute)
		}
		span := "From " + first.Format("15:04") + " to " + last.Format("15:04") + " UTC"
		switch {
		case c.Headline.Kind == HeadlineVolumeSurge:
			change = span + ", our logs show " + what + fmt.Sprintf(", at or above the surge threshold of %d that ordinary traffic at this time in earlier %s sets.",
				r.fact(head, MetricSurgeThreshold).int(), many)
		case c.Headline.Kind == HeadlineBreadthChange:
			change = span + ", our logs show " + what + fmt.Sprintf(", which read %s, at or above the breadth threshold of %d that ordinary traffic at this time in earlier %s sets.",
				plural(r.fact(head, MetricDistinctRecordsRead).int(), "distinct record", "distinct records"),
				r.fact(head, MetricBreadthThreshold).int(), many)
		case own && newCaller:
			change = span + ", our logs show " + successful + op + " from a newly seen credential."
		case own:
			change = span + ", our logs show " + successful + op + " from a credential that does not appear on this operation " +
				c.earlierPeriods(observed) + ", but the logs cannot rule out earlier use."
		case !prior.known():
			change = span + ", our logs show " + what + ", and we have no earlier " + many + " to compare."
		case c.Headline.Kind == HeadlineObservedCounts && r.fullyObserved() >= MinPriorWindows:
			change = "Our logs show " + successful + " " + strings.ToLower(span[:1]) + span[1:] + ", all for operations seen at this time before."
		case r.fullyObserved() < MinPriorWindows:
			change = span + ", our logs show " + what + ", with only " + days + " to compare."
		case prior.int() == 0:
			change = span + ", our logs show " + what + ", and none" + fromIt + " at this time " + c.earlierPeriods(observed) + "."
		default:
			change = span + ", our logs show " + what + fmt.Sprintf(", and %d%s at this time %s.", prior.int(), fromIt, c.earlierPeriods(observed))
		}
	}

	var limits string
	tenants := r.fact(head, MetricDistinctTenants)
	switch {
	case n.int() == 0:
		limits = "This covers only the logs we have, and they may not hold every request."
	case tenants.known() && !unique:
		limits = fmt.Sprintf("They involve %s, but some lines may repeat a request, and returned records and approval are unknown.",
			plural(tenants.int(), "customer account", "customer accounts"))
	case tenants.known():
		limits = fmt.Sprintf("They involve %s, but the logs cannot show which records left or whether anyone approved them.",
			plural(tenants.int(), "customer account", "customer accounts"))
	case !unique:
		limits = "The logs cannot show which customers or records, some lines may repeat a request, and approval is unknown."
	default:
		limits = "The logs cannot show which customers, which records or whether anyone approved the requests."
	}

	who := c.NextAction.Who
	if who == "" {
		who = "We"
	}
	var next string
	switch c.NextAction.Code {
	case ActionReconcile:
		next = who + " will preserve the logs and ask the credential's owner to check these requests against its job history."
	case ActionAskOwner:
		next = who + " will preserve the logs and ask the credential's owner to check its job history for that time."
	case ActionCheckSchedule:
		next = who + " will preserve the logs and ask the team that runs scheduled jobs to check that time."
	case ActionCheckFocus:
		next = who + " will check the name of the operation and run the check again."
	case ActionMoreHistory:
		next = who + " will export logs from earlier " + many + " and run the comparison again."
	case ActionCheckExport:
		next = who + " will check that the log export covers this time and run the check again."
	default:
		next = who + " will keep the logs with this review."
	}
	if r.err != nil {
		return "", r.err
	}
	return change + " " + limits + " " + next, nil
}

// identityText says what one count means under the identity rule.
func identityText(r *reader) string {
	if missing := r.snapshotFact(MetricNotUniqueRequests); r.ownerConfirmed() && missing.int() > 0 {
		return "requests where every completion has a unique request ID; " +
			plural(missing.int(), "completion line has", "completion lines have") + " none and counts as a line"
	}
	if r.ownerConfirmed() {
		return "requests: the request IDs are confirmed unique"
	}
	text := "completion lines: request IDs are not confirmed unique, so each line counts once"
	if o := r.snapshotFact(MetricPossibleOverlaps); o.int() > 0 {
		text += fmt.Sprintf("; %s on more than one line", plural(o.int(), "request ID appears", "request IDs appear"))
	}
	return text
}

// linesText is the reader's account of the export's lines, or of the
// stored completions in a feed snapshot.
func linesText(r *reader, c *Case) string {
	v := func(m Metric) int64 { return r.snapshotFact(m).int() }
	if c.FromFeed {
		return fmt.Sprintf("%d stored completions in the compared windows: %d accepted, %d conflicting",
			v(MetricCompletions), v(MetricAccepted), v(MetricConflicts))
	}
	return fmt.Sprintf("%d in the export: %d completion lines, %d accepted, %d ignored, %d rejected, %d duplicate, %d conflicting",
		v(MetricLines), v(MetricCompletions), v(MetricAccepted), v(MetricIgnored), v(MetricRejected),
		v(MetricDuplicates), v(MetricConflicts))
}

// periodText names a comparison period, such as "1 hour" or "30 minutes".
func periodText(p time.Duration) string {
	switch {
	case p%DefaultPeriod == 0:
		return plural(int64(p/DefaultPeriod), "day", "days")
	case p%time.Hour == 0:
		return plural(int64(p/time.Hour), "hour", "hours")
	case p%time.Minute == 0:
		return plural(int64(p/time.Minute), "minute", "minutes")
	}
	return plural(int64(p/time.Second), "second", "seconds")
}

// comparisonText says what the comparison windows are.
func (c *Case) comparisonText() string {
	if c.period() == DefaultPeriod {
		return "the same clock interval on each date"
	}
	return "the same interval in each of the earlier windows, " + periodText(c.period()) + " apart"
}

// comparisonRows are the header and one row per comparison window, oldest
// first. The headline subset has a column, and so does its operation from
// any credential when the headline names a credential.
func (c *Case) comparisonRows(r *reader) [][]string {
	refs := c.comparedSubsets()
	label := "Date"
	if !c.daily() {
		label = "Window"
	}
	header := append([]string{label, "Observations", "Successful"}, refs...)
	for _, ref := range c.Headline.Breadth {
		header = append(header, ref+" records")
	}
	rows := [][]string{header}
	cell := func(f Fact) string {
		switch {
		case f.Coverage == CoverageNotRecorded || f.Coverage == CoverageIncomplete:
			return "unknown"
		case !f.known():
			return "not observed"
		case f.Coverage == CoveragePartial:
			return fmt.Sprintf("%d partly", f.int())
		}
		return fmt.Sprint(f.int())
	}
	// A surge or breadth subset marks the prior windows that do not set
	// its threshold.
	exception := func(ref string, k int) string {
		if e, ok := r.has(ref, MetricPriorExceptions, c.prior(k).From); ok && k > 0 && e.int() > 0 {
			return " exception"
		}
		return ""
	}
	for k := PriorDays; k >= 0; k-- {
		date := c.windowLabel(c.prior(k))
		get := func(ref string, m Metric) Fact { return r.prior(ref, m, k) }
		if k == 0 {
			date += " (case)"
			get = func(ref string, m Metric) Fact { return r.fact(ref, m) }
		}
		row := []string{date, cell(get(windowSubset, MetricObservations)), cell(get(windowSubset, MetricSuccessful))}
		for _, ref := range refs {
			row = append(row, cell(get(ref, MetricSuccessful))+exception(ref, k))
		}
		for _, ref := range c.Headline.Breadth {
			row = append(row, cell(r.prior(ref, MetricDistinctRecordsRead, k))+exception(ref, k))
		}
		rows = append(rows, row)
	}
	return rows
}

// comparedSubsets are the subsets with a column in the comparison: the
// headline subset, its operation and the caller subset, each once.
func (c *Case) comparedSubsets() []string {
	if c.Headline.Subset == windowSubset {
		return nil
	}
	refs := []string{c.Headline.Subset}
	for _, ref := range []string{c.Headline.Operation, c.Headline.Caller} {
		if ref != "" && !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	return refs
}

// focusText names the focus operation and, when set, its credential.
func (c *Case) focusText() string {
	if c.FocusCredential == "" {
		return c.Focus
	}
	return c.Focus + ", credential " + c.FocusCredential
}

// CallerLead returns the narrower lead that a case led by a whole operation
// offers: the selector of a credential on that operation that the prior
// windows do not show on it, and a sentence about its completions. ok is
// false when the case has no such credential.
func (c *Case) CallerLead() (sel Selector, text string, ok bool) {
	ref := c.Headline.Caller
	if ref == "" || ref == c.Headline.Subset {
		return Selector{}, "", false
	}
	r := newReader(c)
	if change, _ := r.callerChange(); !change {
		return Selector{}, "", false
	}
	sel = r.selector(ref)
	n := r.fact(ref, MetricSuccessful)
	verb := "come"
	if n.int() == 1 {
		verb = "comes"
	}
	text = fmt.Sprintf("%s for %s %s from credential %s, which the %s do not show on this operation.",
		count(n.int(), n.Unit, "successful"), sel.Operation, verb, sel.Credential, observedPriorsText(r))
	if r.err != nil {
		return Selector{}, "", false
	}
	return sel, text, true
}

// columnLabels name what each subset column counts.
func (c *Case) columnLabels() []string {
	var out []string
	refs := c.comparedSubsets()
	for _, ref := range refs {
		label := ref + ": " + subsetText(c, ref)
		if s, _ := c.subset(ref); s.Selector.Credential == "" && ref == c.Headline.Operation && len(refs) > 1 {
			label += ", any credential"
		}
		out = append(out, label)
	}
	for _, ref := range c.Headline.Breadth {
		out = append(out, ref+" records: distinct records read by "+subsetText(c, ref))
	}
	return out
}

func (c *Case) breakdownRows(r *reader) [][2]string {
	var rows [][2]string
	for _, ref := range c.Breakdown {
		n := r.fact(ref, MetricSuccessful)
		prior := r.fact(ref, MetricPriorSuccessful)
		text := subsetText(c, ref) + ": " + count(n.int(), n.Unit, "successful")
		if prior.known() {
			text += fmt.Sprintf(", %d in the observed prior windows", prior.int())
		}
		rows = append(rows, [2]string{ref, text})
	}
	return rows
}

// unlisted is how many operations with successful completions the case
// lists neither in the headline nor in the breakdown.
func (c *Case) unlisted(r *reader) int64 {
	listed := int64(len(c.Breakdown))
	if c.Headline.Subset != windowSubset && r.fact(c.Headline.Subset, MetricSuccessful).int() > 0 {
		listed++
	}
	return max(r.fact(windowSubset, MetricDistinctOperations).int()-listed, 0)
}

func unlistedText(n int64) string {
	return plural(n, "more operation is", "more operations are") + " not listed."
}

func scopeText(s Scope) string {
	parts := []string{s.Source}
	if s.Service != "" && s.Service != s.Source {
		parts = append(parts, s.Service)
	}
	if s.Environment != "" {
		parts = append(parts, s.Environment)
	}
	return strings.Join(parts, " · ")
}

func subsetText(c *Case, ref string) string {
	s, ok := c.subset(ref)
	if !ok {
		return ref
	}
	var parts []string
	if s.Selector.Operation != "" {
		parts = append(parts, s.Selector.Operation)
	}
	if s.Selector.Credential != "" {
		parts = append(parts, "credential "+s.Selector.Credential)
	}
	if s.Selector.NoCredential {
		parts = append(parts, "no credential")
	}
	if s.Selector.Tenant != "" {
		parts = append(parts, "tenant "+s.Selector.Tenant)
	}
	if s.Selector.Region != "" {
		parts = append(parts, "region "+s.Selector.Region)
	}
	if len(parts) == 0 {
		return "every completion in the window"
	}
	return strings.Join(parts, ", ")
}

var mdEscaper = strings.NewReplacer(`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`,
	`<`, `&lt;`, `>`, `&gt;`, `|`, `\|`, `#`, `\#`)

func md(s string) string { return mdEscaper.Replace(s) }

type jsonInterval struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func jsonWindow(w Interval) *jsonInterval {
	if w.From.IsZero() {
		return nil
	}
	return &jsonInterval{From: w.From.UTC(), To: w.To.UTC()}
}

type jsonSelector struct {
	Window       *jsonInterval `json:"window"`
	Operation    string        `json:"operation,omitempty"`
	Credential   string        `json:"credential_ref,omitempty"`
	NoCredential bool          `json:"no_credential,omitempty"`
	Tenant       string        `json:"tenant_ref,omitempty"`
	Region       string        `json:"region,omitempty"`
}

type jsonText struct {
	Code     string   `json:"code"`
	Subset   string   `json:"subset,omitempty"`
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

type jsonCase struct {
	Case     string `json:"case"`
	Snapshot int64  `json:"snapshot"`
	Scope    struct {
		Source      string `json:"source"`
		Service     string `json:"service"`
		Environment string `json:"environment"`
	} `json:"scope"`
	Window          *jsonInterval `json:"window"`
	PeriodSeconds   int64         `json:"period_seconds"`
	Focus           *string       `json:"focus"`
	FocusCredential string        `json:"focus_credential,omitempty"`
	Identity        struct {
		OwnerConfirmed bool   `json:"owner_confirmed_unique"`
		Unit           Unit   `json:"unit"`
		Text           string `json:"text"`
	} `json:"identity"`
	Headline struct {
		Kind      HeadlineKind `json:"kind"`
		Subset    string       `json:"subset"`
		Operation string       `json:"operation_subset,omitempty"`
		Caller    string       `json:"caller_subset,omitempty"`
		Breadth   []string     `json:"breadth_subsets,omitempty"`
		Novel     bool         `json:"novel"`
		Text      string       `json:"text"`
	} `json:"headline"`
	Unapproved    bool       `json:"unapproved_route,omitempty"`
	Summary       Summary    `json:"summary"`
	Findings      []jsonText `json:"findings"`
	Authorization struct {
		Conclusion string `json:"conclusion"`
		Assessment string `json:"assessment"`
		Subset     string `json:"subset"`
		Matched    *int64 `json:"matched"`
		Unmatched  *int64 `json:"unmatched"`
		Unknown    *int64 `json:"unknown"`
		Receipts   string `json:"receipts"`
		Text       string `json:"text"`
	} `json:"authorization"`
	Exposure struct {
		Status          ExposureStatus `json:"status"`
		Subset          string         `json:"subset"`
		Rows            *int64         `json:"rows"`
		DistinctRecords *int64         `json:"distinct_records"`
		Text            string         `json:"text"`
	} `json:"exposure"`
	Tenants *struct {
		Subset string   `json:"subset"`
		Listed []string `json:"listed"`
		More   int64    `json:"more"`
	} `json:"tenants"`
	Unknowns   []jsonText `json:"unknowns"`
	NextAction struct {
		Who      string   `json:"who"`
		Code     string   `json:"code"`
		Text     string   `json:"text"`
		Evidence []string `json:"evidence"`
	} `json:"next_action"`
	Briefing  string       `json:"briefing"`
	Subsets   []jsonSubset `json:"subsets"`
	Breakdown []string     `json:"breakdown"`
	Unlisted  int64        `json:"unlisted_operations"`
	Watch     *jsonWatch   `json:"watch"`
	Facts     []jsonFact   `json:"facts"`
}

type jsonSubset struct {
	Ref      string       `json:"ref"`
	Selector jsonSelector `json:"selector"`
}

type jsonWatch struct {
	Rule struct {
		Operation  string `json:"operation"`
		Credential string `json:"credential_ref,omitempty"`
		RouteOnly  bool   `json:"route_only"`
		Outcome    string `json:"outcome"`
	} `json:"rule"`
	Subset string    `json:"subset"`
	Mode   WatchMode `json:"mode"`
	Text   string    `json:"text"`
}

type jsonFact struct {
	ID       string        `json:"id"`
	Snapshot int64         `json:"snapshot"`
	Subset   string        `json:"subset,omitempty"`
	Metric   Metric        `json:"metric"`
	Unit     Unit          `json:"unit"`
	Window   *jsonInterval `json:"window"`
	Coverage Coverage      `json:"coverage"`
	Value    *int64        `json:"value"`
}

// JSON renders the case for machines. Its summary object holds the key
// numbers; facts hold every number with its binding.
func (c *Case) JSON() ([]byte, error) {
	r := newReader(c)
	var j jsonCase
	j.Case, j.Snapshot = c.ID, c.Snapshot
	j.Scope.Source, j.Scope.Service, j.Scope.Environment = c.Scope.Source, c.Scope.Service, c.Scope.Environment
	j.Window = jsonWindow(c.Window)
	j.PeriodSeconds = periodSeconds(c.period())
	if c.Focus != "" {
		focus := c.Focus
		j.Focus = &focus
	}
	j.FocusCredential = c.FocusCredential
	j.Identity.OwnerConfirmed = r.ownerConfirmed()
	j.Identity.Unit = r.fact(windowSubset, MetricSuccessful).Unit
	j.Identity.Text = identityText(r)
	j.Headline.Kind, j.Headline.Subset, j.Headline.Novel = c.Headline.Kind, c.Headline.Subset, c.Headline.Novel
	j.Headline.Operation, j.Headline.Caller, j.Headline.Breadth = c.Headline.Operation, c.Headline.Caller, c.Headline.Breadth
	j.Headline.Text = headlineText(r, c)
	j.Unapproved = c.Unapproved
	j.Summary = c.summary(r)
	j.Findings = []jsonText{}
	for _, f := range c.Findings {
		j.Findings = append(j.Findings, jsonText{Code: f.Template, Subset: f.Subset, Text: findingText(r, c, f), Evidence: f.Evidence})
	}
	a := c.Authorization
	j.Authorization.Conclusion, j.Authorization.Assessment, j.Authorization.Subset = a.Conclusion, a.Assessment, a.Subset
	j.Authorization.Matched = r.lookupID(a.Matched).Value
	j.Authorization.Unmatched = r.lookupID(a.Unmatched).Value
	j.Authorization.Unknown = r.lookupID(a.Unknown).Value
	j.Authorization.Receipts = "none"
	j.Authorization.Text = authorizationText(r, c)
	e := c.Exposure
	j.Exposure.Status, j.Exposure.Subset = e.Status, e.Subset
	j.Exposure.Rows, j.Exposure.DistinctRecords = r.lookupID(e.Rows).Value, r.lookupID(e.Records).Value
	j.Exposure.Text = exposureText(r, c)
	if len(c.Tenants) > 0 {
		total := r.fact(c.Headline.Subset, MetricDistinctTenants).int()
		j.Tenants = &struct {
			Subset string   `json:"subset"`
			Listed []string `json:"listed"`
			More   int64    `json:"more"`
		}{Subset: c.Headline.Subset, Listed: c.Tenants, More: max(total-int64(len(c.Tenants)), 0)}
	}
	j.Unknowns = []jsonText{}
	for _, u := range c.Unknowns {
		j.Unknowns = append(j.Unknowns, jsonText{Code: u.Code, Subset: u.Subset, Text: unknownText(r, c, u), Evidence: nonNil(u.Evidence)})
	}
	j.NextAction.Who, j.NextAction.Code = c.NextAction.who(), c.NextAction.Code
	j.NextAction.Text, j.NextAction.Evidence = actionText(r, c, c.NextAction), nonNil(c.NextAction.Evidence)
	briefing, err := c.Briefing()
	if err != nil {
		return nil, err
	}
	j.Briefing = briefing
	for _, s := range c.Subsets {
		j.Subsets = append(j.Subsets, jsonSubset{Ref: s.Ref, Selector: jsonSelector{
			Window: jsonWindow(s.Selector.Window), Operation: s.Selector.Operation, Credential: s.Selector.Credential,
			NoCredential: s.Selector.NoCredential, Tenant: s.Selector.Tenant, Region: s.Selector.Region}})
	}
	j.Breakdown = nonNil(c.Breakdown)
	j.Unlisted = c.unlisted(r)
	if w := c.Watch; w != nil {
		j.Watch = &jsonWatch{Subset: w.Subset, Mode: w.Mode}
		j.Watch.Rule.Operation, j.Watch.Rule.Credential = w.Rule.Operation, w.Rule.Credential
		j.Watch.Rule.RouteOnly, j.Watch.Rule.Outcome = w.Rule.RouteOnly(), string(w.Rule.Outcome)
	}
	var wb strings.Builder
	c.writeWatch(&wb, r)
	if j.Watch != nil {
		j.Watch.Text = wb.String()
	}
	for _, f := range c.Facts {
		j.Facts = append(j.Facts, jsonFact{ID: f.ID, Snapshot: f.Snapshot, Subset: f.Subset, Metric: f.Metric, Unit: f.Unit,
			Window: jsonWindow(f.Window), Coverage: f.Coverage, Value: f.Value})
	}
	if r.err != nil {
		return nil, r.err
	}
	return json.MarshalIndent(j, "", "  ")
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
