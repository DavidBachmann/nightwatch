package inquiry

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Lead is one break that a case can lead with: its kind and the operation
// and credential of its headline subset. An empty credential means the
// whole operation or, with NoCredential, its completions that name no
// credential.
type Lead struct {
	Kind         HeadlineKind
	Operation    string
	Credential   string
	NoCredential bool
}

func (l Lead) selector(w Interval) Selector {
	return Selector{Window: w, Operation: l.Operation, Credential: l.Credential, NoCredential: l.NoCredential}
}

// windowCounts are the grouped counts that the breaks of a case window come
// from: the case window's operations and callers, the callers of every
// observed prior window, and the coverage of each window. A caller count
// with an empty credential counts the completions that name none.
type windowCounts struct {
	ops    []OperationCount
	now    []callerCount
	priors [PriorDays][]callerCount
	cov    [PriorDays + 1]coverage
}

// full counts the fully observed prior windows.
func (wc windowCounts) full() int {
	n := 0
	for _, w := range wc.cov[1:] {
		if w.observed && !w.partial {
			n++
		}
	}
	return n
}

// windows are the prior windows of one lead's subset: an operation and a
// credential, the whole operation, or its completions without a credential.
func (wc windowCounts) windows(l Lead) []window {
	out := make([]window, PriorDays)
	for k := range out {
		out[k].coverage = wc.cov[k+1]
		for _, q := range wc.priors[k] {
			if q.operation == l.Operation && (l.Credential == "" || q.credential == l.Credential) &&
				(!l.NoCredential || q.credential == "") {
				out[k].successful += q.successful
				out[k].exceptions += q.exceptions
			}
		}
	}
	return out
}

func (wc windowCounts) threshold(rule SurgeRule, l Lead) int64 {
	_, _, threshold, _ := surgeBaseline(rule, wc.windows(l))
	return threshold
}

// breadthWindows are the case window and the prior windows of a breadth
// lead. A breadth lead is one pair of the grouped counts: a named
// credential, or the completions that name none. Its distinct count is
// therefore the pair's own and never a sum over pairs.
func (wc windowCounts) breadthWindows(l Lead) (window, []window) {
	fill := func(w *window, counts []callerCount) {
		for _, q := range counts {
			if q.operation == l.Operation && q.credential == l.Credential {
				w.successful, w.exceptions, w.noRefs, w.records = q.successful, q.exceptions, q.noRefs, q.records
			}
		}
	}
	cur := window{coverage: wc.cov[0]}
	fill(&cur, wc.now)
	priors := make([]window, PriorDays)
	for k := range priors {
		priors[k].coverage = wc.cov[k+1]
		fill(&priors[k], wc.priors[k])
	}
	return cur, priors
}

// breaks lists every break of the case window in rank order; see rank.
func (wc windowCounts) breaks(surge SurgeRule, breadth BreadthRule) []Lead {
	return wc.rank(surge, breadth).breaks
}

// MissingRefs is a breadth lead, with an empty kind, whose comparison
// lacks record refs, and how many successful completions in the case
// window and its ordinary prior windows carry none.
type MissingRefs struct {
	Lead        Lead
	Completions int64
}

// ranking is what rank finds in a case window.
type ranking struct {
	breaks []Lead
	// unknown lists the breadth leads that no break covers and whose
	// comparison lacks record refs, in rank order.
	unknown []MissingRefs
	// surgeBreadth maps a surge to every breadth lead, with an empty kind,
	// that it covers and keeps visible: first the breadth changes, most
	// distinct records first, then the leads whose comparison lacks record
	// refs, in rank order. A surge of one credential that also broadens
	// covers its own lead.
	surgeBreadth map[Lead][]Lead
}

// rank lists every break of the case window in rank order, the breadth
// leads that missing record refs keep from a comparison, and the breadth
// leads that each surge covers. First come the
// new operations, most successful completions first: an operation is new
// when no credential used it in the observed prior windows, and the claim
// needs MinPriorWindows fully observed ones. Then come the volume surges,
// most successful completions first. A named credential on an operation
// surges against its own prior windows. The whole operation surges when
// its completions, apart from those of credentials that surge on their
// own, reach the operation's threshold; so completions that name no
// credential, or many small credentials, still show. When the operation
// does not surge as a whole, its completions that name no credential surge
// against their own prior windows, so a large named baseline never hides
// them. A new operation is never also a surge. Then come the breadth
// changes, most distinct records first. Each pair of an operation and a
// named credential, and each operation's completions that name no
// credential, compares its distinct records with its own prior windows.
// When no completion of the operation names a credential, the lead is the
// whole operation. A breadth change never repeats a new operation, a
// surge or a caller break on the same completions. A surge that covers a
// breadth lead keeps its comparison in the surge's case instead, so a
// surge of the whole route never hides a caller's broader access. Last
// come the named credentials, in rank order, that the prior windows do not
// show on a known operation, unless they surge.
func (wc windowCounts) rank(rule SurgeRule, breadth BreadthRule) ranking {
	var out []Lead
	var unknown []MissingRefs
	surgeBreadth := map[Lead][]Lead{}
	newOp := map[string]bool{}
	if wc.full() >= MinPriorWindows {
		prior := map[string]int64{}
		for k := range wc.priors {
			if wc.cov[k+1].observed {
				for _, q := range wc.priors[k] {
					prior[q.operation] += q.successful
				}
			}
		}
		for _, op := range wc.ops {
			if prior[op.Operation] == 0 {
				out = append(out, Lead{Kind: HeadlineNewOperation, Operation: op.Operation, Credential: op.Credential})
				newOp[op.Operation] = true
			}
		}
	}

	type pair struct{ operation, credential string }
	surging := map[pair]bool{}
	var surgeLeads []Lead
	if rule.on() {
		type surge struct {
			lead Lead
			n    int64
		}
		var surges []surge
		bySurgingPairs, unnamed := map[string]int64{}, map[string]int64{}
		for _, p := range wc.now {
			if p.credential == "" {
				unnamed[p.operation] += p.successful
			}
			l := Lead{Kind: HeadlineVolumeSurge, Operation: p.operation, Credential: p.credential}
			if p.credential == "" || newOp[p.operation] || p.successful < wc.threshold(rule, l) {
				continue
			}
			surges = append(surges, surge{l, p.successful})
			surging[pair{p.operation, p.credential}] = true
			bySurgingPairs[p.operation] += p.successful
		}
		for _, op := range wc.ops {
			if newOp[op.Operation] {
				continue
			}
			whole := Lead{Kind: HeadlineVolumeSurge, Operation: op.Operation}
			if op.Successful-bySurgingPairs[op.Operation] >= wc.threshold(rule, whole) {
				surges = append(surges, surge{whole, op.Successful})
				continue
			}
			none := Lead{Kind: HeadlineVolumeSurge, Operation: op.Operation, NoCredential: true}
			if n := unnamed[op.Operation]; n > 0 && n >= wc.threshold(rule, none) {
				surges = append(surges, surge{none, n})
			}
		}
		slices.SortStableFunc(surges, func(a, b surge) int {
			return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.lead.Operation, b.lead.Operation),
				strings.Compare(a.lead.Credential, b.lead.Credential))
		})
		for _, s := range surges {
			out = append(out, s.lead)
			surgeLeads = append(surgeLeads, s.lead)
		}
	}

	type callers struct {
		successes, unidentified int64
		byCredential            map[string]int64
	}
	prior := map[string]*callers{}
	for k := range wc.priors {
		if !wc.cov[k+1].observed {
			continue
		}
		for _, q := range wc.priors[k] {
			pc := prior[q.operation]
			if pc == nil {
				pc = &callers{byCredential: map[string]int64{}}
				prior[q.operation] = pc
			}
			pc.successes += q.successful
			if q.credential == "" {
				pc.unidentified += q.successful
			} else {
				pc.byCredential[q.credential] += q.successful
			}
		}
	}
	history := func(p callerCount) callerHistory {
		h := callerHistory{full: wc.full()}
		if pc := prior[p.operation]; pc != nil {
			h.opPrior, h.credPrior, h.unidentified = pc.successes, pc.byCredential[p.credential], pc.unidentified
		}
		return h
	}

	if breadth.on() {
		named := map[string]bool{}
		for _, counts := range append([][]callerCount{wc.now}, wc.priors[:]...) {
			for _, q := range counts {
				if q.credential != "" {
					named[q.operation] = true
				}
			}
		}
		// A surge covers its own lead. A surge of the whole operation covers
		// every breadth lead on it, and a surge of completions without a
		// credential covers those too. A lead's own surge comes first.
		covering := func(l Lead) (Lead, bool) {
			var wider Lead
			found := false
			for _, s := range surgeLeads {
				switch {
				case s.Operation != l.Operation:
				case s.Credential == l.Credential && s.NoCredential == l.NoCredential:
					return s, true
				case !found && ((s.Credential == "" && !s.NoCredential) || (s.NoCredential && l.Credential == "")):
					wider, found = s, true
				}
			}
			return wider, found
		}
		type broad struct {
			lead, surge Lead
			n           int64
		}
		var broads, covered []broad
		for _, p := range wc.now {
			l := Lead{Kind: HeadlineBreadthChange, Operation: p.operation, Credential: p.credential,
				NoCredential: p.credential == "" && named[p.operation]}
			if newOp[p.operation] || (p.credential != "" && history(p).change()) {
				continue
			}
			s, isCovered := covering(l)
			cur, priors := wc.breadthWindows(l)
			change := breadthChange(breadth, cur, priors)
			if !change && !breadthUnknown(breadth, cur, priors) {
				continue
			}
			l.Kind = ""
			switch {
			case isCovered && change:
				covered = append(covered, broad{l, s, cur.records})
			case isCovered:
				covered = append(covered, broad{l, s, -1})
			case change:
				l.Kind = HeadlineBreadthChange
				broads = append(broads, broad{lead: l, n: cur.records})
			default:
				_, noRefs, _, _, _ := breadthBaseline(breadth, priors)
				unknown = append(unknown, MissingRefs{Lead: l, Completions: noRefs + cur.noRefs})
			}
		}
		byRecords := func(a, b broad) int {
			return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.lead.Operation, b.lead.Operation),
				strings.Compare(a.lead.Credential, b.lead.Credential))
		}
		slices.SortStableFunc(broads, byRecords)
		for _, b := range broads {
			out = append(out, b.lead)
		}
		// A covered lead without a comparison has n = -1, so a breadth
		// change comes first and the stable sort keeps the rank order of
		// the others.
		slices.SortStableFunc(covered, func(a, b broad) int { return cmp.Compare(b.n, a.n) })
		for _, b := range covered {
			surgeBreadth[b.surge] = append(surgeBreadth[b.surge], b.lead)
		}
	}

	for _, p := range wc.now {
		if p.credential == "" || surging[pair{p.operation, p.credential}] {
			continue
		}
		switch h := history(p); {
		case h.newCaller():
			out = append(out, Lead{Kind: HeadlineNewCaller, Operation: p.operation, Credential: p.credential})
		case h.change():
			out = append(out, Lead{Kind: HeadlineCallerChange, Operation: p.operation, Credential: p.credential})
		}
	}
	return ranking{breaks: out, unknown: unknown, surgeBreadth: surgeBreadth}
}

// Learning is one operation and credential, or one whole operation, with
// successful completions in the case window and fewer than
// MinPriorWindows ordinary prior windows. Its surge threshold is the floor
// alone.
type Learning struct {
	Operation  string
	Credential string
	Ordinary   int64
	Successful int64
}

// Assessment is what the surge, breadth and novelty rules see in a window
// before any case: every break, how many prior windows are fully observed,
// how many are ordinary for the whole window, whether the case window is
// only partly observed, and the counts whose surge baseline is still
// learning, most successful completions first. MissingRefs lists the
// breadth leads that no break covers and whose comparison lacks record
// refs: their case window's refs reach the breadth floor, but some
// successful completion in the compared windows carries none. A case led
// by the window shows the first of them. SurgeBreadth maps a surge in
// Breaks to every breadth lead that its case shows; see rank.
type Assessment struct {
	Breaks       []Lead
	Full         int
	Ordinary     int
	Partial      bool
	Learning     []Learning
	MissingRefs  []MissingRefs
	SurgeBreadth map[Lead][]Lead
}

// maxLearning bounds the learning counts that an assessment lists.
const maxLearning = 10

// Assess lists the breaks of the question's window and the state of its
// baselines. It records nothing. A case for one break comes from
// Investigate with that break as the question's Lead.
func (s *Store) Assess(ctx context.Context, snapshot int64, q Question) (Assessment, error) {
	if err := q.validate(); err != nil {
		return Assessment{}, fmt.Errorf("assess: %w", err)
	}
	if q.Focus != "" || len(q.Rules) > 0 || q.Lead != nil {
		return Assessment{}, errors.New("assess: a question with a focus, rules or a lead has no breaks to list")
	}
	q.Window = q.Window.utc()
	if q.Period == 0 {
		q.Period = DefaultPeriod
	}
	var a Assessment
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		sn, err := loadSnapshot(ctx, tx, snapshot)
		if err != nil {
			return err
		}
		c := &Case{Snapshot: snapshot, Window: q.Window, Period: q.Period, Surge: q.Surge, Breadth: q.Breadth}
		if c.Scope, err = resolveScope(ctx, tx, snapshot, sn.source, q); err != nil {
			return err
		}
		b := &builder{ctx: ctx, tx: tx, c: c, sn: sn}
		if err := b.observe(); err != nil {
			return err
		}
		ops, err := operations(ctx, tx, snapshot, c.Scope, c.Window)
		if err != nil {
			return err
		}
		wc, err := b.windowCounts(ops)
		if err != nil {
			return err
		}
		a = wc.assess(q.Surge, q.Breadth)
		a.Partial = b.cov[0].partial
		for k := 1; k <= PriorDays; k++ {
			if b.cov[k].observed && !b.cov[k].partial {
				exceptions, err := windowExceptions(ctx, tx, snapshot, c.Scope, c.prior(k))
				if err != nil {
					return err
				}
				if exceptions == 0 {
					a.Ordinary++
				}
			}
		}
		return nil
	})
	if err != nil {
		return Assessment{}, fmt.Errorf("assess: %w", err)
	}
	return a, nil
}

func (wc windowCounts) assess(rule SurgeRule, breadth BreadthRule) Assessment {
	rk := wc.rank(rule, breadth)
	a := Assessment{Breaks: rk.breaks, Full: wc.full(), MissingRefs: rk.unknown, SurgeBreadth: rk.surgeBreadth}
	if !rule.on() {
		return a
	}
	add := func(op, cred string, n int64) {
		if ordinary, _, _, learning := surgeBaseline(rule, wc.windows(Lead{Operation: op, Credential: cred})); learning {
			a.Learning = append(a.Learning, Learning{Operation: op, Credential: cred, Ordinary: ordinary, Successful: n})
		}
	}
	for _, p := range wc.now {
		if p.credential != "" {
			add(p.operation, p.credential, p.successful)
		}
	}
	for _, op := range wc.ops {
		add(op.Operation, "", op.Successful)
	}
	slices.SortStableFunc(a.Learning, func(x, y Learning) int {
		return cmp.Or(cmp.Compare(y.Successful, x.Successful), strings.Compare(x.Operation, y.Operation),
			strings.Compare(x.Credential, y.Credential))
	})
	a.Learning = a.Learning[:min(len(a.Learning), maxLearning)]
	return a
}

// Count is the successful completions of one operation and credential in
// one window, how many of them an earlier case already holds, how many
// carry no record refs, and the distinct record refs of those that carry
// them. An empty credential counts the completions that name none.
type Count struct {
	Operation, Credential  string
	Successful, Exceptions int64
	WithoutRefs, Records   int64
}

// CountedWindow is one window as grouped counts: whether the source
// observed any completion in it, whether it observed only part of it, and
// its counts.
type CountedWindow struct {
	Observed, Partial bool
	Counts            []Count
}

// AssessCounts applies the rules of Assess to grouped counts that a caller
// took from its own store, so a window too large to copy into a snapshot
// still gets its breaks. windows[0] is the case window and windows[k] the
// window k periods before it. No case and no Verify stand behind the
// result.
func AssessCounts(windows [PriorDays + 1]CountedWindow, rule SurgeRule, breadth BreadthRule) Assessment {
	wc := countedWindows(windows)
	a := wc.assess(rule, breadth)
	a.Partial = wc.cov[0].partial
	for k := 1; k <= PriorDays; k++ {
		if !wc.cov[k].observed || wc.cov[k].partial {
			continue
		}
		var exceptions int64
		for _, c := range windows[k].Counts {
			exceptions += c.Exceptions
		}
		if exceptions == 0 {
			a.Ordinary++
		}
	}
	return a
}

// CountedSurge is what the surge rule sees for one lead in counted windows:
// how many prior windows are ordinary, their median and the threshold.
// While too few windows are ordinary, learning is true, the median is 0
// and the threshold is the floor.
func CountedSurge(windows [PriorDays + 1]CountedWindow, rule SurgeRule, l Lead) (ordinary, median, threshold int64, learning bool) {
	return surgeBaseline(rule, countedWindows(windows).windows(l))
}

// CountedBreadth is what the breadth rule sees for one breadth lead in
// counted windows: the case window's distinct records, how many prior
// windows are ordinary, how many successful completions in the case window
// and the ordinary prior windows carry no record refs, and the median and
// threshold. cov is CoverageComplete when the median and threshold have
// values, as for MetricPriorMedianRecords.
func CountedBreadth(windows [PriorDays + 1]CountedWindow, rule BreadthRule, l Lead) (records, ordinary, noRefs, median,
	threshold int64, cov Coverage) {
	cur, priors := countedWindows(windows).breadthWindows(l)
	ordinary, noRefs, median, threshold, cov = breadthBaseline(rule, priors)
	return cur.records, ordinary, noRefs + cur.noRefs, median, threshold, cov
}

// countedWindows orders counted windows as the grouped queries of a
// snapshot would.
func countedWindows(windows [PriorDays + 1]CountedWindow) windowCounts {
	var wc windowCounts
	callers := func(counts []Count) []callerCount {
		var out []callerCount
		for _, c := range counts {
			if c.Successful > 0 {
				out = append(out, callerCount{operation: c.Operation, credential: c.Credential, successful: c.Successful,
					exceptions: c.Exceptions, noRefs: c.WithoutRefs, records: c.Records})
			}
		}
		slices.SortFunc(out, func(a, b callerCount) int {
			return cmp.Or(cmp.Compare(b.successful, a.successful), strings.Compare(a.operation, b.operation),
				strings.Compare(a.credential, b.credential))
		})
		return out
	}
	for k, w := range windows {
		wc.cov[k] = coverage{observed: w.Observed, partial: w.Observed && w.Partial}
		if k > 0 && w.Observed {
			wc.priors[k-1] = callers(w.Counts)
		}
	}
	wc.now = callers(windows[0].Counts)
	byOp := map[string]*OperationCount{}
	creds := map[string]map[string]bool{}
	for _, p := range wc.now {
		op := byOp[p.operation]
		if op == nil {
			op = &OperationCount{Operation: p.operation}
			byOp[p.operation], creds[p.operation] = op, map[string]bool{}
		}
		op.Successful += p.successful
		creds[p.operation][p.credential] = true
	}
	for name, op := range byOp {
		// As operations does: one credential only when every completion
		// names it.
		if len(creds[name]) == 1 && !creds[name][""] {
			for cred := range creds[name] {
				op.Credential = cred
			}
		}
		wc.ops = append(wc.ops, *op)
	}
	slices.SortFunc(wc.ops, func(a, b OperationCount) int {
		return cmp.Or(cmp.Compare(b.Successful, a.Successful), strings.Compare(a.Operation, b.Operation))
	})
	return wc
}

// windowExceptions counts the successful completions in w that an earlier
// case already holds.
func windowExceptions(ctx context.Context, q querier, snapshot int64, scope Scope, w Interval) (int64, error) {
	cond, args := Selector{Window: w}.where(snapshot, scope)
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(SUM(exception), 0) FROM observations WHERE outcome = 'success' AND `+cond,
		args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count exceptions: %w", err)
	}
	return n, nil
}

// windowCounts groups the case window and its observed prior windows in
// SQL.
func (b *builder) windowCounts(ops []OperationCount) (windowCounts, error) {
	c := b.c
	wc := windowCounts{ops: ops, cov: b.cov}
	var err error
	if wc.now, err = callerCounts(b.ctx, b.tx, c.Snapshot, c.Scope, c.Window, c.Breadth.on()); err != nil {
		return windowCounts{}, err
	}
	for k := 1; k <= PriorDays; k++ {
		if !b.cov[k].observed {
			continue
		}
		if wc.priors[k-1], err = callerCounts(b.ctx, b.tx, c.Snapshot, c.Scope, c.prior(k), c.Breadth.on()); err != nil {
			return windowCounts{}, err
		}
	}
	return wc, nil
}

// windowCounts groups the case window and its prior windows again from
// the rows themselves.
func (v *verifier) windowCounts() windowCounts {
	wc := windowCounts{ops: goOperations(v.obs[0], v.c.Window), now: goCallerCounts(v.obs[0], v.c.Window), cov: v.cov}
	for k := 1; k <= PriorDays; k++ {
		wc.priors[k-1] = goCallerCounts(v.obs[k], v.windows[k])
	}
	return wc
}

// surgeFacts records what the surge rule saw for a subset: the exceptions
// in each prior window, how many prior windows are ordinary, their median,
// the threshold, the rule's factor and floor, and how many completions in
// the case window name no credential. The subset's successful count in
// each prior window is a fact already.
func (b *builder) surgeFacts(sub Subset) error {
	c := b.c
	priors := make([]window, PriorDays)
	ids := true
	for k := 1; k <= PriorDays; k++ {
		st, err := b.stats(sub, k)
		if err != nil {
			return err
		}
		v, cov, err := windowMetric(MetricPriorExceptions, st, b.cov[k])
		if err != nil {
			return err
		}
		if err := b.add(sub.Ref, MetricPriorExceptions, c.prior(k), v, cov, st.notUnique == 0); err != nil {
			return err
		}
		priors[k-1] = window{coverage: b.cov[k], successful: st.successes, exceptions: st.exceptions}
		ids = ids && st.notUnique == 0
	}
	for _, m := range []Metric{MetricPriorWindowsOrdinary, MetricPriorMedian, MetricSurgeThreshold} {
		v, cov, err := surgeMetric(m, c.Surge, priors)
		if err != nil {
			return err
		}
		if err := b.add(sub.Ref, m, c.span(m), v, cov, ids); err != nil {
			return err
		}
	}
	st, err := b.stats(sub, 0)
	if err != nil {
		return err
	}
	v, cov, err := windowMetric(MetricNoCredential, st, b.cov[0])
	if err != nil {
		return err
	}
	if err := b.add(sub.Ref, MetricNoCredential, c.Window, v, cov, st.notUnique == 0); err != nil {
		return err
	}
	factor, floor := c.Surge.Factor, c.Surge.Floor
	if err := b.add(sub.Ref, MetricSurgeFactor, Interval{}, &factor, CoverageComplete, true); err != nil {
		return err
	}
	return b.add(sub.Ref, MetricSurgeFloor, Interval{}, &floor, CoverageComplete, st.notUnique == 0)
}

// surgeSubsets are the subsets that record surge facts: the headline of a
// volume surge.
func (c *Case) surgeSubsets() []string {
	if c.Headline.Kind == HeadlineVolumeSurge {
		return []string{c.Headline.Subset}
	}
	return nil
}

// breadthFacts records what the breadth rule saw for a subset: its distinct
// records in the case window and in each prior window, the exceptions in
// each prior window, how many prior windows are ordinary, how many
// successful completions in the case window and the ordinary prior windows
// carry no record refs, the median distinct count, the threshold, the rule's
// factor and floor, and the median successful count. A surge subset
// records its exceptions, ordinary windows and median already, under the
// same rule, so it does not record them again.
func (b *builder) breadthFacts(sub Subset) error {
	c := b.c
	shared := !slices.Contains(c.surgeSubsets(), sub.Ref)
	var current window
	priors := make([]window, PriorDays)
	ids, priorIDs := true, true
	for k := 0; k <= PriorDays; k++ {
		st, err := b.stats(sub, k)
		if err != nil {
			return err
		}
		v, cov, err := windowMetric(MetricDistinctRecordsRead, st, b.cov[k])
		if err != nil {
			return err
		}
		if err := b.add(sub.Ref, MetricDistinctRecordsRead, c.prior(k), v, cov, st.notUnique == 0); err != nil {
			return err
		}
		w := window{coverage: b.cov[k], successful: st.successes, exceptions: st.exceptions, noRefs: st.notListed,
			records: st.records}
		ids = ids && st.notUnique == 0
		if k == 0 {
			current = w
			continue
		}
		priors[k-1] = w
		priorIDs = priorIDs && st.notUnique == 0
		if !shared {
			continue
		}
		if v, cov, err = windowMetric(MetricPriorExceptions, st, b.cov[k]); err != nil {
			return err
		}
		if err := b.add(sub.Ref, MetricPriorExceptions, c.prior(k), v, cov, st.notUnique == 0); err != nil {
			return err
		}
	}
	if shared {
		for _, m := range []Metric{MetricPriorWindowsOrdinary, MetricPriorMedian} {
			v, cov, err := surgeMetric(m, c.Surge, priors)
			if err != nil {
				return err
			}
			if err := b.add(sub.Ref, m, c.span(m), v, cov, priorIDs); err != nil {
				return err
			}
		}
	}
	for _, m := range []Metric{MetricWithoutRecordRefs, MetricPriorMedianRecords, MetricBreadthThreshold} {
		v, cov, err := breadthMetric(m, c.Breadth, current, priors)
		if err != nil {
			return err
		}
		mIDs := priorIDs
		if !priorOnly(m) {
			mIDs = ids
		}
		if err := b.add(sub.Ref, m, c.span(m), v, cov, mIDs); err != nil {
			return err
		}
	}
	factor, floor := c.Breadth.Factor, c.Breadth.Floor
	if err := b.add(sub.Ref, MetricBreadthFactor, Interval{}, &factor, CoverageComplete, true); err != nil {
		return err
	}
	return b.add(sub.Ref, MetricBreadthFloor, Interval{}, &floor, CoverageComplete, true)
}
