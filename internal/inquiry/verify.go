package inquiry

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Verify checks a case against the store. It reloads the observations of
// the case window and each comparison window, evaluates every subset's
// selector again, recomputes every fact and its unit without the SQL
// aggregates that built it, and derives the headline, breakdown, tenant
// list and narrative again. Any difference is an error.
func (s *Store) Verify(ctx context.Context, c *Case) error {
	v := &verifier{ctx: ctx, db: s.db, c: c}
	if err := v.run(); err != nil {
		return fmt.Errorf("verify case %s: %w", c.ID, err)
	}
	if len(v.problems) > 0 {
		if len(v.problems) > 10 {
			v.problems = append(v.problems[:10], fmt.Sprintf("and %d more", len(v.problems)-10))
		}
		return fmt.Errorf("verify case %s: %s", c.ID, strings.Join(v.problems, "; "))
	}
	return nil
}

type verifier struct {
	ctx      context.Context
	db       *sql.DB
	c        *Case
	sn       snapshot
	problems []string
	// windows[0] is the case window and windows[k] the window k periods
	// back.
	windows [PriorDays + 1]Interval
	obs     [PriorDays + 1][]storedObservation
	cov     [PriorDays + 1]coverage
}

func (v *verifier) fail(format string, args ...any) {
	v.problems = append(v.problems, fmt.Sprintf(format, args...))
}

func (v *verifier) run() error {
	c := v.c
	if err := v.checkCase(); err != nil {
		return err
	}
	for k := range v.windows {
		v.windows[k] = c.prior(k)
		obs, err := v.load(v.windows[k])
		if err != nil {
			return err
		}
		v.obs[k] = obs
		v.cov[k] = coverage{observed: len(obs) > 0, partial: len(obs) > 0 && v.sn.partial(v.windows[k])}
	}
	if err := v.checkSubsets(); err != nil {
		return err
	}
	if err := v.checkFacts(); err != nil {
		return err
	}
	if len(v.problems) > 0 {
		return nil
	}
	v.checkHeadline()
	v.checkBreadth()
	v.checkBreakdown()
	v.checkTenants()
	v.checkWatch()
	nv, err := narrate(c)
	if err != nil {
		v.fail("narrative: %v", err)
		return nil
	}
	want := narrative{Novel: c.Headline.Novel, Findings: c.Findings, Authorization: c.Authorization,
		Exposure: c.Exposure, Unknowns: c.Unknowns, NextAction: c.NextAction}
	if !reflect.DeepEqual(nv, want) {
		v.fail("the findings, authorization, exposure, unknowns or next action do not follow from the facts")
	}
	if _, err := c.Text(); err != nil {
		v.fail("text: %v", err)
	}
	if _, err := c.Briefing(); err != nil {
		v.fail("briefing: %v", err)
	}
	return nil
}

func (v *verifier) checkCase() error {
	c := v.c
	stored, err := loadCase(v.ctx, v.db, c.ID)
	if err != nil {
		return err
	}
	if stored.snapshot != c.Snapshot {
		v.fail("case snapshot %d, store %d", c.Snapshot, stored.snapshot)
	}
	if stored.scope != c.Scope {
		v.fail("case scope differs from the store")
	}
	if stored.start != dbTime(c.Window.From) || stored.end != dbTime(c.Window.To) {
		v.fail("case window differs from the store")
	}
	if stored.period != periodSeconds(c.period()) || stored.surge != c.Surge || stored.lead != c.lead() {
		v.fail("the comparison period, the surge rule or the lead differs from the store")
	}
	if stored.breadth != c.Breadth {
		v.fail("the breadth rule differs from the store")
	}
	if stored.focus != c.Focus || stored.focusCredential != c.FocusCredential || stored.operator != c.Operator ||
		stored.rules != rulesJSON(c.Rules) {
		v.fail("the focus, operator or rules differ from the store")
	}
	if v.sn, err = loadSnapshot(v.ctx, v.db, stored.snapshot); err != nil || v.sn.source != c.Scope.Source {
		return fmt.Errorf("snapshot %d is not a sealed snapshot of the case source", stored.snapshot)
	}
	if c.FromFeed != (v.sn.info.Feed != nil) {
		v.fail("the case says the snapshot comes from a feed, and the snapshot says otherwise")
	}
	var accepted int
	if err := v.db.QueryRowContext(v.ctx, `SELECT COUNT(*) FROM observations WHERE snapshot_id = ?`,
		stored.snapshot).Scan(&accepted); err != nil {
		return fmt.Errorf("count observations: %w", err)
	}
	if accepted != v.sn.info.Accepted {
		v.fail("snapshot %d holds %d observations, but its reader accepted %d lines", stored.snapshot, accepted, v.sn.info.Accepted)
	}
	for _, r := range c.Rules {
		if r.scope() != c.Scope {
			v.fail("a watch rule has another scope")
		}
	}
	return nil
}

// load reads the scope's observations in w, with their record refs.
func (v *verifier) load(w Interval) ([]storedObservation, error) {
	c := v.c
	cond, args := Selector{Window: w}.where(c.Snapshot, c.Scope)
	rows, err := v.db.QueryContext(v.ctx, `SELECT seq, time, operation, outcome, credential_ref, tenant_ref, region,
		row_count, records_listed, request_id, id_scope, exception, unapproved FROM observations WHERE `+cond+` ORDER BY seq`, args...)
	if err != nil {
		return nil, fmt.Errorf("load observations: %w", err)
	}
	var (
		out   []storedObservation
		bySeq = map[int64]int{}
	)
	for rows.Next() {
		var (
			o       storedObservation
			t       string
			outcome string
			count   sql.NullInt64
			listed  int
		)
		if err := rows.Scan(&o.seq, &t, &o.operation, &outcome, &o.credential, &o.tenant, &o.region,
			&count, &listed, &o.requestID, &o.idScope, &o.exception, &o.unapproved); err != nil {
			rows.Close()
			return nil, fmt.Errorf("load observations: %w", err)
		}
		if o.time, err = parseDBTime(t); err != nil {
			rows.Close()
			return nil, err
		}
		o.outcome = observe.Outcome(outcome)
		if count.Valid {
			n := count.Int64
			o.rows = &n
		}
		if listed == 1 {
			o.records = []string{}
		}
		bySeq[o.seq] = len(out)
		out = append(out, o)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("load observations: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load observations: %w", err)
	}
	recs, err := v.db.QueryContext(v.ctx, `SELECT seq, record_ref FROM observation_records
		WHERE snapshot_id = ? AND seq IN (SELECT seq FROM observations WHERE `+cond+`)`,
		append([]any{c.Snapshot}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("load records: %w", err)
	}
	defer recs.Close()
	for recs.Next() {
		var (
			seq int64
			ref string
		)
		if err := recs.Scan(&seq, &ref); err != nil {
			return nil, fmt.Errorf("load records: %w", err)
		}
		if i, ok := bySeq[seq]; ok && out[i].records != nil {
			out[i].records = append(out[i].records, ref)
		}
	}
	return out, recs.Err()
}

func (v *verifier) checkSubsets() error {
	c := v.c
	var stored int
	if err := v.db.QueryRowContext(v.ctx, `SELECT COUNT(*) FROM subsets WHERE case_id = ?`, c.ID).Scan(&stored); err != nil {
		return fmt.Errorf("read subsets: %w", err)
	}
	if stored != len(c.Subsets) {
		v.fail("case has %d subsets, store %d", len(c.Subsets), stored)
	}
	for i, sub := range c.Subsets {
		if want := fmt.Sprintf("S%d", i+1); sub.Ref != want {
			v.fail("subset %d is %s, want %s", i+1, sub.Ref, want)
		}
		var (
			snapshot               int64
			start, end             string
			op, cred, tenant, regn sql.NullString
			noCred                 bool
			members                int64
		)
		err := v.db.QueryRowContext(v.ctx, `SELECT snapshot_id, window_start, window_end, operation, credential_ref,
			no_credential, tenant_ref, region, members FROM subsets WHERE case_id = ? AND ref = ?`, c.ID, sub.Ref).Scan(
			&snapshot, &start, &end, &op, &cred, &noCred, &tenant, &regn, &members)
		if errors.Is(err, sql.ErrNoRows) {
			v.fail("subset %s is not in the store", sub.Ref)
			continue
		}
		if err != nil {
			return fmt.Errorf("read subset %s: %w", sub.Ref, err)
		}
		sel := sub.Selector
		if snapshot != c.Snapshot || start != dbTime(sel.Window.From) || end != dbTime(sel.Window.To) ||
			op.String != sel.Operation || cred.String != sel.Credential || noCred != sel.NoCredential ||
			tenant.String != sel.Tenant || regn.String != sel.Region {
			v.fail("subset %s differs from the store", sub.Ref)
		}
		if !sel.Window.equal(c.Window) {
			v.fail("subset %s has another window than the case", sub.Ref)
		}
		if members != sub.Members {
			v.fail("subset %s has %d members, store %d", sub.Ref, sub.Members, members)
		}
		storedSeqs, err := v.members(sub.Ref)
		if err != nil {
			return err
		}
		var want []int64
		for _, o := range v.obs[0] {
			if sel.matches(o) {
				want = append(want, o.seq)
			}
		}
		if !slices.Equal(storedSeqs, want) || int64(len(want)) != sub.Members {
			v.fail("subset %s membership differs from its selector", sub.Ref)
		}
	}
	return nil
}

func (v *verifier) members(ref string) ([]int64, error) {
	rows, err := v.db.QueryContext(v.ctx, `SELECT seq FROM subset_members WHERE case_id = ? AND ref = ? ORDER BY seq`, v.c.ID, ref)
	if err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, fmt.Errorf("read members: %w", err)
		}
		out = append(out, seq)
	}
	return out, rows.Err()
}

func (v *verifier) checkFacts() error {
	c := v.c
	stored, err := v.storedFacts()
	if err != nil {
		return err
	}
	if len(stored) != len(c.Facts) {
		v.fail("case has %d facts, store %d", len(c.Facts), len(stored))
	}
	seen := map[string]bool{}
	for _, f := range c.Facts {
		if seen[f.ID] {
			v.fail("fact %s appears twice", f.ID)
		}
		seen[f.ID] = true
		if sf, ok := stored[f.ID]; !ok || !sameFact(sf, f) {
			v.fail("fact %s differs from the stored evidence", f.ID)
		}
		if f.Snapshot != c.Snapshot {
			v.fail("fact %s comes from snapshot %d", f.ID, f.Snapshot)
		}
		var sel Selector
		if f.Subset != "" {
			sub, ok := c.subset(f.Subset)
			if !ok {
				v.fail("fact %s names unknown subset %s", f.ID, f.Subset)
				continue
			}
			sel = sub.Selector
		}
		val, cov, ids, err := v.recompute(sel, f)
		if err != nil {
			v.fail("fact %s: %v", f.ID, err)
			continue
		}
		// The unit follows the stored identity rule, not the case.
		unit, ok := unitOf(f.Metric, v.sn.info.OwnerConfirmedUnique && ids)
		if !ok || unit != f.Unit {
			v.fail("fact %s is in %s, but the identity rule gives %s", f.ID, f.Unit, unit)
		}
		if cov != f.Coverage || !sameValue(val, f.Value) {
			v.fail("fact %s says %s (%s), the store gives %s (%s)", f.ID, valueText(f.Value), f.Coverage, valueText(val), cov)
		}
	}

	// Both sides of every comparison, and every snapshot fact, must be
	// facts.
	r := newReader(c)
	for _, sub := range c.Subsets {
		r.fact(sub.Ref, MetricSuccessful)
		r.fact(sub.Ref, MetricPriorSuccessful)
		for k := 1; k <= PriorDays; k++ {
			r.prior(sub.Ref, MetricSuccessful, k)
		}
	}
	r.fact(windowSubset, MetricPriorWindowsObserved)
	r.fact(windowSubset, MetricPriorWindowsPartial)
	for k := 1; k <= PriorDays; k++ {
		r.prior(windowSubset, MetricObservations, k)
	}
	for _, m := range snapshotMetrics {
		r.snapshotFact(m)
	}
	// A surge subset must carry each prior window's exceptions, the
	// baseline and the rule as facts.
	for _, ref := range c.surgeSubsets() {
		for k := 1; k <= PriorDays; k++ {
			r.prior(ref, MetricPriorExceptions, k)
		}
		for _, m := range []Metric{MetricPriorWindowsOrdinary, MetricPriorMedian, MetricSurgeThreshold} {
			r.fact(ref, m)
		}
		r.ruleFact(ref, MetricSurgeFactor)
		r.ruleFact(ref, MetricSurgeFloor)
	}
	// Each breadth subset must carry each window's distinct records, each
	// prior window's exceptions, the baseline and the rule as facts.
	for _, ref := range c.Headline.Breadth {
		r.fact(ref, MetricDistinctRecordsRead)
		for k := 1; k <= PriorDays; k++ {
			r.prior(ref, MetricDistinctRecordsRead, k)
			r.prior(ref, MetricPriorExceptions, k)
		}
		for _, m := range []Metric{MetricPriorWindowsOrdinary, MetricPriorMedian, MetricWithoutRecordRefs,
			MetricPriorMedianRecords, MetricBreadthThreshold} {
			r.fact(ref, m)
		}
		r.ruleFact(ref, MetricBreadthFactor)
		r.ruleFact(ref, MetricBreadthFloor)
	}
	if r.err != nil {
		v.fail("%v", r.err)
	}
	return nil
}

func (v *verifier) storedFacts() (map[string]Fact, error) {
	rows, err := v.db.QueryContext(v.ctx, `SELECT evidence_id, snapshot_id, subset_ref, metric, unit, window_start,
		window_end, coverage, value FROM evidence WHERE case_id = ?`, v.c.ID)
	if err != nil {
		return nil, fmt.Errorf("read evidence: %w", err)
	}
	defer rows.Close()
	out := map[string]Fact{}
	for rows.Next() {
		var (
			f                 Fact
			subset            sql.NullString
			metric, unit, cov string
			start, end        sql.NullString
			value             sql.NullInt64
		)
		if err := rows.Scan(&f.ID, &f.Snapshot, &subset, &metric, &unit, &start, &end, &cov, &value); err != nil {
			return nil, fmt.Errorf("read evidence: %w", err)
		}
		f.Subset, f.Metric, f.Unit, f.Coverage = subset.String, Metric(metric), Unit(unit), Coverage(cov)
		if start.Valid {
			if f.Window.From, err = parseDBTime(start.String); err != nil {
				return nil, err
			}
			if f.Window.To, err = parseDBTime(end.String); err != nil {
				return nil, err
			}
		}
		if value.Valid {
			n := value.Int64
			f.Value = &n
		}
		out[f.ID] = f
	}
	return out, rows.Err()
}

func sameFact(a, b Fact) bool {
	return a.ID == b.ID && a.Snapshot == b.Snapshot && a.Subset == b.Subset && a.Metric == b.Metric &&
		a.Unit == b.Unit && a.Window.equal(b.Window) && a.Coverage == b.Coverage && sameValue(a.Value, b.Value)
}

func sameValue(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func valueText(v *int64) string {
	if v == nil {
		return "no value"
	}
	return fmt.Sprint(*v)
}

// recompute derives a fact again from the loaded observations or the
// stored snapshot. ids reports whether every observation in the fact's
// scope has a request ID.
func (v *verifier) recompute(sel Selector, f Fact) (*int64, Coverage, bool, error) {
	switch {
	case f.Subset == "":
		if !f.Window.From.IsZero() {
			return nil, "", false, errors.New("a snapshot fact has a window")
		}
		n, err := v.sn.value(f.Metric)
		return &n, CoverageComplete, true, err
	case f.Metric == MetricOperationInSnapshot:
		if !f.Window.From.IsZero() || f.Subset != v.c.Headline.Subset || v.c.Headline.Kind != HeadlineFocus {
			return nil, "", false, errors.New("only the focus subset counts its operation over the snapshot")
		}
		n, ids, err := v.operationInSnapshot(sel.Operation)
		return &n, CoverageComplete, ids, err
	case breadthFact(f.Metric) && !slices.Contains(v.c.Headline.Breadth, f.Subset):
		return nil, "", false, errors.New("only a breadth subset records breadth facts")
	case surgeFact(f.Metric) && !slices.Contains(v.c.surgeSubsets(), f.Subset) &&
		!(sharedBaselineFact(f.Metric) && slices.Contains(v.c.Headline.Breadth, f.Subset)):
		return nil, "", false, errors.New("only a surge subset records surge facts")
	case f.Metric == MetricBreadthFactor || f.Metric == MetricBreadthFloor:
		if !f.Window.From.IsZero() {
			return nil, "", false, errors.New("a breadth rule fact has a window")
		}
		// checkCase compared the rule with the stored case.
		n := v.c.Breadth.Factor
		if f.Metric == MetricBreadthFloor {
			n = v.c.Breadth.Floor
		}
		return &n, CoverageComplete, true, nil
	case isBreadthMetric(f.Metric):
		if !f.Window.equal(v.c.span(f.Metric)) {
			return nil, "", false, errors.New("window is not the comparison span")
		}
		cur := goStats(v.obs[0], sel)
		current := window{coverage: v.cov[0], successful: cur.successes, exceptions: cur.exceptions, noRefs: cur.notListed,
			records: cur.records}
		priors := make([]window, PriorDays)
		ids := priorOnly(f.Metric) || cur.notUnique == 0
		for k := 1; k <= PriorDays; k++ {
			st := goStats(v.obs[k], sel.in(v.windows[k]))
			priors[k-1] = window{coverage: v.cov[k], successful: st.successes, exceptions: st.exceptions, noRefs: st.notListed,
				records: st.records}
			ids = ids && st.notUnique == 0
		}
		val, cov, err := breadthMetric(f.Metric, v.c.Breadth, current, priors)
		return val, cov, ids, err
	case f.Metric == MetricSurgeFactor || f.Metric == MetricSurgeFloor:
		if !f.Window.From.IsZero() {
			return nil, "", false, errors.New("a surge rule fact has a window")
		}
		// checkCase compared the rule with the stored case.
		n := v.c.Surge.Factor
		if f.Metric == MetricSurgeFloor {
			n = v.c.Surge.Floor
		}
		return &n, CoverageComplete, goStats(v.obs[0], sel).notUnique == 0, nil
	case isSurgeMetric(f.Metric):
		if !f.Window.equal(v.c.span(f.Metric)) {
			return nil, "", false, errors.New("window is not the comparison span")
		}
		priors := make([]window, PriorDays)
		ids := true
		for k := 1; k <= PriorDays; k++ {
			st := goStats(v.obs[k], sel.in(v.windows[k]))
			priors[k-1] = window{coverage: v.cov[k], successful: st.successes, exceptions: st.exceptions}
			ids = ids && st.notUnique == 0
		}
		val, cov, err := surgeMetric(f.Metric, v.c.Surge, priors)
		return val, cov, ids, err
	case f.Metric == MetricPriorOtherCredentials || f.Metric == MetricPriorWithoutCredential:
		if !f.Window.equal(v.c.span(f.Metric)) {
			return nil, "", false, errors.New("window is not the comparison span")
		}
		if sel.Credential == "" || f.Subset != v.c.Headline.Caller {
			return nil, "", false, errors.New("only the caller subset splits earlier callers")
		}
		return v.callers(sel, f.Metric)
	case f.Metric == MetricFromEarlierCredentials:
		if !f.Window.equal(v.c.span(f.Metric)) {
			return nil, "", false, errors.New("window is not the comparison span")
		}
		if sel.Credential == "" || f.Subset != v.c.Headline.Caller {
			return nil, "", false, errors.New("only the caller subset splits the current callers")
		}
		val, cov, ids := v.earlierCredentials(sel)
		return val, cov, ids, nil
	case isSpanMetric(f.Metric):
		if !f.Window.equal(v.c.span(f.Metric)) {
			return nil, "", false, errors.New("window is not the comparison span")
		}
		cur := goStats(v.obs[0], sel)
		current := window{coverage: v.cov[0], successful: cur.successes}
		priors := make([]window, PriorDays)
		ids := priorOnly(f.Metric) || cur.notUnique == 0
		for k := 1; k <= PriorDays; k++ {
			st := goStats(v.obs[k], sel.in(v.windows[k]))
			priors[k-1] = window{coverage: v.cov[k], successful: st.successes}
			ids = ids && st.notUnique == 0
		}
		val, cov, err := spanMetric(f.Metric, current, priors)
		return val, cov, ids, err
	}
	for k, w := range v.windows {
		if f.Window.equal(w) {
			st := goStats(v.obs[k], sel.in(w))
			val, cov, err := windowMetric(f.Metric, st, v.cov[k])
			return val, cov, st.notUnique == 0, err
		}
	}
	return nil, "", false, errors.New("window is neither the case window nor a comparison window")
}

// callers splits the earlier successes on the selector's operation, from
// any credential, by counting the rows directly: those from a named
// credential other than the selector's, and those with no credential.
func (v *verifier) callers(sel Selector, m Metric) (*int64, Coverage, bool, error) {
	priors := make([]callerWindow, PriorDays)
	ids := true
	for k := 1; k <= PriorDays; k++ {
		priors[k-1].observed = v.cov[k].observed
		for _, o := range v.obs[k] {
			if o.operation != sel.Operation || !v.windows[k].contains(o.time) {
				continue
			}
			ids = ids && o.namesUniqueRequest()
			switch {
			case o.outcome != observe.OutcomeSuccess:
			case o.credential == "":
				priors[k-1].unidentified++
			case o.credential != sel.Credential:
				priors[k-1].other++
			}
		}
	}
	val, cov, err := callerMetric(m, priors)
	return val, cov, ids, err
}

// earlierCredentials counts, from the rows themselves, the case window's
// successful completions of the selector's operation by named credentials
// other than the selector's that an observed prior window shows on it. ids
// covers every observation of the operation in the case window.
func (v *verifier) earlierCredentials(sel Selector) (*int64, Coverage, bool) {
	earlier := map[string]bool{}
	for k := 1; k <= PriorDays; k++ {
		for _, o := range v.obs[k] {
			if o.operation == sel.Operation && o.outcome == observe.OutcomeSuccess && o.credential != "" {
				earlier[o.credential] = true
			}
		}
	}
	var n int64
	ids := true
	for _, o := range v.obs[0] {
		if o.operation != sel.Operation {
			continue
		}
		ids = ids && o.namesUniqueRequest()
		if o.outcome == observe.OutcomeSuccess && o.credential != sel.Credential && earlier[o.credential] {
			n++
		}
	}
	val, cov := earlierMetric(v.cov, n)
	return val, cov, ids
}

// operationInSnapshot counts an operation's observations in the scope over
// the whole snapshot, from the rows themselves.
func (v *verifier) operationInSnapshot(op string) (int64, bool, error) {
	c := v.c
	rows, err := v.db.QueryContext(v.ctx, `SELECT request_id, id_scope FROM observations
		WHERE snapshot_id = ? AND service = ? AND environment = ? AND operation = ?`,
		c.Snapshot, c.Scope.Service, c.Scope.Environment, op)
	if err != nil {
		return 0, false, fmt.Errorf("count the focus operation: %w", err)
	}
	defer rows.Close()
	var (
		n   int64
		ids = true
	)
	for rows.Next() {
		var o storedObservation
		if err := rows.Scan(&o.requestID, &o.idScope); err != nil {
			return 0, false, fmt.Errorf("count the focus operation: %w", err)
		}
		n++
		ids = ids && o.namesUniqueRequest()
	}
	return n, ids, rows.Err()
}

// goStats computes stats in Go, independently of queryStats.
func goStats(obs []storedObservation, sel Selector) stats {
	var (
		st                             stats
		creds, tenants, records, opers = map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	)
	for _, o := range obs {
		if !sel.matches(o) {
			continue
		}
		st.observations++
		if !o.namesUniqueRequest() {
			st.notUnique++
		}
		if o.unapproved {
			st.unapproved++
		}
		switch o.outcome {
		case observe.OutcomeDenied:
			st.denied++
		case observe.OutcomeClientError:
			st.clientErrors++
		case observe.OutcomeServerError:
			st.serverErrors++
		}
		if o.outcome != observe.OutcomeSuccess {
			continue
		}
		st.successes++
		if o.exception {
			st.exceptions++
		}
		if o.credential == "" {
			st.noCredential++
		} else {
			creds[o.credential] = true
		}
		if o.tenant == "" {
			st.noTenant++
		} else {
			tenants[o.tenant] = true
		}
		if o.rows == nil {
			st.noRows++
		} else {
			st.rows += *o.rows
		}
		if o.records == nil {
			st.notListed++
		}
		for _, ref := range o.records {
			records[ref] = true
		}
		opers[o.operation] = true
		if st.first.IsZero() || o.time.Before(st.first) {
			st.first = o.time
		}
		if o.time.After(st.last) {
			st.last = o.time
		}
	}
	st.credentials, st.tenants = int64(len(creds)), int64(len(tenants))
	st.records, st.operations = int64(len(records)), int64(len(opers))
	return st
}

// goOperations ranks the window's operations by successful completions,
// with the operation name breaking ties, as Operations does in SQL.
func goOperations(obs []storedObservation, w Interval) []OperationCount {
	type agg struct {
		n     int64
		creds map[string]bool
	}
	by := map[string]*agg{}
	for _, o := range obs {
		if o.outcome != observe.OutcomeSuccess || !w.contains(o.time) {
			continue
		}
		a := by[o.operation]
		if a == nil {
			a = &agg{creds: map[string]bool{}}
			by[o.operation] = a
		}
		a.n++
		a.creds[o.credential] = true
	}
	var out []OperationCount
	for op, a := range by {
		oc := OperationCount{Operation: op, Successful: a.n}
		if len(a.creds) == 1 {
			for cred := range a.creds {
				oc.Credential = cred
			}
		}
		out = append(out, oc)
	}
	slices.SortFunc(out, func(a, b OperationCount) int {
		if c := cmp.Compare(b.Successful, a.Successful); c != 0 {
			return c
		}
		return strings.Compare(a.Operation, b.Operation)
	})
	return out
}

// goCallers ranks the window's named credentials on each operation by
// successful completions, with the operation and then the credential
// breaking ties, as callerCounts does in SQL.
func goCallers(obs []storedObservation, w Interval) []callerCount {
	var out []callerCount
	for _, p := range goCallerCounts(obs, w) {
		if p.credential != "" {
			out = append(out, p)
		}
	}
	return out
}

// goCallerCounts is goCallers with the completions that name no
// credential, as one count per operation with an empty credential, and
// each pair's completions without record refs and distinct record refs.
func goCallerCounts(obs []storedObservation, w Interval) []callerCount {
	type key struct{ operation, credential string }
	by := map[key]*callerCount{}
	refs := map[key]map[string]bool{}
	for _, o := range obs {
		if o.outcome != observe.OutcomeSuccess || !w.contains(o.time) {
			continue
		}
		k := key{o.operation, o.credential}
		p := by[k]
		if p == nil {
			p = &callerCount{operation: o.operation, credential: o.credential}
			by[k] = p
			refs[k] = map[string]bool{}
		}
		p.successful++
		if o.exception {
			p.exceptions++
		}
		if o.records == nil {
			p.noRefs++
		}
		for _, ref := range o.records {
			refs[k][ref] = true
		}
	}
	out := make([]callerCount, 0, len(by))
	for k, p := range by {
		p.records = int64(len(refs[k]))
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b callerCount) int {
		return cmp.Or(cmp.Compare(b.successful, a.successful), strings.Compare(a.operation, b.operation),
			strings.Compare(a.credential, b.credential))
	})
	return out
}

func (v *verifier) checkHeadline() {
	c := v.c
	ops := goOperations(v.obs[0], c.Window)
	kind, sel := HeadlineObservedCounts, Selector{Window: c.Window}
	switch {
	case c.Focus != "":
		kind, sel = HeadlineFocus, Selector{Window: c.Window, Operation: c.Focus, Credential: c.FocusCredential}
		for _, op := range ops {
			if op.Operation == c.Focus && c.FocusCredential == "" {
				sel = op.Selector(c.Window)
			}
		}
	default:
		for _, r := range c.Rules {
			if goStats(v.obs[0], r.selector(c.Window)).successes > 0 {
				kind, sel = HeadlineWatch, r.selector(c.Window)
				break
			}
		}
		if kind == HeadlineWatch {
			break
		}
		l, ok, err := pickLead(v.windowCounts().breaks(c.Surge, c.Breadth), c.Lead)
		if err != nil {
			v.fail("%v", err)
			return
		}
		if ok {
			kind, sel = l.Kind, l.selector(c.Window)
		}
	}
	if c.Headline.Kind != kind {
		v.fail("headline kind is %s, the evidence gives %s", c.Headline.Kind, kind)
		return
	}
	head, ok := c.subset(c.Headline.Subset)
	switch {
	case !ok:
		v.fail("headline subset %s is not in the case", c.Headline.Subset)
		return
	case kind == HeadlineObservedCounts && (head.Ref != windowSubset || c.Headline.Operation != "" || c.Headline.Caller != ""):
		v.fail("a headline without a novelty claim must lead with the window")
		return
	case !head.Selector.equal(sel):
		v.fail("headline subset %s selects something else than the evidence gives", head.Ref)
		return
	case kind == HeadlineObservedCounts:
		return
	}
	op, ok := c.subset(c.Headline.Operation)
	want := sel
	whole := sel.Credential == "" && !sel.NoCredential
	if !whole {
		want = Selector{Window: c.Window, Operation: sel.Operation}
	}
	if !ok || !op.Selector.equal(want) || whole != (op.Ref == head.Ref) {
		v.fail("the operation subset of the headline is wrong")
	}

	// The caller subset is the headline subset when it names a credential.
	// A headline of a whole operation has one only for the first credential
	// on it that the prior windows do not show. A headline of completions
	// without a credential has none.
	var wantCaller Selector
	switch {
	case sel.NoCredential:
	case sel.Credential != "":
		wantCaller = sel
	case sel.Operation != "":
		if p, _, ok := v.firstCallerChange(sel.Operation); ok {
			wantCaller = p.selector(c.Window)
		}
	}
	caller, ok := c.subset(c.Headline.Caller)
	switch {
	case wantCaller.Operation == "" && c.Headline.Caller != "":
		v.fail("the case names a caller subset that the evidence does not give")
	case wantCaller.Operation != "" && (!ok || !caller.Selector.equal(wantCaller)):
		v.fail("the caller subset of the headline is wrong")
	case sel.Credential != "" && caller.Ref != head.Ref:
		v.fail("a headline subset with a credential must be its own caller subset")
	}
}

// checkBreadth derives the breadth subsets again, in order: the headline
// subset of a breadth change, every breadth lead that a surge covers or, in
// a case led by the window, the first breadth lead whose comparison lacks
// record refs. A surge's own lead is the headline subset itself.
func (v *verifier) checkBreadth() {
	c := v.c
	var want []Selector
	switch c.Headline.Kind {
	case HeadlineBreadthChange:
		if head, ok := c.subset(c.Headline.Subset); ok {
			want = []Selector{head.Selector}
		}
	case HeadlineObservedCounts, HeadlineVolumeSurge:
		if _, breadth, _, err := v.windowCounts().rank(c.Surge, c.Breadth).lead(c.Lead); err == nil {
			for _, l := range breadth {
				want = append(want, l.selector(c.Window))
			}
		}
	}
	var got []Selector
	for _, ref := range c.Headline.Breadth {
		sub, ok := c.subset(ref)
		if !ok {
			v.fail("breadth subset %s is not in the case", ref)
			return
		}
		got = append(got, sub.Selector)
	}
	if !slices.EqualFunc(got, want, Selector.equal) {
		v.fail("the breadth subsets of the case differ from the evidence")
	}
	if c.Headline.Kind == HeadlineBreadthChange && (len(c.Headline.Breadth) != 1 || c.Headline.Breadth[0] != c.Headline.Subset) {
		v.fail("a breadth change must compare its own headline subset")
	}
}

// firstCallerChange finds, from the rows themselves, the first operation
// and named credential in rank order that the prior windows do not show
// together. A non-empty op limits the search to that operation. newCaller
// says whether the rows support the new-caller claim.
func (v *verifier) firstCallerChange(op string) (p callerCount, newCaller, ok bool) {
	full := 0
	for k := 1; k <= PriorDays; k++ {
		if v.cov[k].observed && !v.cov[k].partial {
			full++
		}
	}
	type pair struct{ operation, credential string }
	opPriors, withoutCredential, credPriors := map[string]int64{}, map[string]int64{}, map[pair]int64{}
	for k := 1; k <= PriorDays; k++ {
		for _, o := range v.obs[k] {
			if o.outcome != observe.OutcomeSuccess {
				continue
			}
			opPriors[o.operation]++
			if o.credential == "" {
				withoutCredential[o.operation]++
			} else {
				credPriors[pair{o.operation, o.credential}]++
			}
		}
	}
	for _, p := range goCallers(v.obs[0], v.c.Window) {
		if op != "" && p.operation != op {
			continue
		}
		if opPriors[p.operation] > 0 && credPriors[pair{p.operation, p.credential}] == 0 {
			return p, withoutCredential[p.operation] == 0 && full >= MinPriorWindows, true
		}
	}
	return callerCount{}, false, false
}

func (v *verifier) checkBreakdown() {
	c := v.c
	head, _ := c.subset(c.Headline.Subset)
	var want []Selector
	for _, op := range goOperations(v.obs[0], c.Window) {
		if len(want) == MaxBreakdown {
			break
		}
		if c.Headline.Kind != HeadlineObservedCounts && op.Operation == head.Selector.Operation {
			continue
		}
		want = append(want, op.Selector(c.Window))
	}
	var got []Selector
	for _, ref := range c.Breakdown {
		s, ok := c.subset(ref)
		if !ok {
			v.fail("breakdown subset %s is not in the case", ref)
			return
		}
		got = append(got, s.Selector)
	}
	if !slices.EqualFunc(got, want, Selector.equal) {
		v.fail("the operation breakdown differs from the evidence")
	}
}

// checkTenants derives the listed tenant refs again.
func (v *verifier) checkTenants() {
	c := v.c
	var want []string
	if c.Headline.Subset != windowSubset {
		head, _ := c.subset(c.Headline.Subset)
		set := map[string]bool{}
		complete := true
		for _, o := range v.obs[0] {
			if !head.Selector.matches(o) || o.outcome != observe.OutcomeSuccess {
				continue
			}
			complete = complete && o.tenant != ""
			set[o.tenant] = true
		}
		if complete && len(set) > 0 {
			for t := range set {
				want = append(want, t)
			}
			slices.Sort(want)
			want = want[:min(len(want), MaxTenants)]
		}
	}
	if !slices.Equal(c.Tenants, want) {
		v.fail("the listed tenants differ from the evidence")
	}
}

func (v *verifier) checkWatch() {
	c := v.c
	head, _ := c.subset(c.Headline.Subset)
	st := goStats(v.obs[0], head.Selector)
	unapproved := c.Headline.Kind != HeadlineObservedCounts && st.unapproved > 0
	if c.Unapproved != unapproved {
		v.fail("the case says that its route is unapproved, and the rows say otherwise")
	}
	wantWatch := c.Headline.Kind != HeadlineObservedCounts && head.Selector.Operation != "" && st.successes > 0 && !unapproved &&
		!head.Selector.NoCredential
	switch {
	case c.Watch == nil && wantWatch:
		v.fail("the case proposes no watch, but its headline has successful completions of one operation")
	case c.Watch != nil && !wantWatch:
		v.fail("the case proposes a watch without successful completions of one operation")
	case c.Watch != nil:
		w := c.Watch
		want := Rule{Source: c.Scope.Source, Service: c.Scope.Service, Environment: c.Scope.Environment,
			Operation: head.Selector.Operation, Credential: head.Selector.Credential, Outcome: observe.OutcomeSuccess}
		if w.Rule != want || w.Subset != head.Ref || w.Mode != WatchObserveOnly {
			v.fail("the watch rule does not match the headline subset")
		}
		r := newReader(c)
		for _, m := range watchMetrics {
			r.fact(w.Subset, m)
		}
		if r.err != nil {
			v.fail("watch: %v", r.err)
		}
	}
}
