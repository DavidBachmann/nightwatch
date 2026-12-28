package inquiry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// MaxBreakdown caps the other operations a case records as subsets.
const MaxBreakdown = 10

// MaxTenants caps the tenant refs a case lists.
const MaxTenants = 10

// Question is what the operator asks about one snapshot.
type Question struct {
	// Window is the half-open UTC interval to investigate. It may span at
	// most one comparison period, so it never overlaps its comparison
	// windows.
	Window Interval
	// Period is how far apart the comparison windows are: zero for
	// DefaultPeriod, or whole seconds from one minute to MaxPeriod.
	Period time.Duration
	// Surge is the volume surge rule. A zero rule never finds a surge.
	Surge SurgeRule
	// Breadth is the breadth rule. A zero rule never finds a breadth
	// change.
	Breadth BreadthRule
	// Lead names one break of the window for the case to lead with, from
	// Assess. Nil leads with the first break in rank order.
	Lead *Lead
	// Focus is an operation the operator names. It leads the headline.
	Focus string
	// FocusCredential narrows the focus to one credential on its
	// operation. It needs a Focus.
	FocusCredential string
	// Service and Environment pick the app when the snapshot holds more
	// than one. Leave them empty when it holds one.
	Service     string
	Environment string
	// Rules are approved watch rules. A rule that matches in the window
	// leads the headline when there is no focus.
	Rules []Rule
	// Operator names who takes the next action. Empty means the operator.
	Operator string
}

// MaxPeriod is the longest comparison period: seven earlier weeks.
const MaxPeriod = 7 * 24 * time.Hour

// Bounds of a surge or breadth rule, so a typo never asks for an
// impossible break.
const (
	maxSurgeFactor = 1000
	maxSurgeFloor  = 1_000_000_000
)

// SurgeRule finds a volume surge: a count in the case window of at least
// Floor successful completions and at least Factor times the median count
// of the ordinary prior windows. A zero rule is off.
type SurgeRule struct {
	Factor int64
	Floor  int64
}

func (r SurgeRule) on() bool { return r.Factor > 0 }

// BreadthRule finds a breadth change: distinct record refs in the case
// window of at least Floor and at least Factor times the median distinct
// count of the ordinary prior windows. It compares only when every
// successful completion in those windows carries record refs, and it needs
// MinPriorWindows ordinary prior windows. A zero rule is off.
type BreadthRule struct {
	Factor int64
	Floor  int64
}

func (r BreadthRule) on() bool { return r.Factor > 0 }

func (q Question) validate() error {
	w, p, r := q.Window, q.Period, q.Surge
	switch {
	case w.From.IsZero() || w.To.IsZero():
		return errors.New("the window needs a start and an end")
	case !w.From.Before(w.To):
		return errors.New("the window must end after it starts")
	case p != 0 && (p < time.Minute || p > MaxPeriod || p%time.Second != 0):
		return fmt.Errorf("the comparison period must be whole seconds from 1m to %s", MaxPeriod)
	case (p == 0 || p == DefaultPeriod) && w.To.Sub(w.From) > DefaultPeriod:
		return errors.New("the window must not be longer than one day")
	case p != 0 && w.To.Sub(w.From) > p:
		return errors.New("the window must not be longer than the comparison period")
	case r.Factor < 0 || r.Factor > maxSurgeFactor:
		return fmt.Errorf("the surge factor must be between 0 and %d", maxSurgeFactor)
	case r.on() && (r.Floor < 1 || r.Floor > maxSurgeFloor):
		return fmt.Errorf("the surge floor must be between 1 and %d", maxSurgeFloor)
	case !r.on() && r.Floor != 0:
		return errors.New("a surge floor needs a surge factor")
	case q.Breadth.Factor < 0 || q.Breadth.Factor > maxSurgeFactor:
		return fmt.Errorf("the breadth factor must be between 0 and %d", maxSurgeFactor)
	case q.Breadth.on() && (q.Breadth.Floor < 1 || q.Breadth.Floor > maxSurgeFloor):
		return fmt.Errorf("the breadth floor must be between 1 and %d", maxSurgeFloor)
	case !q.Breadth.on() && q.Breadth.Floor != 0:
		return errors.New("a breadth floor needs a breadth factor")
	case strings.TrimSpace(q.FocusCredential) != "" && strings.TrimSpace(q.Focus) == "":
		return errors.New("a focus credential needs a focus operation")
	case q.Lead != nil && (strings.TrimSpace(q.Focus) != "" || len(q.Rules) > 0):
		return errors.New("a lead excludes a focus and watch rules")
	}
	return nil
}

// Investigate builds a case for the question from a sealed snapshot. It
// records the case's subsets and facts in the store. A historical case never
// pages, queues a delivery or starts a job.
func (s *Store) Investigate(ctx context.Context, snapshot int64, q Question) (*Case, error) {
	if err := q.validate(); err != nil {
		return nil, fmt.Errorf("investigate: %w", err)
	}
	q.Window = q.Window.utc()
	q.Focus = strings.TrimSpace(q.Focus)
	q.FocusCredential = strings.TrimSpace(q.FocusCredential)
	if q.Period == 0 {
		q.Period = DefaultPeriod
	}

	c := &Case{Snapshot: snapshot, Window: q.Window, Period: q.Period, Surge: q.Surge, Breadth: q.Breadth, Lead: q.Lead,
		Focus: q.Focus, FocusCredential: q.FocusCredential, Operator: q.Operator}
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		sn, err := loadSnapshot(ctx, tx, snapshot)
		if err != nil {
			return err
		}
		c.FromFeed = sn.info.Feed != nil
		if c.Scope, err = resolveScope(ctx, tx, snapshot, sn.source, q); err != nil {
			return err
		}
		for _, r := range q.Rules {
			if r.scope() == c.Scope {
				c.Rules = append(c.Rules, r)
			}
		}
		b := &builder{ctx: ctx, tx: tx, c: c, sn: sn}
		return b.build(s.clock.Now())
	})
	if err != nil {
		return nil, fmt.Errorf("investigate: %w", err)
	}
	nv, err := narrate(c)
	if err != nil {
		return nil, fmt.Errorf("investigate: %w", err)
	}
	c.apply(nv)
	return c, nil
}

// AddSubset records a further subset of a case from a selector: the case
// window and any filters on operation, credential, tenant or region. It
// records the subset's facts and appends the subset and the facts to c. It
// refuses a selector with another window and a case that differs from the
// store.
func (s *Store) AddSubset(ctx context.Context, c *Case, sel Selector) (Subset, error) {
	if !sel.Window.equal(c.Window) {
		return Subset{}, errors.New("add subset: a subset must use the case window")
	}
	subsets, facts := len(c.Subsets), len(c.Facts)
	var sub Subset
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		stored, err := loadCase(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		if !stored.matches(c) {
			return fmt.Errorf("case %s differs from the store", c.ID)
		}
		sn, err := loadSnapshot(ctx, tx, c.Snapshot)
		if err != nil {
			return err
		}
		b := &builder{ctx: ctx, tx: tx, c: c, sn: sn, nextFact: len(c.Facts)}
		if err := b.observe(); err != nil {
			return err
		}
		if sub, err = b.subset(sel.in(c.Window)); err != nil {
			return err
		}
		return b.facts(sub.Ref, headlineMetrics, false)
	})
	if err != nil {
		c.Subsets, c.Facts = c.Subsets[:subsets], c.Facts[:facts]
		return Subset{}, fmt.Errorf("add subset: %w", err)
	}
	return sub, nil
}

// SubsetMembers returns the members of a case's subset as positions in the
// slice that Import stored: an observation's position is its seq.
func (s *Store) SubsetMembers(ctx context.Context, c *Case, ref string) ([]int64, error) {
	if _, ok := c.subset(ref); !ok {
		return nil, fmt.Errorf("subset members: case %s has no subset %s", c.ID, ref)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq FROM subset_members WHERE case_id = ? AND ref = ? ORDER BY seq`, c.ID, ref)
	if err != nil {
		return nil, fmt.Errorf("subset members: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, fmt.Errorf("subset members: %w", err)
		}
		out = append(out, seq)
	}
	return out, rows.Err()
}

// PriorCoverage returns, from the case's facts, how many prior windows are
// fully observed and whether the case window is only partly observed.
func (c *Case) PriorCoverage() (full int64, partial bool, err error) {
	r := newReader(c)
	full = r.fullyObserved()
	partial = r.fact(windowSubset, MetricObservations).Coverage == CoveragePartial
	return full, partial, r.err
}

// storedCase is a case row: what the case was asked.
type storedCase struct {
	snapshot        int64
	scope           Scope
	start, end      string
	period          int64 // seconds
	surge           SurgeRule
	breadth         BreadthRule
	lead            Lead
	focus, operator string
	focusCredential string
	rules           string
}

func loadCase(ctx context.Context, q querier, id string) (storedCase, error) {
	var sc storedCase
	var kind string
	err := q.QueryRowContext(ctx, `SELECT snapshot_id, source, service, environment, window_start, window_end,
		period_seconds, surge_factor, surge_floor, breadth_factor, breadth_floor, lead_kind, lead_operation, lead_credential,
		lead_no_credential, focus, focus_credential, operator, rules FROM cases WHERE case_id = ?`,
		id).Scan(&sc.snapshot, &sc.scope.Source, &sc.scope.Service, &sc.scope.Environment, &sc.start, &sc.end,
		&sc.period, &sc.surge.Factor, &sc.surge.Floor, &sc.breadth.Factor, &sc.breadth.Floor, &kind, &sc.lead.Operation,
		&sc.lead.Credential, &sc.lead.NoCredential, &sc.focus, &sc.focusCredential, &sc.operator, &sc.rules)
	sc.lead.Kind = HeadlineKind(kind)
	if errors.Is(err, sql.ErrNoRows) {
		return storedCase{}, fmt.Errorf("the store has no case %s", id)
	}
	if err != nil {
		return storedCase{}, fmt.Errorf("read case %s: %w", id, err)
	}
	return sc, nil
}

func (sc storedCase) matches(c *Case) bool {
	return sc.snapshot == c.Snapshot && sc.scope == c.Scope && sc.start == dbTime(c.Window.From) &&
		sc.end == dbTime(c.Window.To) && sc.period == periodSeconds(c.period()) && sc.surge == c.Surge &&
		sc.breadth == c.Breadth && sc.lead == c.lead() && sc.focus == c.Focus && sc.focusCredential == c.FocusCredential &&
		sc.operator == c.Operator && sc.rules == rulesJSON(c.Rules)
}

func periodSeconds(p time.Duration) int64 { return int64(p / time.Second) }

// lead is the case's lead, or the zero lead without one.
func (c *Case) lead() Lead {
	if c.Lead == nil {
		return Lead{}
	}
	return *c.Lead
}

func rulesJSON(rules []Rule) string {
	if len(rules) == 0 {
		return "[]"
	}
	b, err := json.Marshal(rules)
	if err != nil {
		panic(err) // Rule holds only strings.
	}
	return string(b)
}

// resolveScope picks the one service and environment that the question
// and the snapshot agree on.
func resolveScope(ctx context.Context, q querier, snapshot int64, source string, question Question) (Scope, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT service, environment FROM observations
		WHERE snapshot_id = ? ORDER BY service, environment`, snapshot)
	if err != nil {
		return Scope{}, fmt.Errorf("read scopes: %w", err)
	}
	defer rows.Close()
	var all, found []Scope
	for rows.Next() {
		sc := Scope{Source: source}
		if err := rows.Scan(&sc.Service, &sc.Environment); err != nil {
			return Scope{}, fmt.Errorf("read scopes: %w", err)
		}
		all = append(all, sc)
		if (question.Service == "" || question.Service == sc.Service) &&
			(question.Environment == "" || question.Environment == sc.Environment) {
			found = append(found, sc)
		}
	}
	if err := rows.Err(); err != nil {
		return Scope{}, fmt.Errorf("read scopes: %w", err)
	}
	names := func(scopes []Scope) string {
		out := make([]string, len(scopes))
		for i, sc := range scopes {
			out[i] = "service " + strconv.Quote(sc.Service) + " and environment " + strconv.Quote(sc.Environment)
		}
		return strings.Join(out, "; ")
	}
	switch len(found) {
	case 0:
		return Scope{}, fmt.Errorf("no observation matches the service and environment; the snapshot holds %s", names(all))
	case 1:
		return found[0], nil
	}
	return Scope{}, fmt.Errorf("the snapshot holds more than one service and environment; choose one of %s", names(found))
}

type builder struct {
	ctx context.Context
	tx  *sql.Tx
	c   *Case
	sn  snapshot
	// cov[0] is the case window and cov[k] the window k periods back.
	cov      [PriorDays + 1]coverage
	nextFact int
	cache    map[statsKey]stats
	callers  *callerIndex
}

type statsKey struct {
	ref string
	k   int
}

func (b *builder) observe() error {
	for k := range b.cov {
		w := b.c.prior(k)
		observed, err := windowObserved(b.ctx, b.tx, b.c.Snapshot, b.c.Scope, w)
		if err != nil {
			return err
		}
		b.cov[k] = coverage{observed: observed, partial: observed && b.sn.partial(w)}
	}
	return nil
}

// stats returns a subset's stats for the window k periods back: from its
// recorded membership for k = 0, and from its selector otherwise. A window
// the source did not observe gives zero stats.
func (b *builder) stats(sub Subset, k int) (stats, error) {
	key := statsKey{sub.Ref, k}
	if st, ok := b.cache[key]; ok {
		return st, nil
	}
	c := b.c
	var (
		st  stats
		err error
	)
	switch {
	case k == 0:
		st, err = memberStats(b.ctx, b.tx, c.Snapshot, c.ID, sub.Ref)
	case b.cov[k].observed:
		st, err = selectorStats(b.ctx, b.tx, c.Snapshot, c.Scope, sub.Selector.in(c.prior(k)))
	}
	if err != nil {
		return stats{}, err
	}
	if b.cache == nil {
		b.cache = map[statsKey]stats{}
	}
	b.cache[key] = st
	return st, nil
}

var (
	windowMetrics = []Metric{MetricObservations, MetricSuccessful, MetricDenied, MetricClientErrors, MetricServerErrors,
		MetricDistinctOperations, MetricCredentialKnown, MetricDistinctCredentials, MetricDistinctTenants,
		MetricFirstSuccess, MetricLastSuccess}
	headlineMetrics = []Metric{MetricSuccessful, MetricCredentialKnown, MetricDistinctCredentials, MetricDistinctTenants,
		MetricDistinctRecords, MetricRows, MetricFirstSuccess, MetricLastSuccess,
		MetricApprovalMatched, MetricApprovalUnmatched, MetricApprovalUnknown}
	breakdownMetrics = []Metric{MetricSuccessful}
	watchMetrics     = []Metric{MetricPeriodsObserved, MetricPeriodsWithMatch, MetricMatching}
)

func (b *builder) build(now time.Time) error {
	c := b.c
	var n int
	if err := b.tx.QueryRowContext(b.ctx, `SELECT COUNT(*) FROM cases`).Scan(&n); err != nil {
		return fmt.Errorf("next case: %w", err)
	}
	c.ID = "C" + strconv.Itoa(n+1)
	lead := c.lead()
	if _, err := b.tx.ExecContext(b.ctx, `INSERT INTO cases (case_id, snapshot_id, source, service, environment,
		window_start, window_end, period_seconds, surge_factor, surge_floor, breadth_factor, breadth_floor, lead_kind,
		lead_operation, lead_credential, lead_no_credential, focus, focus_credential, operator, rules, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Snapshot, c.Scope.Source, c.Scope.Service, c.Scope.Environment,
		dbTime(c.Window.From), dbTime(c.Window.To), periodSeconds(c.period()), c.Surge.Factor, c.Surge.Floor,
		c.Breadth.Factor, c.Breadth.Floor, string(lead.Kind), lead.Operation, lead.Credential, lead.NoCredential,
		c.Focus, c.FocusCredential, c.Operator, rulesJSON(c.Rules), dbTime(now)); err != nil {
		return fmt.Errorf("record case: %w", err)
	}
	if err := b.observe(); err != nil {
		return err
	}
	for _, m := range snapshotMetrics {
		v, err := b.sn.value(m)
		if err != nil {
			return err
		}
		if err := b.add("", m, Interval{}, &v, CoverageComplete, true); err != nil {
			return err
		}
	}

	if _, err := b.subset(Selector{Window: c.Window}); err != nil {
		return err
	}
	ops, err := operations(b.ctx, b.tx, c.Snapshot, c.Scope, c.Window)
	if err != nil {
		return err
	}
	kind, sel, breadth, err := b.headline(ops)
	if err != nil {
		return err
	}
	c.Headline = Headline{Kind: kind, Subset: windowSubset}
	metrics := windowMetrics
	if kind == HeadlineObservedCounts {
		metrics = union(windowMetrics, headlineMetrics)
	}
	if err := b.facts(windowSubset, metrics, true); err != nil {
		return err
	}
	if kind != HeadlineObservedCounts {
		head, err := b.subset(sel)
		if err != nil {
			return err
		}
		c.Headline.Subset, c.Headline.Operation = head.Ref, head.Ref
		if err := b.facts(head.Ref, headlineMetrics, false); err != nil {
			return err
		}
		switch kind {
		case HeadlineFocus:
			if err := b.operationInSnapshot(head); err != nil {
				return err
			}
		case HeadlineVolumeSurge:
			if err := b.surgeFacts(head); err != nil {
				return err
			}
		case HeadlineBreadthChange:
			c.Headline.Breadth = []string{head.Ref}
			if err := b.breadthFacts(head); err != nil {
				return err
			}
		}
		// A comparison by credential alone would call an operation new when
		// only its caller is new, so the operation also gets its own subset.
		// A headline of a whole operation compares its callers too, so a
		// chosen route never hides a credential that is new on it. The
		// completions without a credential get the operation as a subset of
		// their own, and no caller.
		switch {
		case sel.NoCredential:
			op, err := b.subset(Selector{Window: c.Window, Operation: sel.Operation})
			if err != nil {
				return err
			}
			c.Headline.Operation = op.Ref
			if err := b.facts(op.Ref, breakdownMetrics, false); err != nil {
				return err
			}
		case sel.Credential != "":
			op, err := b.subset(Selector{Window: c.Window, Operation: sel.Operation})
			if err != nil {
				return err
			}
			c.Headline.Operation, c.Headline.Caller = op.Ref, head.Ref
			if err := b.facts(op.Ref, breakdownMetrics, false); err != nil {
				return err
			}
			if err := b.callerFacts(head, op); err != nil {
				return err
			}
		case sel.Operation != "":
			x, err := b.loadCallers()
			if err != nil {
				return err
			}
			if p, _, ok := x.firstChange(sel.Operation); ok {
				caller, err := b.subset(p.selector(c.Window))
				if err != nil {
					return err
				}
				c.Headline.Caller = caller.Ref
				if err := b.facts(caller.Ref, breakdownMetrics, false); err != nil {
					return err
				}
				if err := b.callerFacts(caller, head); err != nil {
					return err
				}
			}
		}
		if err := b.tenants(head); err != nil {
			return err
		}
		st, err := b.stats(head, 0)
		if err != nil {
			return err
		}
		c.Unapproved = st.unapproved > 0
	}

	// A surge case shows the breadth comparison of every caller that its
	// surge covers, so a surge of the whole route never hides broader
	// access. A case without a break shows a pair whose distinct records it
	// cannot compare, so missing record refs never pass for quiet traffic.
	for _, l := range breadth {
		sub, ok := c.subset(c.Headline.Subset)
		if !ok || !sub.Selector.equal(l.selector(c.Window)) {
			if sub, err = b.subset(l.selector(c.Window)); err != nil {
				return err
			}
			if err := b.facts(sub.Ref, breakdownMetrics, false); err != nil {
				return err
			}
		}
		c.Headline.Breadth = append(c.Headline.Breadth, sub.Ref)
		if err := b.breadthFacts(sub); err != nil {
			return err
		}
	}

	for _, op := range ops {
		if len(c.Breakdown) == MaxBreakdown {
			break
		}
		if kind != HeadlineObservedCounts && op.Operation == sel.Operation {
			continue
		}
		s, err := b.subset(op.Selector(c.Window))
		if err != nil {
			return err
		}
		if err := b.facts(s.Ref, breakdownMetrics, false); err != nil {
			return err
		}
		c.Breakdown = append(c.Breakdown, s.Ref)
	}

	if kind != HeadlineObservedCounts && sel.Operation != "" {
		head, _ := c.subset(c.Headline.Subset)
		st, err := b.stats(head, 0)
		if err != nil {
			return err
		}
		// No watch matches a route that the owner has not approved, and no
		// watch rule selects completions without a credential, so the case
		// proposes none for either.
		if st.successes > 0 && !c.Unapproved && !sel.NoCredential {
			if err := b.spanFacts(head, watchMetrics); err != nil {
				return err
			}
			c.Watch = &WatchPreview{
				Rule: Rule{Source: c.Scope.Source, Service: c.Scope.Service, Environment: c.Scope.Environment,
					Operation: sel.Operation, Credential: sel.Credential, Outcome: observe.OutcomeSuccess},
				Subset: head.Ref,
				Mode:   WatchObserveOnly,
			}
		}
	}
	return nil
}

// headline picks what the case leads with: the focus, then an approved
// watch rule that matched, then the case's lead, or else the first break
// of the window in rank order; see windowCounts.rank. The case claims a
// new caller only when every earlier success on the operation names a
// credential and none names this one; otherwise it reports the split. It
// also returns the breadth leads that the case shows besides its headline:
// for a surge, every breadth lead that the surge covers; without a
// break, the first breadth lead whose comparison lacks record refs.
func (b *builder) headline(ops []OperationCount) (HeadlineKind, Selector, []Lead, error) {
	c := b.c
	if c.Focus != "" {
		return HeadlineFocus, focusSelector(c, ops), nil, nil
	}
	for _, r := range c.Rules {
		sel := r.selector(c.Window)
		st, err := selectorStats(b.ctx, b.tx, c.Snapshot, c.Scope, sel)
		if err != nil {
			return "", Selector{}, nil, err
		}
		if st.successes > 0 {
			return HeadlineWatch, sel, nil, nil
		}
	}
	wc, err := b.windowCounts(ops)
	if err != nil {
		return "", Selector{}, nil, err
	}
	l, breadth, ok, err := wc.rank(c.Surge, c.Breadth).lead(c.Lead)
	switch {
	case err != nil:
		return "", Selector{}, nil, err
	case !ok:
		return HeadlineObservedCounts, Selector{Window: c.Window}, breadth, nil
	}
	return l.Kind, l.selector(c.Window), breadth, nil
}

// lead picks the case's lead from the ranking, as pickLead does, and the
// breadth leads that the case shows besides its headline.
func (rk ranking) lead(asked *Lead) (l Lead, breadth []Lead, ok bool, err error) {
	if l, ok, err = pickLead(rk.breaks, asked); err != nil {
		return Lead{}, nil, false, err
	}
	switch {
	case !ok && len(rk.unknown) > 0:
		breadth = []Lead{rk.unknown[0].Lead}
	case ok && l.Kind == HeadlineVolumeSurge:
		breadth = rk.surgeBreadth[l]
	}
	return l, breadth, ok, nil
}

// pickLead returns the lead among the window's breaks, or the first break
// without one. ok is false when the window has no break.
func pickLead(breaks []Lead, lead *Lead) (Lead, bool, error) {
	if lead == nil {
		if len(breaks) == 0 {
			return Lead{}, false, nil
		}
		return breaks[0], true, nil
	}
	if slices.Contains(breaks, *lead) {
		return *lead, true, nil
	}
	return Lead{}, false, fmt.Errorf("the window has no %s break of %s", lead.Kind, leadText(*lead))
}

func leadText(l Lead) string {
	switch {
	case l.NoCredential:
		return l.Operation + " without a credential"
	case l.Credential == "":
		return l.Operation
	}
	return l.Operation + " by credential " + l.Credential
}

// focusSelector is what a focus leads with: the operation and the focus
// credential, or the operation's one credential when every successful
// completion in the window names it.
func focusSelector(c *Case, ops []OperationCount) Selector {
	sel := Selector{Window: c.Window, Operation: c.Focus, Credential: c.FocusCredential}
	if c.FocusCredential != "" {
		return sel
	}
	for _, op := range ops {
		if op.Operation == c.Focus {
			sel = op.Selector(c.Window)
		}
	}
	return sel
}

// callerIndex holds the grouped caller counts that the caller headline and
// the caller split read: the case window's named credentials, ranked as
// callerCounts ranks them, and each operation's successful completions over
// the observed prior windows.
type callerIndex struct {
	now   []callerCount
	prior map[string]*priorCallers
	full  int
}

// priorCallers sums one operation's successful completions over the
// observed prior windows: all of them, those that name no credential, and
// those of each named credential.
type priorCallers struct {
	successes, unidentified int64
	byCredential            map[string]int64
}

// loadCallers builds the caller index once per case, with one grouped query
// per window.
func (b *builder) loadCallers() (*callerIndex, error) {
	if b.callers != nil {
		return b.callers, nil
	}
	c := b.c
	now, err := callerCounts(b.ctx, b.tx, c.Snapshot, c.Scope, c.Window, false)
	if err != nil {
		return nil, err
	}
	x := &callerIndex{prior: map[string]*priorCallers{}}
	for _, p := range now {
		if p.credential != "" {
			x.now = append(x.now, p)
		}
	}
	for k := 1; k <= PriorDays; k++ {
		if !b.cov[k].observed {
			continue
		}
		if !b.cov[k].partial {
			x.full++
		}
		counts, err := callerCounts(b.ctx, b.tx, c.Snapshot, c.Scope, c.prior(k), false)
		if err != nil {
			return nil, err
		}
		for _, p := range counts {
			pc := x.prior[p.operation]
			if pc == nil {
				pc = &priorCallers{byCredential: map[string]int64{}}
				x.prior[p.operation] = pc
			}
			pc.successes += p.successful
			if p.credential == "" {
				pc.unidentified += p.successful
			} else {
				pc.byCredential[p.credential] += p.successful
			}
		}
	}
	b.callers = x
	return x, nil
}

// firstChange returns the first named credential, in rank order, that the
// prior windows do not show with its operation. A non-empty op limits the
// search to that operation.
func (x *callerIndex) firstChange(op string) (callerCount, callerHistory, bool) {
	for _, p := range x.now {
		if op != "" && p.operation != op {
			continue
		}
		if h := x.history(p.operation, p.credential); h.change() {
			return p, h, true
		}
	}
	return callerCount{}, callerHistory{}, false
}

// history is what the prior windows show about op's callers, relative to
// cred.
func (x *callerIndex) history(op, cred string) callerHistory {
	h := callerHistory{full: x.full}
	if pc := x.prior[op]; pc != nil {
		h.opPrior, h.credPrior, h.unidentified = pc.successes, pc.byCredential[cred], pc.unidentified
	}
	return h
}

// earlier counts the case window's successful completions of op by named
// credentials other than cred that the prior windows show on op.
func (x *callerIndex) earlier(op, cred string) int64 {
	pc := x.prior[op]
	if pc == nil {
		return 0
	}
	var n int64
	for _, p := range x.now {
		if p.operation == op && p.credential != cred && pc.byCredential[p.credential] > 0 {
			n += p.successful
		}
	}
	return n
}

// callerHistory is what the prior windows show about an operation's
// callers, relative to one credential.
type callerHistory struct {
	full                             int
	opPrior, credPrior, unidentified int64
}

// change reports whether other callers used the operation in the prior
// windows and no success there names this credential.
func (h callerHistory) change() bool { return h.opPrior > 0 && h.credPrior == 0 }

// newCaller reports whether the history supports a new-caller claim: the
// change, with every earlier success naming a credential and enough prior
// windows fully observed.
func (h callerHistory) newCaller() bool {
	return h.change() && h.unidentified == 0 && h.full >= MinPriorWindows
}

// callerFacts splits the earlier successes on the operation of a caller
// subset into those from other named credentials and those with no
// credential. It also counts the operation's completions in the case window
// by credentials that the prior windows show on it, so the case shows the
// current split.
func (b *builder) callerFacts(head, op Subset) error {
	c := b.c
	priors := make([]callerWindow, PriorDays)
	ids := true
	for k := 1; k <= PriorDays; k++ {
		opSt, err := b.stats(op, k)
		if err != nil {
			return err
		}
		headSt, err := b.stats(head, k)
		if err != nil {
			return err
		}
		priors[k-1] = callerWindow{observed: b.cov[k].observed,
			other: opSt.successes - opSt.noCredential - headSt.successes, unidentified: opSt.noCredential}
		ids = ids && opSt.notUnique == 0
	}
	for _, m := range []Metric{MetricPriorOtherCredentials, MetricPriorWithoutCredential} {
		v, cov, err := callerMetric(m, priors)
		if err != nil {
			return err
		}
		if err := b.add(head.Ref, m, c.span(m), v, cov, ids); err != nil {
			return err
		}
	}

	x, err := b.loadCallers()
	if err != nil {
		return err
	}
	now, err := b.stats(op, 0)
	if err != nil {
		return err
	}
	m := MetricFromEarlierCredentials
	v, cov := earlierMetric(b.cov, x.earlier(op.Selector.Operation, head.Selector.Credential))
	return b.add(head.Ref, m, c.span(m), v, cov, now.notUnique == 0)
}

// operationInSnapshot records how often the focus operation appears in the
// whole snapshot, so a misspelled focus is not read as an absence.
func (b *builder) operationInSnapshot(head Subset) error {
	c := b.c
	var n, missing int64
	if err := b.tx.QueryRowContext(b.ctx, `SELECT COUNT(*), COALESCE(SUM(`+notUniqueSQL+`), 0) FROM observations
		WHERE snapshot_id = ? AND service = ? AND environment = ? AND operation = ?`,
		c.Snapshot, c.Scope.Service, c.Scope.Environment, head.Selector.Operation).Scan(&n, &missing); err != nil {
		return fmt.Errorf("count the focus operation: %w", err)
	}
	return b.add(head.Ref, MetricOperationInSnapshot, Interval{}, &n, CoverageComplete, missing == 0)
}

// tenants lists the first tenant refs of the headline subset, when every
// successful member names one.
func (b *builder) tenants(head Subset) error {
	c := b.c
	st, err := b.stats(head, 0)
	if err != nil {
		return err
	}
	if st.successes == 0 || st.noTenant > 0 {
		return nil
	}
	c.Tenants, err = listTenants(b.ctx, b.tx, c, head.Ref)
	return err
}

func listTenants(ctx context.Context, q querier, c *Case, ref string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT o.tenant_ref FROM observations o
		JOIN subset_members m ON m.seq = o.seq
		WHERE m.case_id = ? AND m.ref = ? AND o.snapshot_id = ? AND o.outcome = 'success' AND o.tenant_ref <> ''
		ORDER BY o.tenant_ref LIMIT ?`, c.ID, ref, c.Snapshot, MaxTenants)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, fmt.Errorf("list tenants: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// subset records the members of a selector as the case's next subset.
func (b *builder) subset(sel Selector) (Subset, error) {
	c := b.c
	ref := "S" + strconv.Itoa(len(c.Subsets)+1)
	cond, args := sel.where(c.Snapshot, c.Scope)
	if _, err := b.tx.ExecContext(b.ctx, `INSERT INTO subset_members (case_id, ref, seq)
		SELECT ?, ?, seq FROM observations WHERE `+cond, append([]any{c.ID, ref}, args...)...); err != nil {
		return Subset{}, fmt.Errorf("record subset %s: %w", ref, err)
	}
	s := Subset{Ref: ref, Selector: sel}
	if err := b.tx.QueryRowContext(b.ctx, `SELECT COUNT(*) FROM subset_members WHERE case_id = ? AND ref = ?`,
		c.ID, ref).Scan(&s.Members); err != nil {
		return Subset{}, fmt.Errorf("record subset %s: %w", ref, err)
	}
	if _, err := b.tx.ExecContext(b.ctx, `INSERT INTO subsets (case_id, ref, snapshot_id, window_start, window_end,
		operation, credential_ref, no_credential, tenant_ref, region, members) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, ref, c.Snapshot, dbTime(sel.Window.From), dbTime(sel.Window.To),
		nullable(sel.Operation), nullable(sel.Credential), sel.NoCredential, nullable(sel.Tenant), nullable(sel.Region),
		s.Members); err != nil {
		return Subset{}, fmt.Errorf("record subset %s: %w", ref, err)
	}
	c.Subsets = append(c.Subsets, s)
	return s, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// facts records a subset's facts for the case window, its successful count
// in each prior window and their sum. The window subset also records
// observations per prior window and how many prior windows the source
// observed, fully or in part.
func (b *builder) facts(ref string, metrics []Metric, window bool) error {
	c := b.c
	sub, _ := c.subset(ref)
	st, err := b.stats(sub, 0)
	if err != nil {
		return err
	}
	for _, m := range metrics {
		v, cov, err := windowMetric(m, st, b.cov[0])
		if err != nil {
			return err
		}
		if err := b.add(ref, m, c.Window, v, cov, st.notUnique == 0); err != nil {
			return err
		}
	}
	priorMetrics := []Metric{MetricSuccessful}
	if window {
		priorMetrics = []Metric{MetricObservations, MetricSuccessful}
	}
	for k := 1; k <= PriorDays; k++ {
		w := c.prior(k)
		pst, err := b.stats(sub, k)
		if err != nil {
			return err
		}
		for _, m := range priorMetrics {
			v, cov, err := windowMetric(m, pst, b.cov[k])
			if err != nil {
				return err
			}
			if err := b.add(ref, m, w, v, cov, pst.notUnique == 0); err != nil {
				return err
			}
		}
	}
	span := []Metric{MetricPriorSuccessful}
	if window {
		span = []Metric{MetricPriorWindowsObserved, MetricPriorWindowsPartial, MetricPriorSuccessful}
	}
	return b.spanFacts(sub, span)
}

func (b *builder) spanFacts(sub Subset, metrics []Metric) error {
	c := b.c
	cur, err := b.stats(sub, 0)
	if err != nil {
		return err
	}
	current := window{coverage: b.cov[0], successful: cur.successes}
	priors := make([]window, PriorDays)
	priorIDs := true
	for k := 1; k <= PriorDays; k++ {
		st, err := b.stats(sub, k)
		if err != nil {
			return err
		}
		priors[k-1] = window{coverage: b.cov[k], successful: st.successes}
		priorIDs = priorIDs && st.notUnique == 0
	}
	for _, m := range metrics {
		v, cov, err := spanMetric(m, current, priors)
		if err != nil {
			return err
		}
		ids := priorIDs
		if !priorOnly(m) {
			ids = ids && cur.notUnique == 0
		}
		if err := b.add(sub.Ref, m, c.span(m), v, cov, ids); err != nil {
			return err
		}
	}
	return nil
}

// add records one fact as an evidence item and appends it to the case. ids
// says whether every observation in the fact's scope names a unique request.
func (b *builder) add(ref string, m Metric, w Interval, v *int64, cov Coverage, ids bool) error {
	c := b.c
	unit, ok := unitOf(m, b.sn.info.OwnerConfirmedUnique && ids)
	if !ok {
		return fmt.Errorf("metric %s has no unit", m)
	}
	b.nextFact++
	f := Fact{ID: "E" + strconv.Itoa(b.nextFact), Snapshot: c.Snapshot, Subset: ref, Metric: m, Unit: unit,
		Window: w, Coverage: cov, Value: v}
	var value, start, end any
	if v != nil {
		value = *v
	}
	if !w.From.IsZero() {
		start, end = dbTime(w.From), dbTime(w.To)
	}
	if _, err := b.tx.ExecContext(b.ctx, `INSERT INTO evidence (case_id, evidence_id, snapshot_id, subset_ref, metric,
		unit, window_start, window_end, coverage, value) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, f.ID, f.Snapshot, nullable(f.Subset), string(f.Metric), string(f.Unit), start, end,
		string(f.Coverage), value); err != nil {
		return fmt.Errorf("record fact %s: %w", f.ID, err)
	}
	c.Facts = append(c.Facts, f)
	return nil
}

func union(a, b []Metric) []Metric {
	out := append([]Metric{}, a...)
	for _, m := range b {
		found := false
		for _, x := range out {
			if x == m {
				found = true
			}
		}
		if !found {
			out = append(out, m)
		}
	}
	return out
}
