package detector

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Work bounds of the baseline loop. One tick evaluates at most
// maxBaselineWindowsPerTick windows per feed, so a feed that catches up
// after downtime never holds up the loop. One window opens or updates at
// most maxBreaksPerWindow cases.
const (
	maxBaselineWindowsPerTick = 24
	maxBreaksPerWindow        = 10
	// surgeJoinWindows is how many quiet windows a surge case may span: a
	// surge joins the open case of the same break when that case's latest
	// window ended at most this many windows earlier.
	surgeJoinWindows = 3
	// maxLearningListed bounds the learning counts of one window.
	maxLearningListed = 10
)

// baselineSettings are the baseline section of the config as the
// evaluation uses it.
type baselineSettings struct {
	window, period, allowance time.Duration
	surge                     inquiry.SurgeRule
	breadth                   inquiry.BreadthRule
	maxRows                   int
}

func newBaselineSettings(b config.FeedBaseline) baselineSettings {
	b = b.OrDefaults()
	return baselineSettings{
		window: time.Duration(b.Window), period: time.Duration(b.Period), allowance: time.Duration(b.Allowance),
		surge:   inquiry.SurgeRule{Factor: int64(b.SurgeFactor), Floor: int64(b.SurgeFloor)},
		breadth: inquiry.BreadthRule{Factor: int64(b.BreadthFactor), Floor: int64(b.BreadthFloor)},
		maxRows: b.MaxRows,
	}
}

// BaselineUncertainty is a window that may hold a break that no checked
// case covers: a case failed its check, the window held more rows than one
// evaluation may copy, or it held more breaks than one window opens cases
// for. Reason is cases.BaselineVerifyFailed, cases.BaselineTooManyRows or
// cases.BaselineTooManyBreaks.
type BaselineUncertainty struct {
	Feed       string
	Start, End time.Time
	Reason     string
}

// verifyBaselineCase checks a baseline case before it counts. Tests
// replace it to show what a failed check does.
var verifyBaselineCase = func(ctx context.Context, s *inquiry.Store, c *inquiry.Case) error { return s.Verify(ctx, c) }

// baselineSignals are the headline kinds that open a baseline case.
var baselineSignals = map[inquiry.HeadlineKind]detect.Signal{
	inquiry.HeadlineNewOperation:  detect.BaselineNewOperation,
	inquiry.HeadlineVolumeSurge:   detect.BaselineVolumeSurge,
	inquiry.HeadlineBreadthChange: detect.BaselineBreadth,
	inquiry.HeadlineNewCaller:     detect.BaselineNewCaller,
	inquiry.HeadlineCallerChange:  detect.BaselineCallerChange,
}

// baselinePairing is what the baseline reads of a feed's current pairing.
// whole spans the current pairing and the earlier pairings that it extends,
// for history. Each group is one set of routes with its own coverage
// start, oldest first: the routes of the oldest pairing, then the routes
// that each later pairing added. The last group also takes the unapproved
// routes.
type baselinePairing struct {
	status   cases.FeedStatus
	pairedAt time.Time
	whole    cases.BaselineScope
	groups   []cases.BaselineScope
}

// evaluateBaselines evaluates the closed windows of every paired feed, in
// order, each once.
func (w *Detector) evaluateBaselines(ctx context.Context) {
	for _, f := range w.feeds {
		p, err := w.baselinePairing(ctx, f)
		if err != nil {
			w.log.Error("read the baseline pairing", "feed", f.Name, "err", err)
			continue
		}
		w.recordStaleCheck(ctx, f, p)
		for range maxBaselineWindowsPerTick {
			if ctx.Err() != nil {
				return
			}
			more, err := w.evaluateBaselineWindow(ctx, f, p)
			if err != nil {
				w.log.Error("evaluate baseline window", "feed", f.Name, "err", err)
				break
			}
			if !more {
				break
			}
		}
	}
}

// recordStaleCheck keeps the time of a stale subscription check as a gap,
// so the stall still counts after a later check succeeds.
func (w *Detector) recordStaleCheck(ctx context.Context, f config.Feed, p baselinePairing) {
	now := w.clock.Now().UTC()
	since := staleSince(p.pairedAt, p.status, now)
	if since.IsZero() {
		return
	}
	if err := w.store.RecordStaleCheck(ctx, f.Name, since, now); err != nil {
		w.log.Error("record a stale subscription check", "feed", f.Name, "err", err)
	}
}

// evaluateBaselineWindow evaluates the feed's next window once it has
// closed and the allowance for late lines has passed. It reports whether
// it evaluated one. A feed's first evaluation starts with the window that
// holds the current time, so the baseline never opens cases for the past.
func (w *Detector) evaluateBaselineWindow(ctx context.Context, f config.Feed, p baselinePairing) (bool, error) {
	b := w.baseline
	now := w.clock.Now().UTC()
	cur, err := w.store.StartBaseline(ctx, f.Name, now.Truncate(b.window), now)
	if err != nil {
		return false, err
	}
	win := inquiry.Interval{From: cur.Next, To: cur.Next.Add(b.window)}
	if now.Before(win.To.Add(b.allowance)) {
		return false, nil
	}
	bw, err := w.baselineWindow(ctx, f, p, win, now)
	if err != nil {
		return false, err
	}
	results, err := w.store.RecordBaselineWindow(ctx, bw, now)
	if errors.Is(err, cases.ErrBaselineMoved) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for i, res := range results {
		br := bw.Breaks[i]
		attrs := []any{
			"case_id", res.Incident.CaseID(), "feed", f.Name, "signal", br.Signal, "severity", br.Severity,
			"window_start", win.From, "members", res.Incident.BaselineMembers, "added", res.Added, "counted", br.Counted,
			"page_queued", res.PageQueued,
		}
		if res.Opened {
			w.log.Warn("baseline case opened", attrs...)
		} else {
			w.log.Info("baseline case updated", attrs...)
		}
	}
	if bw.Reason != "" {
		w.log.Warn("baseline window is impaired", "feed", f.Name, "window_start", win.From, "reason", bw.Reason,
			"dropped_breaks", bw.Dropped)
		if w.uncertain != nil {
			w.uncertain(ctx, BaselineUncertainty{Feed: f.Name, Start: win.From, End: win.To, Reason: bw.Reason})
		}
	}
	return true, nil
}

// baselinePairing reads the feed's current pairing and the pairings that it
// extends. The current pairing has not started while the store holds no
// record of the feed's current binding. It records the current pairing, so
// a later pairing that only adds routes can extend it.
func (w *Detector) baselinePairing(ctx context.Context, f config.Feed) (baselinePairing, error) {
	return w.readPairing(ctx, f, true)
}

// readPairing is baselinePairing. Without record, it writes nothing, and a
// current pairing that the store has not recorded yet extends none.
func (w *Detector) readPairing(ctx context.Context, f config.Feed, record bool) (baselinePairing, error) {
	var p baselinePairing
	binding := observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes}
	bound, err := observe.Bind(f.Mapping, binding)
	if err != nil {
		return p, err
	}
	digest, err := feed.BindingDigest(f.Mapping, binding)
	if err != nil {
		return p, err
	}
	lineage, err := baselineLineage(f)
	if err != nil {
		return p, err
	}
	cur := cases.BaselinePairing{Binding: digest, Lineage: lineage, Routes: slices.Sorted(slices.Values(bound.AllowedRoutes))}
	statuses, err := w.store.FeedStatuses(ctx)
	if err != nil {
		return p, err
	}
	for _, st := range statuses {
		if st.Name == f.Name && st.FlyApp == f.FlyApp && st.Environment == f.Environment && st.Binding == digest {
			p.status, p.pairedAt, cur.PairedAt = st, st.PairedAt, st.PairedAt
		}
	}
	chain := []cases.BaselinePairing{cur}
	if !cur.PairedAt.IsZero() {
		if record {
			if err := w.store.RecordBaselinePairing(ctx, f.Name, cur); err != nil {
				return p, err
			}
		}
		pairings, err := w.store.BaselinePairings(ctx, f.Name)
		if err != nil {
			return p, err
		}
		chain = baselineChain(pairings, cur)
	}
	base := cases.BaselineScope{Feed: f.Name, Source: f.FlyApp, Environment: f.Environment, SessionPrefix: f.SignIn.SessionPrefix}
	p.whole, p.groups = base, baselineGroups(base, chain)
	p.whole.PairedAt = chain[0].PairedAt
	for i := len(chain) - 1; i >= 0; i-- {
		p.whole.Bindings = append(p.whole.Bindings, chain[i].Binding)
	}
	return p, nil
}

// baselineLineage is the digest of the feed's app, environment and
// approved mapping, without its routes. A pairing with the same lineage
// differs only in its routes.
func baselineLineage(f config.Feed) (string, error) {
	data, err := json.Marshal(struct {
		FlyApp, Environment string
		Mapping             observe.Mapping
	}{f.FlyApp, f.Environment, f.Mapping})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// baselineChain returns the pairings that cur extends and cur itself,
// oldest first: each earlier pairing with the same lineage whose routes the
// next one kept. A changed mapping or a removed route ends the chain.
func baselineChain(pairings []cases.BaselinePairing, cur cases.BaselinePairing) []cases.BaselinePairing {
	i := slices.IndexFunc(pairings, func(p cases.BaselinePairing) bool {
		return p.Binding == cur.Binding && p.PairedAt.Equal(cur.PairedAt)
	})
	if i < 0 {
		return []cases.BaselinePairing{cur}
	}
	chain := []cases.BaselinePairing{pairings[i]}
	for j := i - 1; j >= 0; j-- {
		prev, next := pairings[j], chain[0]
		if prev.Lineage != next.Lineage || !isSubset(prev.Routes, next.Routes) {
			break
		}
		chain = append([]cases.BaselinePairing{prev}, chain...)
	}
	return chain
}

func isSubset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// baselineGroups splits a chain of pairings into groups of routes with
// their own coverage start: a route counts from the oldest pairing that
// approved it, with the history of that pairing and the later ones. The
// last group also takes the unapproved routes, from the current pairing
// on.
func baselineGroups(base cases.BaselineScope, chain []cases.BaselinePairing) []cases.BaselineScope {
	var out []cases.BaselineScope
	for i, p := range chain {
		added := []string{}
		for _, r := range p.Routes {
			if i == 0 || !slices.Contains(chain[i-1].Routes, r) {
				added = append(added, r)
			}
		}
		last := i == len(chain)-1
		if len(added) == 0 && !last {
			continue
		}
		sc := base
		sc.PairedAt, sc.Routes, sc.Unapproved = p.PairedAt, added, last
		for j := len(chain) - 1; j >= i; j-- {
			sc.Bindings = append(sc.Bindings, chain[j].Binding)
		}
		for _, q := range chain[i+1:] {
			sc.Repaired = append(sc.Repaired, q.PairedAt)
		}
		out = append(out, sc)
	}
	return out
}

// candidate is one break of one group of routes, before the cap.
type candidate struct {
	group int
	lead  inquiry.Lead
}

// breakRank orders the breaks that a window keeps when it holds more than
// it opens cases for: surges first, as the strongest sign of a crawl, then
// new operations, then breadth changes, then the caller kinds.
var breakRank = map[inquiry.HeadlineKind]int{
	inquiry.HeadlineVolumeSurge: 0, inquiry.HeadlineNewOperation: 1, inquiry.HeadlineBreadthChange: 2, inquiry.HeadlineNewCaller: 3,
	inquiry.HeadlineCallerChange: 4,
}

// headlineRank is the rank order of the engine, for the window's kind.
var headlineRank = map[inquiry.HeadlineKind]int{
	inquiry.HeadlineNewOperation: 0, inquiry.HeadlineVolumeSurge: 1, inquiry.HeadlineBreadthChange: 2, inquiry.HeadlineNewCaller: 3,
	inquiry.HeadlineCallerChange: 4,
}

// baselineWindow assesses one window, one group of routes at a time: the
// window's live observations and the observations of the seven windows
// one period apart before it, history included. It counts each group's
// rows in SQL first. A group within the cap becomes a snapshot, and each
// of its breaks a case after a check that it holds. A group over the cap
// is assessed from grouped SQL counts, and its breaks open counted cases
// whose members the store selects. A novelty break needs MinPriorWindows
// fully observed prior windows; a surge needs only its threshold, and a
// breadth change needs MinPriorWindows ordinary prior windows. Beside
// them, a feed with a sign-in operation gets the sign-in failure rule,
// which counts in SQL and never counts against the cap of breaks.
func (w *Detector) baselineWindow(ctx context.Context, f config.Feed, p baselinePairing, win inquiry.Interval,
	now time.Time) (cases.BaselineWindow, error) {
	b := w.baseline
	bw := cases.BaselineWindow{Feed: f.Name, Start: win.From, End: win.To, Period: b.period,
		JoinAfter: win.From.Add(-surgeJoinWindows * b.window), Kind: string(inquiry.HeadlineObservedCounts)}
	groups := make([]*groupWindow, len(p.groups))
	defer func() {
		for _, g := range groups {
			if g != nil && g.store != nil {
				g.store.Close()
			}
		}
	}()
	var cands []candidate
	for i, sc := range p.groups {
		g, err := w.assessGroup(ctx, f, p, sc, win, now)
		if err != nil {
			return bw, err
		}
		groups[i] = g
		if g.counted {
			bw.Counted, bw.Reason = true, cases.BaselineTooManyRows
		}
		if i == 0 {
			bw.PriorFull, bw.PriorOrdinary, bw.Partial = g.a.Full, g.a.Ordinary, g.a.Partial
		}
		for _, l := range g.a.Learning {
			bw.Learning = append(bw.Learning, cases.BaselineLearning{Operation: l.Operation, Credential: l.Credential,
				Ordinary: l.Ordinary, Successful: l.Successful})
		}
		before := len(cands)
		for _, l := range g.a.Breaks {
			// A caller change makes a novelty claim too, so it waits like
			// the other novelty kinds while too few prior windows are fully
			// observed.
			if l.Kind == inquiry.HeadlineCallerChange && g.a.Full < inquiry.MinPriorWindows {
				continue
			}
			// A counted window opens only surge, new-operation and breadth
			// cases: a caller claim needs the checked comparison of a
			// snapshot.
			if g.counted && l.Kind != inquiry.HeadlineVolumeSurge && l.Kind != inquiry.HeadlineNewOperation &&
				l.Kind != inquiry.HeadlineBreadthChange {
				continue
			}
			cands = append(cands, candidate{group: i, lead: l})
		}
		// As in a local case led by the window, an unknown breadth shows
		// only when no break of its group of routes opens a case.
		if m := g.a.MissingRefs; bw.UnknownBreadth == nil && len(cands) == before && len(m) > 0 {
			bw.UnknownBreadth = &cases.BaselineUnknownBreadth{WindowStart: win.From, WindowEnd: win.To,
				Operation: m[0].Lead.Operation, Credential: m[0].Lead.Credential, NoCredential: m[0].Lead.NoCredential,
				WithoutRefs: m[0].Completions}
		}
	}
	bw.Learning = bw.Learning[:min(len(bw.Learning), maxLearningListed)]
	for _, c := range cands {
		if bw.Kind == string(inquiry.HeadlineObservedCounts) || headlineRank[c.lead.Kind] < headlineRank[inquiry.HeadlineKind(bw.Kind)] {
			bw.Kind = string(c.lead.Kind)
		}
	}
	slices.SortStableFunc(cands, func(x, y candidate) int { return cmp.Compare(breakRank[x.lead.Kind], breakRank[y.lead.Kind]) })
	if len(cands) > maxBreaksPerWindow {
		bw.Dropped = len(cands) - maxBreaksPerWindow
		w.log.Warn("baseline window holds more breaks than one window opens cases for", "feed", f.Name,
			"window_start", win.From, "breaks", len(cands), "dropped", bw.Dropped)
		cands = cands[:maxBreaksPerWindow]
	}
	failed := false
	for _, c := range cands {
		g := groups[c.group]
		if g.counted {
			br, err := countedBreak(f, p.groups[c.group], win, b, c.lead, g)
			if err != nil {
				return bw, err
			}
			bw.Breaks = append(bw.Breaks, br)
			continue
		}
		lq := g.question
		lq.Lead = &c.lead
		cs, err := g.store.Investigate(ctx, g.snapshot, lq)
		if err != nil {
			return bw, err
		}
		if err := verifyBaselineCase(ctx, g.store, cs); err != nil {
			w.log.Error("baseline case failed its check, so it opens no case", "feed", f.Name, "window_start", win.From,
				"kind", c.lead.Kind, "err", err)
			failed = true
			continue
		}
		br, err := baselineBreak(ctx, g.store, cs, c.lead, g.obs, g.ids)
		if err != nil {
			return bw, err
		}
		bw.Breaks = append(bw.Breaks, br)
	}
	br, err := w.signInBreak(ctx, f, p, win, now)
	if err != nil {
		return bw, err
	}
	if br != nil {
		bw.Breaks = append(bw.Breaks, *br)
		if bw.Kind == string(inquiry.HeadlineObservedCounts) {
			bw.Kind = signInKind
		}
	}
	switch {
	case failed:
		bw.Reason = cases.BaselineVerifyFailed
	case bw.Reason == "" && bw.Dropped > 0:
		bw.Reason = cases.BaselineTooManyBreaks
	}
	return bw, nil
}

// groupWindow is one group of routes in one window: its assessment and
// what its breaks need. A snapshot group keeps its temporary store open
// until the window is recorded; a counted group keeps its counts.
type groupWindow struct {
	a        inquiry.Assessment
	counted  bool
	rows     int
	windows  [inquiry.PriorDays + 1]inquiry.CountedWindow
	store    *inquiry.Store
	snapshot int64
	question inquiry.Question
	obs      []observe.Observation
	ids      []int64
}

// assessGroup assesses one group of routes in the window.
func (w *Detector) assessGroup(ctx context.Context, f config.Feed, p baselinePairing, sc cases.BaselineScope,
	win inquiry.Interval, now time.Time) (*groupWindow, error) {
	b := w.baseline
	g := &groupWindow{}
	for k := 0; k <= inquiry.PriorDays; k++ {
		pw := win.Prior(k, b.period)
		n, err := w.store.BaselineCount(ctx, sc, pw.From, pw.To, k == 0)
		if err != nil {
			return nil, err
		}
		g.rows += n
	}
	if g.rows == 0 {
		return g, nil
	}
	cov, err := w.store.BaselineCoverage(ctx, sc, win.Prior(inquiry.PriorDays, b.period).From, win.To)
	if err != nil {
		return nil, err
	}
	fc := feedCoverage(cov, staleSince(p.pairedAt, p.status, now), now, w.baseline.window)
	if g.rows > b.maxRows {
		return g, w.countGroup(ctx, g, sc, win, fc)
	}
	exceptions := map[string]bool{}
	for k := 0; k <= inquiry.PriorDays; k++ {
		pw := win.Prior(k, b.period)
		// A case window holds live observations only, so history never
		// opens a case.
		rows, err := w.store.BaselineObservations(ctx, sc, pw.From, pw.To, k == 0, b.maxRows-len(g.obs)+1)
		if err != nil {
			return nil, err
		}
		// Lines that arrive between the count and the read still never
		// pass the cap: the group is then counted in SQL instead.
		if len(g.obs)+len(rows) > b.maxRows {
			g.obs, g.ids = nil, nil
			return g, w.countGroup(ctx, g, sc, win, fc)
		}
		for _, o := range rows {
			g.obs = append(g.obs, o.Observation)
			g.ids = append(g.ids, o.ID)
			if o.InBaselineCase && k > 0 {
				exceptions[o.Key()] = true
			}
		}
	}
	if len(g.obs) == 0 {
		return g, nil
	}
	info := inquiry.ImportInfo{
		OwnerConfirmedUnique: f.Mapping.RequestIDsUnique,
		Lines:                len(g.obs), Completions: len(g.obs), Accepted: len(g.obs),
		PossibleOverlaps: possibleOverlaps(g.obs, f.Mapping.RequestIDsUnique),
		Feed:             fc,
		Exceptions:       exceptions,
	}
	if g.store, err = inquiry.OpenTemp(ctx, "", w.clock); err != nil {
		return nil, err
	}
	if g.snapshot, err = g.store.Import(ctx, g.obs, info); err != nil {
		return nil, err
	}
	g.question = inquiry.Question{Window: win, Period: b.period, Surge: b.surge, Breadth: b.breadth, Service: f.FlyApp,
		Environment: f.Environment}
	if g.a, err = g.store.Assess(ctx, g.snapshot, g.question); err != nil {
		return nil, err
	}
	return g, nil
}

// countGroup assesses a group that holds too many rows to copy from
// grouped SQL counts, with the rules that a snapshot uses.
func (w *Detector) countGroup(ctx context.Context, g *groupWindow, sc cases.BaselineScope, win inquiry.Interval,
	fc *inquiry.FeedCoverage) error {
	g.counted = true
	for k := 0; k <= inquiry.PriorDays; k++ {
		pw := win.Prior(k, w.baseline.period)
		counts, n, err := w.store.BaselineGroupCounts(ctx, sc, pw.From, pw.To, k == 0)
		if err != nil {
			return err
		}
		cw := inquiry.CountedWindow{Observed: n > 0, Partial: n > 0 && fc.Partial(pw)}
		for _, c := range counts {
			if k == 0 {
				// Only a prior window can hold an earlier case's completion.
				c.Exceptions = 0
			}
			cw.Counts = append(cw.Counts, inquiry.Count{Operation: c.Operation, Credential: c.Credential,
				Successful: c.Successful, Exceptions: c.Exceptions, WithoutRefs: c.WithoutRefs,
				Records: c.Records})
		}
		g.windows[k] = cw
	}
	g.a = inquiry.AssessCounts(g.windows, w.baseline.surge, w.baseline.breadth)
	return nil
}

// baselineBreak turns a checked case into the break that the store
// records: its signal, its key, its members and the case itself.
func baselineBreak(ctx context.Context, store *inquiry.Store, c *inquiry.Case, l inquiry.Lead, obs []observe.Observation,
	ids []int64) (cases.BaselineBreak, error) {
	br := newBreak(c.Scope.Service, c.Scope.Environment, l)
	seqs, err := store.SubsetMembers(ctx, c, c.Headline.Subset)
	if err != nil {
		return br, err
	}
	for _, seq := range seqs {
		o := obs[seq]
		br.Members = append(br.Members, ids[seq])
		if br.First.IsZero() || o.Time.Before(br.First) {
			br.First = o.Time
		}
		if o.Time.After(br.Last) {
			br.Last = o.Time
		}
	}
	if br.CaseJSON, err = c.JSON(); err != nil {
		return br, err
	}
	if br.CaseText, err = c.Text(); err != nil {
		return br, err
	}
	br.Observed, br.Expected = signalCounts(c)
	return br, nil
}

// signalCounts reads the counts of a break's job from its checked case: the
// headline subset's successful completions in the case window, and the
// median successful count of its ordinary prior windows. A surge has that
// median once its baseline stops learning, and a breadth change always has
// it, so its job expects the requests of an ordinary window, never its
// distinct records. Otherwise expected is 0.
func signalCounts(c *inquiry.Case) (observed, expected int) {
	for _, f := range c.Facts {
		if f.Subset != c.Headline.Subset || f.Value == nil {
			continue
		}
		switch {
		case f.Metric == inquiry.MetricSuccessful && f.Window.From.Equal(c.Window.From) && f.Window.To.Equal(c.Window.To):
			observed = int(*f.Value)
		case f.Metric == inquiry.MetricPriorMedian:
			expected = int(*f.Value)
		}
	}
	return observed, expected
}

// newBreak is the key of a lead's break: its signal, severity and subset.
// A new operation is one break, whichever credentials use it. A surge and
// a breadth change are events: each joins only a recent open case.
func newBreak(service, environment string, l inquiry.Lead) cases.BaselineBreak {
	signal := baselineSignals[l.Kind]
	br := cases.BaselineBreak{
		Signal: signal, Severity: signal.Severity(), Kind: string(l.Kind), Service: service, Environment: environment,
		Operation: l.Operation, CredentialRef: l.Credential, NoCredential: l.NoCredential,
		Event: l.Kind == inquiry.HeadlineVolumeSurge || l.Kind == inquiry.HeadlineBreadthChange,
	}
	if l.Kind == inquiry.HeadlineNewOperation {
		br.CredentialRef = ""
	}
	return br
}

// possibleOverlaps counts request IDs that appear on more than one line,
// when the owner did not confirm that they are unique.
func possibleOverlaps(obs []observe.Observation, confirmed bool) int {
	if confirmed {
		return 0
	}
	n, seen := 0, map[string]bool{}
	for _, o := range obs {
		if o.RequestID == "" {
			continue
		}
		if seen[o.RequestID] {
			n++
		}
		seen[o.RequestID] = true
	}
	return n
}

// staleSince is when the feed last showed that its subscription holds,
// when that is too long ago: the time since then counts as a gap. It is
// zero while the subscription check is fresh or the pairing has not
// started.
func staleSince(pairedAt time.Time, st cases.FeedStatus, now time.Time) time.Time {
	if pairedAt.IsZero() {
		return time.Time{}
	}
	last := st.LastCheckAt
	if last.IsZero() {
		last = pairedAt
	}
	if now.Sub(last) <= feed.StaleAfter {
		return time.Time{}
	}
	return last
}

// feedCoverage turns what the store knows about a feed into the engine's
// coverage: the span from the first covered time to now, with a gap for
// each feed gap, for a stale subscription check, for each hole in the
// history, and for each time that neither the history nor the live feed
// covers. Two history imports that are at most window apart leave no gap,
// as two lines of one import do not. Inside an import, a span ends only at a
// longer hole or at a completion of another pairing, so that gap stays.
func feedCoverage(cov cases.BaselineCoverage, stale, now time.Time, window time.Duration) *inquiry.FeedCoverage {
	segments := slices.Clone(cov.History)
	if !cov.FirstLive.IsZero() {
		segments = append(segments, cases.Span{From: cov.FirstLive, To: now})
	}
	slices.SortFunc(segments, func(a, b cases.Span) int { return a.From.Compare(b.From) })
	// Without a segment that starts before now, the feed covered nothing
	// yet: every window is then partly observed.
	if len(segments) == 0 || !segments[0].From.Before(now) {
		return &inquiry.FeedCoverage{Span: inquiry.Interval{From: now.Add(-time.Nanosecond), To: now}}
	}
	fc := &inquiry.FeedCoverage{Span: inquiry.Interval{From: segments[0].From, To: now}}
	addGap := func(from, to time.Time) {
		if from.Before(to) {
			fc.Gaps = append(fc.Gaps, inquiry.Interval{From: from, To: to})
		}
	}
	reach, closed := segments[0].To, segments[0].Closes
	for _, s := range segments[1:] {
		if !closed || !s.Opens || s.From.Sub(reach) > window {
			addGap(reach, s.From)
		}
		if s.To.After(reach) {
			reach, closed = s.To, s.Closes
		}
	}
	addGap(reach, now)
	for _, g := range cov.Gaps {
		end := g.End
		if g.Open() {
			end = now
		}
		addGap(g.Start, end)
	}
	if !stale.IsZero() {
		addGap(stale, now)
	}
	slices.SortFunc(fc.Gaps, func(a, b inquiry.Interval) int { return cmp.Or(a.From.Compare(b.From), a.To.Compare(b.To)) })
	return fc
}
