package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
)

// signInKind is the kind that the findings of a sign-in failure case
// record.
const signInKind = "sign_in_failures"

// signInCase is the case of a sign-in failure break: the sign-in counts of
// the window and its seven prior windows, which the detector took in SQL, and
// how the surge rule of the baseline section saw the failed sign-ins of
// the ordinary prior windows. Windows[0] is the case window. No Verify
// stands behind it.
type signInCase struct {
	Kind          string               `json:"kind"`
	Operation     string               `json:"operation"`
	PeriodSeconds int64                `json:"period_seconds"`
	Windows       []signInWindowCounts `json:"windows"`
	Ordinary      int64                `json:"prior_windows_ordinary"`
	Median        int64                `json:"prior_median_failed"`
	Threshold     int64                `json:"threshold"`
	Factor        int64                `json:"surge_factor"`
	Floor         int64                `json:"surge_floor"`
	// learning says that fewer than MinPriorWindows prior windows are
	// ordinary, so the rule opens no case.
	learning bool
}

// signInWindowCounts holds the sign-in counts of one window. K is 0 for
// the case window and the number of periods back for a prior window. A
// prior window is ordinary when the feed observed all of it and no sign-in
// failure case holds its attempts. The case window is never ordinary.
// Failed counts the attempts with outcome denied, and Successful those
// with a 2xx status.
type signInWindowCounts struct {
	K          int       `json:"k"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Observed   bool      `json:"observed"`
	Partial    bool      `json:"partly_observed"`
	Ordinary   bool      `json:"ordinary"`
	Attempts   int64     `json:"attempts"`
	Failed     int64     `json:"failed"`
	Successful int64     `json:"successful_sign_ins"`
	InCase     int64     `json:"in_earlier_case"`
}

// signInCounts counts the sign-in operation in win and in the same window
// of each earlier period, in SQL, with the scope and the coverage of the
// baseline, and applies the surge rule to the failed sign-ins of the
// ordinary prior windows. The part of an open window that lies ahead of
// now does not make it partly observed. It returns the scope too, so a
// break can select its members.
func (w *Detector) signInCounts(ctx context.Context, p baselinePairing, operation string, win inquiry.Interval,
	now time.Time) (signInCase, cases.BaselineScope, error) {
	b := w.baseline
	c := signInCase{Kind: signInKind, Operation: operation, PeriodSeconds: int64(b.period / time.Second), Factor: b.surge.Factor,
		Floor: b.surge.Floor}
	sc := operationScope(p, operation)
	cov, err := w.store.BaselineCoverage(ctx, sc, win.Prior(inquiry.PriorDays, b.period).From, win.To)
	if err != nil {
		return c, sc, err
	}
	fc := feedCoverage(cov, staleSince(p.pairedAt, p.status, now), now, w.baseline.window)
	var ordinary []int64
	for k := 0; k <= inquiry.PriorDays; k++ {
		pw := win.Prior(k, b.period)
		n, err := w.store.SignInCounts(ctx, sc, operation, pw.From, pw.To, k == 0)
		if err != nil {
			return c, sc, err
		}
		seen := pw
		if seen.To.After(now) {
			seen.To = now
		}
		sw := signInWindowCounts{K: k, From: pw.From, To: pw.To, Observed: n.Observations > 0, Attempts: n.Attempts,
			Failed: n.Failed, Successful: n.Successful}
		sw.Partial = sw.Observed && fc.Partial(seen)
		if k > 0 {
			sw.InCase = n.InCase
			sw.Ordinary = sw.Observed && !sw.Partial && n.InCase == 0
		}
		if sw.Ordinary {
			ordinary = append(ordinary, sw.Failed)
		}
		c.Windows = append(c.Windows, sw)
	}
	c.Ordinary = int64(len(ordinary))
	c.Median, c.Threshold, c.learning = inquiry.SurgeThreshold(b.surge, ordinary)
	return c, sc, nil
}

// signInBreak is the sign-in failure break of the feed's window, or nil.
// The window breaks when its failed sign-ins reach the threshold of the
// surge rule. While fewer than MinPriorWindows prior windows are ordinary,
// the rule is learning and opens no case, so a burst in a feed's first
// minutes opens none. The break names no credential, and the store selects
// its members: every attempt of the window.
func (w *Detector) signInBreak(ctx context.Context, f config.Feed, p baselinePairing, win inquiry.Interval,
	now time.Time) (*cases.BaselineBreak, error) {
	op := f.SignIn.Operation
	if op == "" {
		return nil, nil
	}
	c, sc, err := w.signInCounts(ctx, p, op, win, now)
	if err != nil {
		return nil, err
	}
	cur := c.Windows[0]
	if c.learning || cur.Failed < c.Threshold {
		return nil, nil
	}
	signal := detect.BaselineSignInFailures
	br := &cases.BaselineBreak{Signal: signal, Severity: signal.Severity(), Kind: signInKind, Service: f.FlyApp,
		Environment: f.Environment, Operation: op, NoCredential: true, Event: true,
		Select:   &cases.BaselineSelect{Scope: sc, From: win.From, To: win.To, Operation: op},
		Observed: int(cur.Failed), Expected: int(c.Median),
		SignIns: &cases.SignInCount{Attempts: cur.Attempts, Failed: cur.Failed, Successful: cur.Successful}}
	if br.CaseJSON, err = json.Marshal(c); err != nil {
		return nil, err
	}
	br.CaseText = c.text()
	return br, nil
}

// text is the sign-in case in words: the counts of each window and how the
// surge rule saw them.
func (c signInCase) text() string {
	var b strings.Builder
	cur := c.Windows[0]
	fmt.Fprintf(&b, "The detector counted the sign-ins on %s in SQL. No checked case stands behind these counts.\n\n", c.Operation)
	fmt.Fprintf(&b, "%s of %s sign-in attempts failed in the window, at or above the threshold of %s. %s\n\n", cases.Thousands(cur.Failed),
		cases.Thousands(cur.Attempts), cases.Thousands(c.Threshold), signInsSucceeded(cur.Successful))
	for _, w := range c.Windows {
		at, label := w.From.UTC().Format("2006-01-02 15:04"), windowLabel(w.K)
		if !w.Observed {
			fmt.Fprintf(&b, "  %s  %-7s  not observed\n", at, label)
			continue
		}
		fmt.Fprintf(&b, "  %s  %-7s  %s attempts, %s failed, %s successful", at, label, cases.Thousands(w.Attempts),
			cases.Thousands(w.Failed), cases.Thousands(w.Successful))
		if w.Partial {
			b.WriteString(", partly observed")
		}
		if w.InCase > 0 {
			fmt.Fprintf(&b, ", %s in an earlier case", cases.Thousands(w.InCase))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\n%d prior windows are ordinary, and their median is %s. The threshold is %d times the median and at "+
		"least %s, so it is %s.\n", c.Ordinary, countOf(int(c.Median), "failed sign-in"), c.Factor, cases.Thousands(c.Floor),
		cases.Thousands(c.Threshold))
	return b.String()
}

// sessionPrefix is the session prefix of the paired feed with the name, or
// "" when the feed has none.
func (w *Detector) sessionPrefix(feed string) string {
	for _, f := range w.feeds {
		if f.Name == feed {
			return f.SignIn.SessionPrefix
		}
	}
	return ""
}

// signInsSucceeded says how many sign-ins succeeded.
func signInsSucceeded(n int64) string {
	switch n {
	case 0:
		return "No sign-in succeeded."
	case 1:
		return "1 sign-in succeeded."
	}
	return cases.Thousands(n) + " sign-ins succeeded."
}

// signInSuccesses returns the successful sign-ins that the detector counted in
// the window from..to of a sign-in failure case, from the case's finding
// of that window. It reports false when no finding holds the count, or when
// the feed observed only part of the window, because the logs may then
// miss sign-ins.
func signInSuccesses(findings []cases.BaselineFinding, from, to time.Time) (int, bool) {
	for _, f := range findings {
		if f.Kind != signInKind || !f.WindowStart.Equal(from) || !f.WindowEnd.Equal(to) {
			continue
		}
		var c signInCase
		if json.Unmarshal(f.CaseJSON, &c) != nil || len(c.Windows) == 0 {
			return 0, false
		}
		w := c.Windows[0]
		if w.K != 0 || !w.Observed || w.Partial || f.Partial || w.Successful < 0 {
			return 0, false
		}
		return int(w.Successful), true
	}
	return 0, false
}

// signInLiveWindow is the live window of a sign-in failure case: the
// sign-in counts of win and of the same window in each earlier period.
// Its bars hold the failed sign-ins, and its baseline the usual failed
// count and the threshold.
func (w *Detector) signInLiveWindow(ctx context.Context, p baselinePairing, operation string, win inquiry.Interval,
	now time.Time) (*LiveWindow, error) {
	c, _, err := w.signInCounts(ctx, p, operation, win, now)
	if err != nil {
		return nil, err
	}
	lw := &LiveWindow{Start: win.From, End: win.To, SignIn: true, Bars: make([]LiveBar, inquiry.PriorDays+1)}
	for _, sw := range c.Windows {
		lw.Bars[inquiry.PriorDays-sw.K] = LiveBar{Start: sw.From, End: sw.To, PeriodsBack: sw.K, Observed: sw.Observed,
			Partial: sw.Partial, Ordinary: sw.Ordinary, Requests: sw.Attempts, Successful: sw.Successful, Failed: sw.Failed,
			Label: w.barLabel(sw.From)}
	}
	cur := c.Windows[0]
	lw.Requests, lw.Successful, lw.Failed = cur.Attempts, cur.Successful, cur.Failed
	lw.SuccessText = "No sign-in attempts yet."
	if cur.Attempts > 0 {
		lw.SuccessText = fmt.Sprintf("%s of %s sign-in attempts succeeded.", cases.Thousands(cur.Successful), cases.Thousands(cur.Attempts))
	}
	base := &LiveBaseline{State: LiveBaselineReady, Ordinary: c.Ordinary, Needed: inquiry.MinPriorWindows,
		Priors: inquiry.PriorDays, Threshold: c.Threshold}
	if c.learning {
		base.State, base.UsualText = LiveBaselineLearning, "The usual count is not known yet."
		base.Text = fmt.Sprintf("Baseline learning: %d of the %d ordinary earlier windows it needs before failed sign-ins "+
			"open a case.", c.Ordinary, inquiry.MinPriorWindows)
	} else {
		median := c.Median
		base.Usual = &median
		base.UsualText = fmt.Sprintf("Usually %s in this window.", countOf(int(median), "failed sign-in"))
		base.Text = fmt.Sprintf("Baseline ready: %d of %d earlier windows are ordinary. A case needs %s failed sign-ins.",
			c.Ordinary, inquiry.PriorDays, cases.Thousands(c.Threshold))
	}
	lw.Baseline = base
	return lw, nil
}
