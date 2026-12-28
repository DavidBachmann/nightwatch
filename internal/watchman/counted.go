package watchman

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
)

// countedCase is the case of a break that Watchman counted in SQL because
// its window held more rows than one evaluation may copy. It holds the
// counts that the break comes from. No Verify stands behind it.
type countedCase struct {
	Counted       bool             `json:"counted"`
	Reason        string           `json:"reason"`
	Rows          int              `json:"rows"`
	MaxRows       int              `json:"max_rows"`
	Kind          string           `json:"kind"`
	Operation     string           `json:"operation"`
	Credential    string           `json:"credential_ref,omitempty"`
	NoCredential  bool             `json:"no_credential,omitempty"`
	PeriodSeconds int64            `json:"period_seconds"`
	Windows       []countedWindow  `json:"windows"`
	Surge         *countedSurgeRow `json:"surge,omitempty"`
}

// countedWindow is the lead's count in one window. k is 0 for the case
// window and the number of periods back for a prior window.
type countedWindow struct {
	K          int       `json:"k"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Observed   bool      `json:"observed"`
	Partial    bool      `json:"partly_observed"`
	Successful int64     `json:"successful"`
	Exceptions int64     `json:"exceptions"`
}

// countedSurgeRow is what the surge rule saw for the lead. Median is null
// while the baseline is still learning.
type countedSurgeRow struct {
	Ordinary  int64  `json:"prior_windows_ordinary"`
	Median    *int64 `json:"prior_median_successful"`
	Threshold int64  `json:"surge_threshold"`
	Factor    int64  `json:"surge_factor"`
	Floor     int64  `json:"surge_floor"`
}

// countedBreak is the break of a lead in a group of routes that Watchman
// counted in SQL: the store selects its members, and its case holds the
// counts.
func countedBreak(f config.Feed, sc cases.BaselineScope, win inquiry.Interval, b baselineSettings, l inquiry.Lead,
	g *groupWindow) (cases.BaselineBreak, error) {
	br := newBreak(f.FlyApp, f.Environment, l)
	br.Counted = true
	br.Select = &cases.BaselineSelect{Scope: sc, From: win.From, To: win.To, Operation: l.Operation,
		Credential: br.CredentialRef, NoCredential: l.NoCredential}
	c := countedCase{Counted: true, Reason: cases.BaselineTooManyRows, Rows: g.rows, MaxRows: b.maxRows, Kind: string(l.Kind),
		Operation: l.Operation, Credential: br.CredentialRef, NoCredential: l.NoCredential,
		PeriodSeconds: int64(b.period / time.Second)}
	for k, w := range g.windows {
		pw := win.Prior(k, b.period)
		cw := countedWindow{K: k, From: pw.From, To: pw.To, Observed: w.Observed, Partial: w.Partial}
		for _, n := range w.Counts {
			if n.Operation == l.Operation && (br.CredentialRef == "" || n.Credential == br.CredentialRef) &&
				(!l.NoCredential || n.Credential == "") {
				cw.Successful += n.Successful
				cw.Exceptions += n.Exceptions
			}
		}
		c.Windows = append(c.Windows, cw)
	}
	br.Observed = int(c.Windows[0].Successful)
	if l.Kind == inquiry.HeadlineVolumeSurge {
		ordinary, median, threshold, learning := inquiry.CountedSurge(g.windows, b.surge, l)
		c.Surge = &countedSurgeRow{Ordinary: ordinary, Threshold: threshold, Factor: b.surge.Factor, Floor: b.surge.Floor}
		if !learning {
			c.Surge.Median = &median
			br.Expected = int(median)
		}
	}
	var err error
	if br.CaseJSON, err = json.Marshal(c); err != nil {
		return br, err
	}
	br.CaseText = c.text()
	return br, nil
}

// text is the counted case in words: why it holds counts, the break, the
// count of each window and how the surge rule saw them.
func (c countedCase) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Watchman counted this window in SQL: it and its seven prior windows hold %d rows, more than "+
		"baseline.max_rows (%d). No checked case stands behind these counts, and no caller check ran.\n\n", c.Rows, c.MaxRows)
	who := ""
	switch {
	case c.Credential != "":
		who = " from credential " + c.Credential
	case c.NoCredential:
		who = " without a credential"
	}
	now := c.Windows[0].Successful
	switch inquiry.HeadlineKind(c.Kind) {
	case inquiry.HeadlineNewOperation:
		fmt.Fprintf(&b, "%d successful requests for %s, which no observed prior window shows.\n", now, c.Operation)
	case inquiry.HeadlineVolumeSurge:
		fmt.Fprintf(&b, "%d successful requests for %s%s, at or above the surge threshold of %d.\n", now, c.Operation, who,
			c.Surge.Threshold)
	default:
		fmt.Fprintf(&b, "%d successful requests for %s%s, which the observed prior windows do not show on this operation.\n",
			now, c.Operation, who)
	}
	b.WriteString("\n")
	for _, w := range c.Windows {
		label := "window"
		if w.K > 0 {
			label = fmt.Sprintf("%d back", w.K)
		}
		switch {
		case !w.Observed:
			fmt.Fprintf(&b, "  %s  %-7s  not observed\n", w.From.UTC().Format("2006-01-02 15:04"), label)
			continue
		case w.Partial:
			fmt.Fprintf(&b, "  %s  %-7s  %d, partly observed", w.From.UTC().Format("2006-01-02 15:04"), label, w.Successful)
		default:
			fmt.Fprintf(&b, "  %s  %-7s  %d", w.From.UTC().Format("2006-01-02 15:04"), label, w.Successful)
		}
		if w.Exceptions > 0 {
			fmt.Fprintf(&b, ", %d exception", w.Exceptions)
		}
		b.WriteString("\n")
	}
	if s := c.Surge; s != nil {
		if s.Median != nil {
			fmt.Fprintf(&b, "\n%d prior windows are ordinary, and their median is %d. The surge threshold is %d times the median "+
				"and at least %d, so it is %d.\n", s.Ordinary, *s.Median, s.Factor, s.Floor, s.Threshold)
		} else {
			fmt.Fprintf(&b, "\nOnly %d prior windows are ordinary, so the baseline is still learning, and the surge threshold is "+
				"the floor alone, %d.\n", s.Ordinary, s.Threshold)
		}
	}
	return b.String()
}
