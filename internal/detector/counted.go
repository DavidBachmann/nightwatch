package detector

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
)

// countedCase is the case of a break that the detector counted in SQL because
// its window held more rows than one evaluation may copy. It holds the
// counts that the break comes from. No Verify stands behind it.
type countedCase struct {
	Counted       bool                 `json:"counted"`
	Reason        string               `json:"reason"`
	Rows          int                  `json:"rows"`
	MaxRows       int                  `json:"max_rows"`
	Kind          string               `json:"kind"`
	Operation     string               `json:"operation"`
	Credential    string               `json:"credential_ref,omitempty"`
	NoCredential  bool                 `json:"no_credential,omitempty"`
	PeriodSeconds int64                `json:"period_seconds"`
	Windows       []countedWindow      `json:"windows"`
	Surge         *countedSurgeRow     `json:"surge,omitempty"`
	Breadth       []*countedBreadthRow `json:"breadth,omitempty"`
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

// countedBreadthRow is what the breadth rule saw for one pair: the lead of
// a breadth change, or each pair whose comparison a surge case keeps.
// Median and threshold are null when the comparison lacks record refs; a
// breadth change always has them.
type countedBreadthRow struct {
	Credential   string           `json:"credential_ref,omitempty"`
	NoCredential bool             `json:"no_credential,omitempty"`
	Windows      []countedRecords `json:"windows"`
	Ordinary     int64            `json:"prior_windows_ordinary"`
	WithoutRefs  int64            `json:"without_record_refs"`
	Median       *int64           `json:"prior_median_distinct_records"`
	Threshold    *int64           `json:"breadth_threshold"`
	Factor       int64            `json:"breadth_factor"`
	Floor        int64            `json:"breadth_floor"`
}

// countedRecords is the pair's distinct records in one window: null when
// some completion carries no record refs.
type countedRecords struct {
	K           int    `json:"k"`
	Observed    bool   `json:"observed"`
	Exceptions  int64  `json:"exceptions"`
	WithoutRefs int64  `json:"without_record_refs"`
	Records     *int64 `json:"distinct_records"`
}

// countedBreak is the break of a lead in a group of routes that the detector
// counted in SQL: the store selects its members, and its case holds the
// counts. A surge case also holds every breadth comparison that its surge
// covers, so no second case opens for them.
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
	switch l.Kind {
	case inquiry.HeadlineVolumeSurge:
		ordinary, median, threshold, learning := inquiry.CountedSurge(g.windows, b.surge, l)
		c.Surge = &countedSurgeRow{Ordinary: ordinary, Threshold: threshold, Factor: b.surge.Factor, Floor: b.surge.Floor}
		if !learning {
			c.Surge.Median = &median
			br.Expected = int(median)
		}
		for _, bl := range g.a.SurgeBreadth[l] {
			c.Breadth = append(c.Breadth, countedBreadth(g.windows, b.breadth, bl))
		}
	case inquiry.HeadlineBreadthChange:
		row := countedBreadth(g.windows, b.breadth, l)
		if row.Threshold == nil || row.Windows[0].Records == nil {
			return br, fmt.Errorf("the counts of a breadth change on %s lack its threshold", l.Operation)
		}
		c.Breadth = []*countedBreadthRow{row}
		// The job expects the requests of an ordinary window, as for a
		// checked breadth case, never its distinct records.
		if _, median, _, learning := inquiry.CountedSurge(g.windows, b.surge, l); !learning {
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

// countedBreadth is what the breadth rule saw for the pair of breadth lead
// l in counted windows. A breadth lead is one pair of the counts, so its
// distinct records are never a sum over pairs.
func countedBreadth(windows [inquiry.PriorDays + 1]inquiry.CountedWindow, rule inquiry.BreadthRule, l inquiry.Lead) *countedBreadthRow {
	row := &countedBreadthRow{Credential: l.Credential, NoCredential: l.NoCredential, Factor: rule.Factor, Floor: rule.Floor}
	for k, w := range windows {
		cr := countedRecords{K: k, Observed: w.Observed}
		var records int64
		for _, n := range w.Counts {
			if n.Operation == l.Operation && n.Credential == l.Credential {
				cr.Exceptions, cr.WithoutRefs, records = n.Exceptions, n.WithoutRefs, n.Records
			}
		}
		if w.Observed && cr.WithoutRefs == 0 {
			cr.Records = &records
		}
		row.Windows = append(row.Windows, cr)
	}
	_, ordinary, noRefs, median, threshold, cov := inquiry.CountedBreadth(windows, rule, l)
	row.Ordinary, row.WithoutRefs = ordinary, noRefs
	if cov == inquiry.CoverageComplete {
		row.Median, row.Threshold = &median, &threshold
	}
	return row
}

// text is the counted case in words: why it holds counts, the break, the
// count of each window and how the surge and breadth rules saw them.
func (c countedCase) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "The detector counted this window in SQL: it and its seven prior windows hold %s rows, more than "+
		"baseline.max_rows (%s). No checked case stands behind these counts, and no caller check ran.\n\n", thousands(c.Rows), thousands(c.MaxRows))
	who := ""
	switch {
	case c.Credential != "":
		who = " from credential " + c.Credential
	case c.NoCredential:
		who = " without a credential"
	}
	now := cases.Thousands(c.Windows[0].Successful)
	switch inquiry.HeadlineKind(c.Kind) {
	case inquiry.HeadlineNewOperation:
		fmt.Fprintf(&b, "%s successful requests for %s, which no observed prior window shows.\n", now, c.Operation)
	case inquiry.HeadlineVolumeSurge:
		fmt.Fprintf(&b, "%s successful requests for %s%s, at or above the surge threshold of %s.\n", now, c.Operation, who,
			cases.Thousands(c.Surge.Threshold))
	case inquiry.HeadlineBreadthChange:
		fmt.Fprintf(&b, "%s successful requests for %s%s read %s distinct records, at or above the breadth threshold of %s.\n",
			now, c.Operation, who, cases.Thousands(*c.Breadth[0].Windows[0].Records), cases.Thousands(*c.Breadth[0].Threshold))
	default:
		fmt.Fprintf(&b, "%s successful requests for %s%s, which the observed prior windows do not show on this operation.\n",
			now, c.Operation, who)
	}
	b.WriteString("\n")
	for _, w := range c.Windows {
		label := windowLabel(w.K)
		switch {
		case !w.Observed:
			fmt.Fprintf(&b, "  %s  %-7s  not observed\n", w.From.UTC().Format("2006-01-02 15:04"), label)
			continue
		case w.Partial:
			fmt.Fprintf(&b, "  %s  %-7s  %s, partly observed", w.From.UTC().Format("2006-01-02 15:04"), label, cases.Thousands(w.Successful))
		default:
			fmt.Fprintf(&b, "  %s  %-7s  %s", w.From.UTC().Format("2006-01-02 15:04"), label, cases.Thousands(w.Successful))
		}
		if w.Exceptions > 0 {
			fmt.Fprintf(&b, ", %s exception", cases.Thousands(w.Exceptions))
		}
		b.WriteString("\n")
	}
	if s := c.Surge; s != nil {
		if s.Median != nil {
			fmt.Fprintf(&b, "\n%d prior windows are ordinary, and their median is %s. The surge threshold is %d times the median "+
				"and at least %s, so it is %s.\n", s.Ordinary, cases.Thousands(*s.Median), s.Factor, cases.Thousands(s.Floor),
				cases.Thousands(s.Threshold))
		} else {
			fmt.Fprintf(&b, "\nOnly %d prior windows are ordinary, so the baseline is still learning, and the surge threshold is "+
				"the floor alone, %s.\n", s.Ordinary, cases.Thousands(s.Threshold))
		}
	}
	for _, r := range c.Breadth {
		c.breadthText(&b, r)
	}
	return b.String()
}

// breadthText credits the breadth comparison of one pair to the breadth
// rule: the pair's distinct records in each window, and the threshold, or
// how many completions lack record refs.
func (c countedCase) breadthText(b *strings.Builder, r *countedBreadthRow) {
	who := c.Operation
	switch {
	case r.Credential != "":
		who = "credential " + r.Credential + " on " + c.Operation
	case r.NoCredential:
		who = "the completions on " + c.Operation + " that name no credential"
	}
	fmt.Fprintf(b, "\nThe breadth rule compares the distinct records that %s read:\n", who)
	for i, w := range r.Windows {
		at := c.Windows[i].From.UTC().Format("2006-01-02 15:04")
		switch {
		case !w.Observed:
			fmt.Fprintf(b, "  %s  %-7s  not observed\n", at, windowLabel(w.K))
			continue
		case w.Records == nil:
			fmt.Fprintf(b, "  %s  %-7s  unknown: %s without record refs", at, windowLabel(w.K), cases.Thousands(w.WithoutRefs))
		default:
			fmt.Fprintf(b, "  %s  %-7s  %s distinct records", at, windowLabel(w.K), cases.Thousands(*w.Records))
		}
		if w.Exceptions > 0 && w.K > 0 {
			fmt.Fprintf(b, ", %s exception", cases.Thousands(w.Exceptions))
		}
		b.WriteString("\n")
	}
	if r.Median == nil {
		lack := fmt.Sprintf("%s successful requests in the window and the ordinary prior windows carry", cases.Thousands(r.WithoutRefs))
		if r.WithoutRefs == 1 {
			lack = "1 successful request in the window and the ordinary prior windows carries"
		}
		fmt.Fprintf(b, "\n%s no record refs. The logs lack the references to compare distinct records, so these counts "+
			"make no breadth claim.\n", lack)
		return
	}
	fmt.Fprintf(b, "\n%d prior windows are ordinary, and their median is %s distinct records. The breadth threshold is %d times "+
		"the median and at least %s, so it is %s. Every successful request in these windows carries record refs.\n",
		r.Ordinary, cases.Thousands(*r.Median), r.Factor, cases.Thousands(r.Floor), cases.Thousands(*r.Threshold))
	if inquiry.HeadlineKind(c.Kind) == inquiry.HeadlineVolumeSurge {
		b.WriteString("The surge already covers these requests, so the breadth change opens no case of its own.\n")
	}
}

// windowLabel names a counted window: the case window, or how many periods
// back a prior window lies.
func windowLabel(k int) string {
	if k == 0 {
		return "window"
	}
	return fmt.Sprintf("%d back", k)
}
