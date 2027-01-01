package main

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
)

func runCoverage(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	resp, err := c.Coverage(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Last page: %s\n", pageText(resp.LastPage))
	for _, dw := range resp.DeliveryWarnings {
		fmt.Fprintf(stdout, "Delivery warning for %s: %s\n", dw.WatchID, dw.Text)
	}
	writeEvidenceWarnings(stdout, resp.WatchEvidence)
	if len(resp.Feeds) == 0 {
		fmt.Fprintln(stdout, "No live feed is paired. The detector sees no application logs, so an empty case list proves nothing.")
		return nil
	}
	fmt.Fprintln(stdout)
	tw := tabwriter.NewWriter(stdout, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "FEED\tAPP\tSTATE\tSUBSCRIPTION CHECK\tLAST MESSAGE\tFIRST VERIFIED*\tLAST VALID OBSERVATION\tEVIDENCE ACK")
	for _, f := range resp.Feeds {
		ack := f.EvidenceAck
		if f.LastEvidenceAck != nil || ack == "" {
			ack = minuteText(f.LastEvidenceAck)
		}
		fmt.Fprintf(tw, "%s\t%s (%s)\t%s\t%s\t%s\t%s\t%s\t%s\n", f.Name, f.FlyApp, f.Environment, stateText(f),
			minuteText(f.LastSubscriptionCheck), minuteText(f.LastMessage), minuteText(f.FirstVerifiedRequest),
			minuteText(f.LastValidObservation), ack)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if check := resp.Feeds[0].FirstRequestCheck; check != "" {
		fmt.Fprintf(stdout, "* First verified: %s.\n", check)
	}

	fmt.Fprintln(stdout)
	tw = tabwriter.NewWriter(stdout, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "FEED\tMESSAGES\tSTORED\tDUPLICATES\tCONFLICTS\tIGNORED\tREJECTED\tMISSING FIELDS\tOTHER APPS\tDROPPED\tEXCLUDED")
	for _, f := range resp.Feeds {
		n := f.Counts
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", f.Name, n.Messages, n.Stored, n.Duplicates, n.Conflicts,
			n.Ignored, n.Rejected, n.FieldRejects, n.OtherApps, n.Dropped, n.Excluded)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(stdout)
	tw = tabwriter.NewWriter(stdout, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "BASELINE OF\tSTATE\tWINDOW\tPERIOD\tLAST EVALUATED WINDOW\tORDINARY PRIORS\tLAST HEADLINE")
	for _, f := range resp.Feeds {
		b := f.Baseline
		last := "none yet"
		if b.LastWindowStart != nil && b.LastWindowEnd != nil {
			last = b.LastWindowStart.UTC().Format("2006-01-02 15:04") + " to " + b.LastWindowEnd.UTC().Format("15:04") + " UTC"
		}
		headline := b.LastHeadline
		if headline == "" {
			headline = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d of %d, %d needed\t%s\n", f.Name, baselineStateText(b), b.Window, b.Period, last,
			b.OrdinaryPriors, b.PriorWindows, b.NeededPriors, headline)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, f := range resp.Feeds {
		writeBaselineNotes(stdout, f.Name, f.Baseline)
	}

	gaps := 0
	for _, f := range resp.Feeds {
		gaps += len(f.Gaps)
	}
	if gaps > 0 {
		fmt.Fprintln(stdout)
		tw = tabwriter.NewWriter(stdout, 0, 4, 3, ' ', 0)
		fmt.Fprintln(tw, "GAP IN\tREASON\tSTART\tEND\tLINES LOST")
		for _, f := range resp.Feeds {
			for _, g := range f.Gaps {
				end := "open"
				if g.End != nil {
					end = clockText(*g.End)
				}
				lost := "unknown"
				if g.Lost != nil {
					lost = strconv.FormatInt(*g.Lost, 10)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Name, g.Reason, clockText(g.Start), end, lost)
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if err := writeEvidenceTable(stdout, resp.WatchEvidence); err != nil {
		return err
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "An empty case list is not proof of safety. The detector sees only what these feeds deliver, and nothing during a gap.")
	return nil
}

// pageText describes the latest incident page.
func pageText(p *detector.PageReport) string {
	if p == nil {
		return "none yet"
	}
	return fmt.Sprintf("%s for %s at %s (attempts: %d)", p.Status, p.CaseID, clockText(p.At), p.Attempts)
}

// baselineStateText says whether a feed's baseline can open cases.
func baselineStateText(b detector.BaselineReport) string {
	switch b.State {
	case detector.BaselineComparing:
		return "comparing"
	case detector.BaselineImpaired:
		return "impaired"
	}
	return "still learning"
}

// maxLearningShown bounds the learning pairs that coverage lists.
const maxLearningShown = 5

// writeBaselineNotes explains an impaired or a learning baseline, the
// windows that opened no case although they may hold a break, and a cursor
// ahead of the clock.
func writeBaselineNotes(out io.Writer, name string, b detector.BaselineReport) {
	switch b.Reason {
	case cases.BaselineVerifyFailed:
		fmt.Fprintf(out, "Baseline of %s is impaired: the case of its last window failed its check, so it opened no case.\n", name)
	case cases.BaselineTooManyRows:
		fmt.Fprintf(out, "Baseline of %s is impaired: its last window held more rows than baseline.max_rows, so the detector counted it "+
			"in SQL. Its cases have no checked case, and no caller check ran.\n", name)
	case cases.BaselineTooManyBreaks:
		fmt.Fprintf(out, "Baseline of %s is impaired: its last window held %d more breaks than one window opens cases for.\n",
			name, b.DroppedBreaks)
	}
	if b.FailedWindows > 0 && b.LastFailedAt != nil {
		fmt.Fprintf(out, "  %d windows of %s failed their check, the last at %s.\n", b.FailedWindows, name, clockText(*b.LastFailedAt))
	}
	if b.SkippedWindows > 0 && b.LastSkippedAt != nil {
		fmt.Fprintf(out, "  %d windows of %s held too many rows and were counted in SQL, the last at %s.\n", b.SkippedWindows, name,
			clockText(*b.LastSkippedAt))
	}
	if b.TruncatedWindows > 0 && b.LastTruncatedAt != nil {
		fmt.Fprintf(out, "  %d windows of %s dropped breaks, the last at %s.\n", b.TruncatedWindows, name, clockText(*b.LastTruncatedAt))
	}
	if len(b.Learning) > 0 {
		var pairs []string
		for _, l := range b.Learning[:min(len(b.Learning), maxLearningShown)] {
			who := "all callers"
			if l.Credential != "" {
				who = l.Credential
			}
			pairs = append(pairs, fmt.Sprintf("%s by %s (%d of %d ordinary windows)", l.Operation, who, l.Ordinary, b.NeededPriors))
		}
		if more := len(b.Learning) - maxLearningShown; more > 0 {
			pairs = append(pairs, fmt.Sprintf("%d more", more))
		}
		fmt.Fprintf(out, "Baseline of %s is still learning for %s. A surge there needs only the floor.\n", name, strings.Join(pairs, ", "))
	}
	if u := b.BreadthUnknown; u != nil {
		who := u.Operation
		switch {
		case u.Credential != "":
			who += " by " + u.Credential
		case u.NoCredential:
			who += " without a credential"
		}
		lack := fmt.Sprintf("%d completions carry", u.WithoutRefs)
		if u.WithoutRefs == 1 {
			lack = "1 completion carries"
		}
		fmt.Fprintf(out, "Breadth of %s was last unknown in %s for %s: %s no record refs, "+
			"so the detector could not compare distinct records.\n", name,
			windowLabel(inquiry.Interval{From: u.WindowStart, To: u.WindowEnd}), who, lack)
	}
	if b.Warning != "" {
		fmt.Fprintf(out, "Baseline of %s: %s\n", name, b.Warning)
	}
}

// stateText adds the last connection error to an impaired state.
func stateText(f detector.FeedCoverage) string {
	if f.State == string(feed.StateImpaired) && f.LastError != "" && !f.Connected {
		return f.StateLabel + " (" + f.LastError + ")"
	}
	return f.StateLabel
}

func minuteText(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
