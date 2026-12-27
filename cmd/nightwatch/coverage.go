package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

func runCoverage(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := operatorClient()
	if err != nil {
		return err
	}
	resp, err := c.Coverage(context.Background())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Last page: %s\n", pageText(resp.LastPage))
	for _, dw := range resp.DeliveryWarnings {
		fmt.Fprintf(stdout, "Delivery warning for %s: %s\n", dw.WatchID, dw.Text)
	}
	if len(resp.Feeds) == 0 {
		fmt.Fprintln(stdout, "No live feed is paired. Watchman sees no application logs, so an empty case list proves nothing.")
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
	fmt.Fprintln(tw, "FEED\tMESSAGES\tSTORED\tDUPLICATES\tCONFLICTS\tIGNORED\tREJECTED\tMISSING FIELDS\tOTHER APPS\tDROPPED")
	for _, f := range resp.Feeds {
		n := f.Counts
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", f.Name, n.Messages, n.Stored, n.Duplicates, n.Conflicts,
			n.Ignored, n.Rejected, n.FieldRejects, n.OtherApps, n.Dropped)
	}
	if err := tw.Flush(); err != nil {
		return err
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
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "An empty case list is not proof of safety. Watchman sees only what these feeds deliver, and nothing during a gap.")
	return nil
}

// pageText describes the latest incident page.
func pageText(p *watchman.PageReport) string {
	if p == nil {
		return "none yet"
	}
	return fmt.Sprintf("%s for %s at %s (attempts: %d)", p.Status, p.CaseID, clockText(p.At), p.Attempts)
}

// stateText adds the last connection error to an impaired state.
func stateText(f watchman.FeedCoverage) string {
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
