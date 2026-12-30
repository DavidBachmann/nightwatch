package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// writeEvidenceWarnings prints one line per degraded check and per gap of
// a watch.
func writeEvidenceWarnings(out io.Writer, list []detector.WatchEvidenceReport) {
	for _, e := range list {
		for _, c := range e.Checks {
			label := "Evidence warning"
			switch c.State {
			case string(cases.EvidenceDegraded):
			case string(cases.EvidenceGap):
				label = "Evidence gap"
			default:
				continue
			}
			text := c.Text
			if e.HeldNotices > 0 {
				text += " Its notices wait, private, with its held pages. nightwatch watch list names the next step."
			}
			fmt.Fprintf(out, "%s for %s: %s\n", label, e.WatchID, text)
		}
	}
}

// writeEvidenceTable prints the evidence of every watch in observe-only or
// enabled mode: the share of recent requests without caller identity, the
// latest gap and the latest degraded episode.
func writeEvidenceTable(out io.Writer, list []detector.WatchEvidenceReport) error {
	if len(list) == 0 {
		return nil
	}
	fmt.Fprintln(out)
	tw := tabwriter.NewWriter(out, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "WATCH\tSTATUS\tOPERATION\tEVIDENCE\tWITHOUT CALLER IDENTITY\tLAST GAP\tLAST DEGRADED")
	var rule *detector.EvidenceCheckReport
	counted := "successful request"
	for _, e := range list {
		missing, gap, degraded := "-", "-", "-"
		for _, c := range e.Checks {
			if c.Condition != cases.ConditionCallerIdentity {
				continue
			}
			if c.NeedsIdentity && rule == nil {
				rule = &c
			}
			if c.NeedsIdentity && e.Outcome != "" {
				counted = "request that it counts"
			}
			missing, gap, degraded = missingText(c, e.Outcome), gapText(c), spanText(c.LastGapStart, c.LastGapEnd)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.WatchID, e.Status, e.Operation, e.State, missing, gap, degraded)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if rule != nil {
		fmt.Fprintf(out, "A watch for one credential shows a gap at its first %s without caller identity. "+
			"The gap closes when none of its last %d lacks it. The watch is degraded at %d of its last %d, "+
			"and its warning threshold clears at %d or fewer.\n", counted, rule.WindowSize, rule.DegradedMissing, rule.WindowSize, rule.RecoveredMissing)
	}
	return nil
}

// missingText gives the share of the window without caller identity. The
// window holds the requests with the watch's outcome.
func missingText(c detector.EvidenceCheckReport, outcome string) string {
	if c.State == string(cases.EvidenceUnknown) {
		return "no " + requestset.Trigger{Outcome: outcome}.Noun(1) + " yet"
	}
	text := fmt.Sprintf("%d of the last %d (%d%%)", c.Missing, c.Window, c.MissingPercent)
	if !c.NeedsIdentity {
		text += ", not needed"
	}
	return text
}

// gapText gives the latest gap. A gap that opened before the detector recorded
// gap times has no start.
func gapText(c detector.EvidenceCheckReport) string {
	if c.MissingStart == nil && (c.State == string(cases.EvidenceGap) || c.State == string(cases.EvidenceDegraded)) {
		return "open, start not recorded"
	}
	return spanText(c.MissingStart, c.MissingEnd)
}

// spanText gives a span that may still last.
func spanText(start, end *time.Time) string {
	switch {
	case start == nil:
		return "none"
	case end == nil:
		return "since " + minuteText(start)
	}
	return minuteText(start) + " to " + minuteText(end)
}
