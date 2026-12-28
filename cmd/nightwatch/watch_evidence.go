package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// writeEvidenceWarnings prints one warning per degraded check of a watch.
func writeEvidenceWarnings(out io.Writer, list []watchman.WatchEvidenceReport) {
	for _, e := range list {
		for _, c := range e.Checks {
			if c.State != string(cases.EvidenceDegraded) {
				continue
			}
			text := c.Text
			if e.HeldNotices > 0 {
				text += " The notice waits with the watch's held pages."
			}
			fmt.Fprintf(out, "Evidence warning for %s: %s\n", e.WatchID, text)
		}
	}
}

// writeEvidenceTable prints the evidence of every watch in observe-only or
// enabled mode: the share of recent requests without caller identity and
// the latest degraded episode.
func writeEvidenceTable(out io.Writer, list []watchman.WatchEvidenceReport) error {
	if len(list) == 0 {
		return nil
	}
	fmt.Fprintln(out)
	tw := tabwriter.NewWriter(out, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "WATCH\tSTATUS\tOPERATION\tEVIDENCE\tWITHOUT CALLER IDENTITY\tLAST GAP")
	var rule *watchman.EvidenceCheckReport
	for _, e := range list {
		missing, gap := "-", "-"
		for _, c := range e.Checks {
			if c.Condition != cases.ConditionCallerIdentity {
				continue
			}
			if c.NeedsIdentity && rule == nil {
				rule = &c
			}
			missing, gap = missingText(c), gapText(c)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.WatchID, e.Status, e.Operation, e.State, missing, gap)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if rule != nil {
		fmt.Fprintf(out, "A watch for one credential is degraded at %d of its last %d successful requests without caller identity, "+
			"and it recovers at %d or fewer.\n", rule.DegradedMissing, rule.WindowSize, rule.RecoveredMissing)
	}
	return nil
}

// missingText gives the share of the window without caller identity.
func missingText(c watchman.EvidenceCheckReport) string {
	if c.State == string(cases.EvidenceUnknown) {
		return "no successful request yet"
	}
	text := fmt.Sprintf("%d of the last %d (%d%%)", c.Missing, c.Window, c.MissingPercent)
	if !c.NeedsIdentity {
		text += ", not needed"
	}
	return text
}

// gapText gives the latest degraded episode.
func gapText(c watchman.EvidenceCheckReport) string {
	switch {
	case c.LastGapStart == nil:
		return "none"
	case c.LastGapEnd == nil:
		return "since " + minuteText(c.LastGapStart)
	}
	return minuteText(c.LastGapStart) + " to " + minuteText(c.LastGapEnd)
}
