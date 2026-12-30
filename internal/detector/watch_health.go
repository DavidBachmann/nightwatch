package detector

import (
	"context"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// monitorWatches runs the evidence monitor once and logs what it did. The
// log names watches, conditions and counts, never a log value.
func (w *Detector) monitorWatches(ctx context.Context) {
	r, err := w.store.MonitorWatches(ctx, w.clock.Now(), w.health)
	if err != nil {
		w.log.Error("monitor watch evidence", "err", err)
		return
	}
	for _, c := range r.Changes {
		attrs := []any{"watch_id", cases.WatchID(c.WatchID), "condition", c.Condition, "state", c.State, "missing", c.Missing,
			"window", c.Window}
		if c.State == cases.EvidenceDegraded {
			w.log.Warn("watch evidence degraded: the watch cannot reliably detect a match", attrs...)
		} else {
			w.log.Info("watch evidence changed", attrs...)
		}
	}
	for _, d := range r.Notices {
		w.log.Info("watch notice queued", "delivery_key", d.Key())
	}
	if r.Cancelled > 0 {
		w.log.Warn("cancelled held watch notices of disconnected watches", "cancelled", r.Cancelled)
	}
}

// sendWatchNotice sends a notice about one watch through the watch's
// approval.
func (w *Detector) sendWatchNotice(ctx context.Context, d cases.Delivery, n cases.WatchNotice) (notify.Receipt, error) {
	return w.notifier.Deliver(ctx, d.Key(), notify.Message{Kind: notify.KindNotice, DeliveryID: d.ID, Route: d.ApprovedRoute,
		RecipientVersion: d.ApprovedVersion, Watch: &notify.WatchNotice{WatchID: n.WatchID, Operation: n.Operation, State: n.State,
			Outcome: n.Outcome, Missing: n.Missing, Window: n.Window, At: n.At, SinceApproval: n.SinceApproval}})
}

// WatchEvidenceReport is what the evidence monitor found for one watch in
// observe-only or enabled mode. It counts the requests with the outcome of
// the watch's rule. It holds the watch ID, the operation
// template and counts, never a credential or another log value.
type WatchEvidenceReport struct {
	WatchID string `json:"watch_id"`
	// Status is observe_only or enabled.
	Status    string `json:"status"`
	Operation string `json:"operation"`
	// Outcome is the outcome of the requests that count. It is missing for the
	// default rule, which counts successful ones.
	Outcome string `json:"outcome,omitempty"`
	// State is ok, gap, degraded or unknown: the worst state of the checks.
	State  string                `json:"state"`
	Checks []EvidenceCheckReport `json:"checks"`
	// HeldNotices counts the notices about the watch that wait, private,
	// with its held pages until an operator releases them.
	HeldNotices int `json:"held_notices"`
}

// EvidenceCheckReport is the state of one condition for one watch.
type EvidenceCheckReport struct {
	// Condition is caller_identity. State is ok, gap, degraded or unknown.
	// A gap shows from the first request that counts without caller
	// identity, while the watch is not degraded, and sends no notice.
	Condition string `json:"condition"`
	State     string `json:"state"`
	// Missing counts the requests without caller identity
	// among the last Window, and MissingPercent is their share of the
	// window, rounded. Window grows to WindowSize as requests arrive.
	Missing        int `json:"missing"`
	Window         int `json:"window"`
	MissingPercent int `json:"missing_percent"`
	WindowSize     int `json:"window_size"`
	// NeedsIdentity is false for a route-only watch, which matches any
	// caller. A watch that needs caller identity is degraded at
	// DegradedMissing, and recovers at RecoveredMissing or fewer.
	NeedsIdentity    bool `json:"needs_identity"`
	DegradedMissing  int  `json:"degraded_missing"`
	RecoveredMissing int  `json:"recovered_missing"`
	// Since is when the request completed at which the condition found
	// its state, or null while the state is unknown.
	Since *time.Time `json:"since"`
	// LastGapStart and LastGapEnd bound the latest degraded episode.
	// LastGapEnd is null while it lasts. Gaps counts the episodes.
	LastGapStart *time.Time `json:"last_gap_start"`
	LastGapEnd   *time.Time `json:"last_gap_end"`
	Gaps         int        `json:"gaps"`
	// MissingStart and MissingEnd bound the latest time in which the
	// window held a request without caller identity: from that
	// first request until the window held none again. MissingEnd is null
	// while it lasts. Both are null for a watch that needs no identity.
	MissingStart *time.Time `json:"missing_start"`
	MissingEnd   *time.Time `json:"missing_end"`
	// GapMissing counts the requests without caller identity in
	// the latest gap. Later requests never lower it: those requests stay
	// unattributed.
	GapMissing int `json:"gap_missing"`
	// Text is a fixed text with the watch ID, the operation and the counts.
	Text string `json:"text"`
}

// watchEvidence reports the evidence of every watch in observe-only or
// enabled mode.
func (w *Detector) watchEvidence(ctx context.Context) ([]WatchEvidenceReport, error) {
	list, err := w.store.WatchEvidence(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]WatchEvidenceReport, 0, len(list))
	for _, e := range list {
		r := WatchEvidenceReport{WatchID: e.Watch.WatchID(), Status: watchStatus(e.Watch), Operation: e.Watch.Rule.Operation, Outcome: e.Watch.Rule.Outcome,
			State: string(e.State()), Checks: []EvidenceCheckReport{}, HeldNotices: e.HeldNotices}
		for _, rec := range e.Records {
			c := EvidenceCheckReport{Condition: rec.Condition, State: string(e.StateOf(rec)), Missing: rec.Missing, Window: rec.Window,
				MissingPercent: percent(rec.Missing, rec.Window), WindowSize: w.health.Window,
				NeedsIdentity: !e.Watch.Rule.RouteOnly(), DegradedMissing: w.health.DegradedMissing,
				RecoveredMissing: w.health.RecoveredMissing, Since: optionalTime(rec.Since),
				LastGapStart: optionalTime(rec.GapStart), LastGapEnd: optionalTime(rec.GapEnd), Gaps: rec.Gaps,
				MissingStart: optionalTime(rec.MissingStart), MissingEnd: optionalTime(rec.MissingEnd), GapMissing: rec.GapMissing}
			c.Text = evidenceText(e.Watch, c)
			r.Checks = append(r.Checks, c)
		}
		out = append(out, r)
	}
	return out, nil
}

// percent returns part as a rounded share of whole, or 0 for an empty
// whole.
func percent(part, whole int) int {
	if whole == 0 {
		return 0
	}
	return (part*100 + whole/2) / whole
}

// evidenceText says what one condition found for w, with counts only.
func evidenceText(w cases.Watch, c EvidenceCheckReport) string {
	op, noun := w.Rule.Operation, w.Rule.Noun
	window := windowText(op, c, noun)
	switch {
	case c.State == string(cases.EvidenceUnknown):
		return fmt.Sprintf("No %s to %s has arrived yet, so the detector cannot tell whether the logs name the caller.", noun(1), op)
	case !c.NeedsIdentity:
		return window + " The watch matches any caller, so it needs no caller identity."
	case c.State == string(cases.EvidenceDegraded):
		return fmt.Sprintf("%s The feed is connected, but this watch cannot tell whether the watched credential made those requests. "+
			"Check the application's authentication logging. The warning threshold clears at %d or fewer of the last %d.",
			window, c.RecoveredMissing, c.WindowSize)
	case c.State == string(cases.EvidenceGap):
		made := "made that request"
		if c.Missing > 1 {
			made = "made those requests"
		}
		started := ""
		if c.MissingStart != nil {
			started = " The gap started at " + minuteUTC(*c.MissingStart) + "."
		}
		closes := fmt.Sprintf(" The gap closes when none of the last %d lacks caller identity.", c.WindowSize)
		// The recovery notice of an episode in this gap says the same.
		if c.LastGapEnd != nil && c.MissingStart != nil && !c.LastGapEnd.Before(*c.MissingStart) {
			return fmt.Sprintf("The warning threshold cleared at %s, but %s Those requests stay unattributed: "+
				"this watch cannot tell whether the watched credential %s.%s%s", minuteUTC(*c.LastGapEnd), window,
				made, started, closes)
		}
		return fmt.Sprintf("%s%s This watch cannot tell whether the watched credential %s. "+
			"Check the application's authentication logging now. The detector sends a notice at %d of the last %d.%s",
			window, started, made, c.DegradedMissing, c.WindowSize, closes)
	}
	text := fmt.Sprintf("%s A gap shows at the first request without caller identity. The watch is degraded at %d of the last %d.",
		window, c.DegradedMissing, c.WindowSize)
	if c.MissingStart != nil && c.MissingEnd != nil && c.GapMissing > 0 {
		held := thousands(c.GapMissing) + " requests without caller identity. They stay"
		if c.GapMissing == 1 {
			held = "1 request without caller identity. It stays"
		}
		text += fmt.Sprintf(" The last gap, from %s to %s, held %s unattributed.", minuteUTC(*c.MissingStart),
			minuteUTC(*c.MissingEnd), held)
	}
	return text
}

func minuteUTC(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }

// windowText says how many requests of the window lack caller identity, and
// their share. noun names the requests that the watch counts.
func windowText(op string, c EvidenceCheckReport, noun func(int) string) string {
	switch {
	case c.Missing == 0:
		return fmt.Sprintf("None of the last %d %s to %s lack caller identity.", c.Window, noun(2), op)
	case c.Missing == 1:
		return fmt.Sprintf("1 of the last %d %s to %s lacks caller identity (%d%%).", c.Window, noun(2), op, c.MissingPercent)
	}
	return fmt.Sprintf("%d of the last %d %s to %s lack caller identity (%d%%).", c.Missing, c.Window, noun(2), op,
		c.MissingPercent)
}

// newHealthSettings returns the thresholds of the evidence monitor from
// the watch_health section.
func newHealthSettings(h config.WatchHealth) cases.HealthSettings {
	h = h.OrDefaults()
	return cases.HealthSettings{Window: h.Window, DegradedMissing: h.DegradedMissing, RecoveredMissing: h.RecoveredMissing}
}
