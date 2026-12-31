package detector

import (
	"fmt"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/feed"
)

// coveragePage is the data of the coverage page: what GET /v1/coverage
// returns, set out for a person.
type coveragePage struct {
	Counts   []leadCount
	Feeds    []feedRow
	Watches  []watchRow
	Warnings []WatchDeliveryWarning
	// WeeklyReport is why the last weekly report is missing, or "".
	WeeklyReport string
}

// statusPill is a state as a pill: the tone of its meaning, an icon and a
// label, so the color is never the only signal.
type statusPill struct {
	Tone  string
	Icon  string
	Label string
}

// feedRow is one paired feed on the coverage page.
type feedRow struct {
	Name     string
	App      string
	State    string
	Reason   string
	Pill     statusPill
	Verified string
	LastGap  string
	GapLost  string
	GapOpen  bool
	Stored   int64
	Missing  int64
}

// watchRow is one watch in observe-only or enabled mode on the coverage
// page.
type watchRow struct {
	WatchID      string
	Operation    string
	Mode         string
	State        string
	Pill         statusPill
	Missing      string
	LastGap      string
	LastDegraded string
}

// feedPill colors a feed state: green while the detector receives and verifies
// requests, amber while it cannot fully see them, and coral when the feed
// needs a person.
func feedPill(f FeedCoverage) statusPill {
	switch feed.State(f.State) {
	case feed.StateReceiving:
		return statusPill{toneHealthy, "check-circle", f.StateLabel}
	case feed.StateWaiting, feed.StateUnverified:
		return statusPill{toneGap, "gap", f.StateLabel}
	}
	return statusPill{toneUnexplained, "alert", f.StateLabel}
}

// watchPill colors the evidence state of a watch in the same way. A
// degraded watch sends a notice, because a person must fix the logging.
func watchPill(state string) statusPill {
	switch cases.EvidenceState(state) {
	case cases.EvidenceOK:
		return statusPill{toneHealthy, "check-circle", "Healthy"}
	case cases.EvidenceGap:
		return statusPill{toneGap, "gap", "Gap"}
	case cases.EvidenceDegraded:
		return statusPill{toneUnexplained, "alert", "Degraded"}
	}
	return statusPill{toneNeutral, "progress", "No requests yet"}
}

// interval says when a period started and ended, or that it is open.
func interval(start time.Time, end *time.Time) string {
	if end == nil {
		return "Open since " + shortTime(start)
	}
	if start.UTC().Format("2006-01-02") == end.UTC().Format("2006-01-02") {
		return start.UTC().Format("2 Jan 15:04") + " to " + end.UTC().Format("15:04") + " UTC"
	}
	return shortTime(start) + " to " + shortTime(*end)
}

func newCoveragePage(c CoverageResponse) coveragePage {
	p := coveragePage{Feeds: []feedRow{}, Watches: []watchRow{}, Warnings: c.DeliveryWarnings, WeeklyReport: c.WeeklyReport}
	receiving, openGaps := 0, 0
	for _, f := range c.Feeds {
		r := feedRow{Name: f.Name, App: f.FlyApp + " in " + f.Environment, State: f.State, Reason: f.Reason, Pill: feedPill(f),
			Verified: "Not yet", LastGap: "None", Stored: f.Counts.Stored, Missing: f.Counts.FieldRejects}
		if f.State == string(feed.StateReceiving) {
			receiving++
		}
		if f.FirstVerifiedRequest != nil {
			r.Verified = shortTime(*f.FirstVerifiedRequest)
		}
		if len(f.Gaps) > 0 {
			g := f.Gaps[0]
			r.LastGap, r.GapOpen = interval(g.Start, g.End), g.End == nil
			switch {
			case g.Lost == nil:
				r.GapLost = "Lines lost not known"
			case *g.Lost == 1:
				r.GapLost = "1 line lost"
			default:
				r.GapLost = cases.Thousands(*g.Lost) + " lines lost"
			}
		}
		for _, g := range f.Gaps {
			if g.End == nil {
				openGaps++
			}
		}
		p.Feeds = append(p.Feeds, r)
	}
	healthy := 0
	for _, w := range c.WatchEvidence {
		r := watchRow{WatchID: w.WatchID, Operation: w.Operation, Mode: WatchStatusText(w.Status), State: w.State,
			Pill: watchPill(w.State), Missing: "-", LastGap: "None", LastDegraded: "None"}
		if w.State == string(cases.EvidenceOK) {
			healthy++
		}
		if len(w.Checks) > 0 {
			ch := w.Checks[0]
			if ch.Window > 0 {
				r.Missing = fmt.Sprintf("%s of %s", thousands(ch.Missing), thousands(ch.Window))
			}
			if ch.MissingStart != nil {
				r.LastGap = interval(*ch.MissingStart, ch.MissingEnd)
			}
			if ch.LastGapStart != nil {
				r.LastDegraded = interval(*ch.LastGapStart, ch.LastGapEnd)
			}
		}
		p.Watches = append(p.Watches, r)
	}
	lastPage := leadCount{ID: "coverage-last-page", Value: "None", Label: "last page", Tone: "plain"}
	if lp := c.LastPage; lp != nil {
		lastPage.Value, lastPage.Label = lp.Status, "last page, "+lp.CaseID+", "+shortTime(lp.At)
		switch lp.Status {
		case string(cases.DeliveryAccepted):
			lastPage.Tone = toneHealthy
		case string(cases.DeliveryFailed):
			lastPage.Tone = toneUnexplained
		}
	}
	p.Counts = []leadCount{
		{ID: "coverage-feeds", Value: fmt.Sprintf("%d of %d", receiving, len(c.Feeds)), Label: "feeds receiving requests",
			Tone: toneOf(len(c.Feeds) > 0 && receiving == len(c.Feeds), toneHealthy, toneGap)},
		{ID: "coverage-gaps", Value: fmt.Sprint(openGaps), Label: "open feed gaps", Tone: toneOf(openGaps > 0, toneGap, toneOf(len(c.Feeds) > 0, toneHealthy, "plain"))},
		{ID: "coverage-watches", Value: fmt.Sprintf("%d of %d", healthy, len(c.WatchEvidence)), Label: "watches healthy",
			Tone: toneOf(healthy == len(c.WatchEvidence), "plain", toneGap)},
		lastPage,
	}
	return p
}

func (w *Detector) handleCoveragePage(rw http.ResponseWriter, r *http.Request, s *session) {
	c, err := w.coverage(r.Context())
	if err != nil {
		w.log.Error("read coverage", "err", err)
		http.Error(rw, "Coverage could not be read.", http.StatusServiceUnavailable)
		return
	}
	w.writePage(rw, "coverage", w.shell(s, "coverage", "Coverage", crumb{Label: "Coverage"}), newCoveragePage(c))
}
