package detector

import (
	"context"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/feed"
)

// Bounds on the lists of the weekly report. The view keeps the total of
// each list.
const (
	maxWeeklyCases  = 20
	maxWeeklyGaps   = 5
	maxWeeklyAlerts = 5
)

const week = 7 * 24 * time.Hour

// WeeklyView is the data of the weekly report: what the detector saw and
// did in [From, To), and what waits for a person at MadeAt. Everything comes
// from the detector's own database and config.
type WeeklyView struct {
	From, To, MadeAt time.Time
	Feeds            []WeeklyFeed
	// Waiting holds the newest open cases that wait for a person now, and
	// WaitingTotal counts all of them.
	Waiting      []WeeklyCase
	WaitingTotal int
	// Cases holds the newest cases that opened or closed in the period, and
	// CasesTotal counts all of them. OpenedWaiting counts the cases that
	// opened in the period and still wait for a person.
	Cases                           []WeeklyCase
	CasesTotal                      int
	Opened, OpenedWaiting, Resolved int
	Investigations                  cases.InvestigationCounts
	// FailedAlerts holds the newest alerts that failed since From.
	FailedAlerts      []cases.FailedAlert
	FailedAlertsTotal int
	Watches           []WeeklyWatch
}

// WeeklyFeed is one paired feed. Its state is the one at MadeAt.
type WeeklyFeed struct {
	Name, App, Environment string
	State, StateLabel      string
	Reason                 string
	// Since is when the detector started to count for this pairing, or From
	// when that was earlier. It is zero for a feed that never started.
	Since       time.Time
	Requests    int64
	LastMessage time.Time
	// LastRequest is when the store received the newest request of this
	// pairing.
	LastRequest time.Time
	// Gaps holds the open and the newest gaps that touch the period, and
	// GapsTotal counts all of them.
	Gaps      []GapReport
	GapsTotal int
	// Excluded says that this pairing ignored requests on routes outside
	// its list. The detector keeps no count of them for a period.
	Excluded bool
}

// WeeklyCase is one case in a list. ResolvedAt is zero for an open case.
type WeeklyCase struct {
	CaseID, Title, State string
	OpenedAt, ResolvedAt time.Time
}

// WeeklyWatch is one connected watch.
type WeeklyWatch struct {
	WatchID, Name, Operation string
	Status                   string
	AddedAt                  time.Time
	// Matches counts the requests of the period in cases of the watch. A
	// count above cases.MaxWeeklyMatches only means more than that.
	Matches int
	// Blind means that the watch cannot tell now who made Missing of the
	// last Window requests.
	Blind           bool
	Missing, Window int
	// Held says why alerts of the watch wait, or is "".
	Held string
}

// lastWeek returns the last whole week before now, from Monday to Monday at
// midnight UTC.
func lastWeek(now time.Time) (from, to time.Time) {
	to = now.UTC().Truncate(24 * time.Hour)
	to = to.AddDate(0, 0, -(int(to.Weekday())+6)%7)
	return to.AddDate(0, 0, -7), to
}

// weeklyView collects the report for [from, to). It calls nothing outside
// the detector. A period that is not over ends now.
func (w *Detector) weeklyView(ctx context.Context, from, to time.Time) (WeeklyView, error) {
	now := w.clock.Now().UTC()
	if to.After(now) {
		to = now
	}
	v := WeeklyView{From: from.UTC(), To: to.UTC(), MadeAt: now}
	var err error
	if v.Feeds, err = w.weeklyFeeds(ctx, v.From, v.To, now); err != nil {
		return WeeklyView{}, err
	}
	waiting, total, err := w.store.WaitingCases(ctx, maxWeeklyCases)
	if err != nil {
		return WeeklyView{}, err
	}
	v.Waiting, v.WaitingTotal = weeklyCases(waiting), total
	a, err := w.store.CasesBetween(ctx, v.From, v.To, maxWeeklyCases)
	if err != nil {
		return WeeklyView{}, err
	}
	v.Cases, v.CasesTotal = weeklyCases(a.Cases), a.Total
	v.Opened, v.OpenedWaiting, v.Resolved = a.Opened, a.OpenedWaiting, a.Resolved
	if v.Investigations, err = w.store.InvestigationsBetween(ctx, v.From, v.To); err != nil {
		return WeeklyView{}, err
	}
	if v.FailedAlerts, v.FailedAlertsTotal, err = w.store.AlertsFailedSince(ctx, v.From, maxWeeklyAlerts); err != nil {
		return WeeklyView{}, err
	}
	if v.Watches, err = w.weeklyWatches(ctx, v.From, v.To); err != nil {
		return WeeklyView{}, err
	}
	return v, nil
}

func (w *Detector) weeklyFeeds(ctx context.Context, from, to, now time.Time) ([]WeeklyFeed, error) {
	list, err := w.store.FeedStatuses(ctx)
	if err != nil {
		return nil, err
	}
	statuses := map[string]cases.FeedStatus{}
	for _, st := range list {
		statuses[st.Name] = st
	}
	out := make([]WeeklyFeed, 0, len(w.feeds))
	for _, f := range w.feeds {
		fc, err := w.feedReport(ctx, f, statuses, nil, now)
		if err != nil {
			return nil, err
		}
		wf := WeeklyFeed{Name: fc.Name, App: fc.FlyApp, Environment: fc.Environment, State: fc.State, StateLabel: fc.StateLabel,
			Reason: fc.Reason, Excluded: fc.Counts.Excluded > 0}
		if fc.LastMessage != nil {
			wf.LastMessage = *fc.LastMessage
		}
		if fc.LastValidObservation != nil {
			wf.LastRequest = *fc.LastValidObservation
		}
		// Another pairing of the same name may be another app, so only the
		// current one counts.
		if fc.PairedAt != nil && fc.PairedAt.Before(to) {
			wf.Since = laterOf(from, *fc.PairedAt)
			if wf.Requests, err = w.store.ReceivedBetween(ctx, f.Name, wf.Since, to); err != nil {
				return nil, err
			}
			gaps, total, err := w.store.FeedGapsBetween(ctx, f.Name, wf.Since, to, maxWeeklyGaps)
			if err != nil {
				return nil, err
			}
			wf.GapsTotal = total
			for _, g := range gaps {
				wf.Gaps = append(wf.Gaps, GapReport{Reason: g.Reason, Start: g.Start, End: optionalTime(g.End), Lost: g.Lost})
			}
		}
		out = append(out, wf)
	}
	return out, nil
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func weeklyCases(list []cases.CaseLine) []WeeklyCase {
	out := make([]WeeklyCase, 0, len(list))
	for _, c := range list {
		out = append(out, WeeklyCase{CaseID: cases.CaseID(c.ID), Title: title(c.Assessment, c.Signal), State: string(c.State),
			OpenedAt: c.OpenedAt, ResolvedAt: c.ResolvedAt})
	}
	return out
}

func (w *Detector) weeklyWatches(ctx context.Context, from, to time.Time) ([]WeeklyWatch, error) {
	list, err := w.store.WatchesWithDeliveries(ctx)
	if err != nil {
		return nil, err
	}
	evidence, err := w.watchEvidence(ctx)
	if err != nil {
		return nil, err
	}
	afterID, err := w.store.LastObservationBefore(ctx, from)
	if err != nil {
		return nil, err
	}
	var out []WeeklyWatch
	for _, wa := range list {
		if !wa.Connected() {
			continue
		}
		ww := WeeklyWatch{WatchID: wa.WatchID(), Name: wa.Words.Name, Operation: wa.Rule.Operation, Status: watchStatus(wa),
			AddedAt: wa.CreatedAt}
		if ww.Matches, err = w.store.WatchMatchesBetween(ctx, wa.ID, afterID, from, to); err != nil {
			return nil, err
		}
		if dw := deliveryWarning(wa, wa.DeliveryWarning(), heldCounts{wa.PendingPages, wa.PendingCaseFiles, wa.HeldNotices}); dw != nil {
			ww.Held = dw.Text
		}
		if i := slices.IndexFunc(evidence, func(e WatchEvidenceReport) bool { return e.WatchID == ww.WatchID }); i >= 0 {
			for _, c := range evidence[i].Checks {
				if c.NeedsIdentity && (c.State == string(cases.EvidenceGap) || c.State == string(cases.EvidenceDegraded)) {
					ww.Blind, ww.Missing, ww.Window = true, c.Missing, c.Window
				}
			}
		}
		out = append(out, ww)
	}
	return out, nil
}

// needsPerson reports a feed that a person must look at. An app without
// traffic looks the same as an app that stopped logging, so a connected
// feed counts only after a day without a request.
func (f WeeklyFeed) needsPerson(now time.Time) bool {
	switch feed.State(f.State) {
	case feed.StateReceiving:
		return false
	case feed.StateUnverified:
		return now.Sub(laterOf(f.LastRequest, f.Since)) > 24*time.Hour
	case feed.StateWaiting:
		return now.Sub(f.Since) > time.Hour
	}
	return true
}
