package detector

import (
	"context"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// maxClosedGaps bounds the closed gaps that the coverage view lists per
// feed. Open gaps are always listed.
const maxClosedGaps = 20

// What "verified" covers today. The brief asks for a private evidence query
// of the first request, and nothing forwards observations to the evidence
// service yet, so the view says so instead of implying more.
const (
	firstRequestCheck = "stored and read back; private evidence check not built yet"
	evidenceAckNote   = "not built"
)

// CoverageResponse answers GET /v1/coverage: what the detector can see of each
// paired feed.
type CoverageResponse struct {
	Feeds []FeedCoverage `json:"feeds"`
	// LastPage is the latest incident page in the outbox, or nil before
	// the first one. Test pages and case file exports do not count.
	LastPage *PageReport `json:"last_page"`
	// DeliveryWarnings lists the watches whose pages the outbox holds, or
	// would hold, until an operator approves their recipients again.
	DeliveryWarnings []WatchDeliveryWarning `json:"delivery_warnings"`
	// WatchEvidence says, for each watch in observe-only or enabled mode,
	// whether the logs hold the evidence that the watch needs.
	WatchEvidence []WatchEvidenceReport `json:"watch_evidence"`
	// WeeklyReport says why the archive lacks the last weekly report. It is
	// missing while nothing is wrong.
	WeeklyReport string `json:"weekly_report,omitempty"`
}

// WatchDeliveryWarning is the delivery warning of one watch.
type WatchDeliveryWarning struct {
	WatchID string `json:"watch_id"`
	DeliveryWarning
}

// PageReport is the outcome of one incident page. Status is pending,
// accepted or failed, as in the outbox, and At is when it last changed.
type PageReport struct {
	CaseID   string    `json:"case_id"`
	Status   string    `json:"status"`
	Attempts int       `json:"attempts"`
	At       time.Time `json:"at"`
}

// FeedCoverage is the coverage of one paired feed. A nil time means never.
type FeedCoverage struct {
	Name        string `json:"name"`
	FlyApp      string `json:"fly_app"`
	Environment string `json:"environment"`
	Subject     string `json:"subject"`
	// State is a fixed code, StateLabel its text and Reason a fixed code
	// for why the feed is in that state.
	State      string `json:"state"`
	StateLabel string `json:"state_label"`
	Reason     string `json:"reason"`
	Connected  bool   `json:"connected"`
	// LastError is the fixed code of the last connection error.
	LastError             string     `json:"last_error,omitempty"`
	PairedAt              *time.Time `json:"paired_at"`
	LastSubscriptionCheck *time.Time `json:"last_subscription_check"`
	LastMessage           *time.Time `json:"last_message"`
	// FirstVerifiedRequest is when a stored request was first read back
	// for the paired app and environment. FirstRequestCheck says what that
	// check covers.
	FirstVerifiedRequest *time.Time `json:"first_verified_request"`
	FirstRequestCheck    string     `json:"first_request_check"`
	// LastValidObservation is when the store received the newest
	// observation of this pairing that is no conflict, and
	// LastValidCompletion is the newest completion time among them.
	LastValidObservation *time.Time `json:"last_valid_observation"`
	LastValidCompletion  *time.Time `json:"last_valid_completion"`
	LastFieldRejection   *time.Time `json:"last_field_rejection"`
	// LastEvidenceAck stays null until observations go to the evidence
	// service, and EvidenceAck says that it is not built.
	LastEvidenceAck *time.Time  `json:"last_evidence_ack"`
	EvidenceAck     string      `json:"evidence_ack"`
	Counts          FeedCounts  `json:"counts"`
	Gaps            []GapReport `json:"gaps"`
	// Baseline is where the comparison of the feed with its own history
	// stands.
	Baseline BaselineReport `json:"baseline"`
}

// Baseline states.
const (
	// BaselineLearning: the last evaluated window had fewer than
	// MinPriorWindows ordinary prior windows, or none was evaluated yet.
	// The baseline opens no novelty case, and a surge needs the floor.
	BaselineLearning = "learning"
	// BaselineComparing: the last evaluated window had enough ordinary
	// prior windows.
	BaselineComparing = "comparing"
	// BaselineImpaired: the last evaluated window may hold a break, but
	// the detector could not check it. Reason says why.
	BaselineImpaired = "impaired"
)

// BaselineReport is where the baseline of one feed stands. A nil time
// means none yet.
type BaselineReport struct {
	State string `json:"state"`
	// Reason is cases.BaselineVerifyFailed, cases.BaselineTooManyRows or
	// cases.BaselineTooManyBreaks while the state is impaired.
	Reason string `json:"reason,omitempty"`
	Window string `json:"window"`
	Period string `json:"period"`
	// LastWindowStart and LastWindowEnd bound the last evaluated window,
	// and LastHeadline is the headline kind of its first break.
	LastWindowStart *time.Time `json:"last_window_start"`
	LastWindowEnd   *time.Time `json:"last_window_end"`
	LastHeadline    string     `json:"last_headline,omitempty"`
	// OrdinaryPriors counts the prior windows of the last evaluated window
	// that are fully observed and hold no completion of a baseline case,
	// out of PriorWindows. The baseline compares once it has NeededPriors
	// of them. FullyObservedPriors counts the fully observed ones.
	OrdinaryPriors      int `json:"ordinary_priors"`
	FullyObservedPriors int `json:"fully_observed_priors"`
	PriorWindows        int `json:"prior_windows"`
	NeededPriors        int `json:"needed_priors"`
	// Learning lists the counts of the last window whose surge baseline is
	// still learning, most successful completions first.
	Learning []cases.BaselineLearning `json:"learning"`
	// BreadthUnknown is the last window in which the breadth rule could not
	// compare a pair, because some completions carry no record refs, and no
	// break covered it. It holds counts only. It is nil when there was none.
	BreadthUnknown *cases.BaselineUnknownBreadth `json:"breadth_unknown"`
	// FailedWindows counts the windows with a case that failed its check,
	// SkippedWindows the windows with too many rows to copy, which
	// the detector counted in SQL, and TruncatedWindows the windows with more
	// breaks than one window opens cases for. DroppedBreaks counts the
	// breaks that the last window dropped.
	FailedWindows    int        `json:"failed_windows"`
	LastFailedAt     *time.Time `json:"last_failed_at"`
	SkippedWindows   int        `json:"skipped_windows"`
	LastSkippedAt    *time.Time `json:"last_skipped_at"`
	TruncatedWindows int        `json:"truncated_windows"`
	LastTruncatedAt  *time.Time `json:"last_truncated_at"`
	DroppedBreaks    int        `json:"dropped_breaks"`
	// NextWindowStart is the start of the next window to evaluate.
	NextWindowStart *time.Time `json:"next_window_start"`
	// Warning is a fixed text when the cursor is ahead of the clock, as
	// after a clock jump: no window is due until the clock catches up.
	Warning string `json:"warning,omitempty"`
}

// cursorAheadWarning says that the baseline waits for the clock.
const cursorAheadWarning = "The next baseline window starts after the current time. The clock may have jumped back; " +
	"no window is evaluated until it catches up."

func (w *Detector) baselineReport(c cases.BaselineCursor, found bool, now time.Time) BaselineReport {
	r := BaselineReport{State: BaselineLearning, Window: w.baseline.window.String(), Period: w.baseline.period.String(),
		PriorWindows: inquiry.PriorDays, NeededPriors: inquiry.MinPriorWindows, Learning: []cases.BaselineLearning{}}
	if !found {
		return r
	}
	r.NextWindowStart = optionalTime(c.Next)
	r.FailedWindows, r.LastFailedAt = c.FailedWindows, optionalTime(c.LastFailedAt)
	r.SkippedWindows, r.LastSkippedAt = c.SkippedWindows, optionalTime(c.LastSkippedAt)
	r.TruncatedWindows, r.LastTruncatedAt, r.DroppedBreaks = c.TruncatedWindows, optionalTime(c.LastTruncatedAt), c.LastDropped
	r.BreadthUnknown = c.LastUnknownBreadth
	if c.Next.After(now.Add(w.baseline.window)) {
		r.Warning = cursorAheadWarning
	}
	if c.LastStart.IsZero() {
		return r
	}
	r.LastWindowStart, r.LastWindowEnd = optionalTime(c.LastStart), optionalTime(c.Next)
	r.LastHeadline, r.OrdinaryPriors, r.FullyObservedPriors = c.LastKind, c.LastOrdinary, c.LastFull
	if c.LastLearning != nil {
		r.Learning = c.LastLearning
	}
	switch {
	case c.LastReason != "":
		r.State, r.Reason = BaselineImpaired, c.LastReason
	case c.LastOrdinary >= inquiry.MinPriorWindows:
		r.State = BaselineComparing
	}
	return r
}

// FeedCounts add up the lines since the feed was paired with its app.
type FeedCounts struct {
	Messages     int64 `json:"messages"`
	Stored       int64 `json:"stored"`
	Duplicates   int64 `json:"duplicates"`
	Conflicts    int64 `json:"conflicts"`
	Ignored      int64 `json:"ignored"`
	Rejected     int64 `json:"rejected"`
	FieldRejects int64 `json:"missing_fields"`
	OtherApps    int64 `json:"other_apps"`
	Dropped      int64 `json:"dropped"`
	// Excluded counts the completions on a route outside the binding,
	// which the feed counts and never stores.
	Excluded int64 `json:"excluded"`
}

// GapReport is a period in which the feed may have lost lines. End is nil
// while the gap is open, and Lost is nil when the count is unknown.
type GapReport struct {
	Reason string     `json:"reason"`
	Start  time.Time  `json:"start"`
	End    *time.Time `json:"end"`
	Lost   *int64     `json:"lost"`
}

func (w *Detector) handleCoverage(rw http.ResponseWriter, r *http.Request) {
	resp, err := w.coverage(r.Context())
	if err != nil {
		w.log.Error("read coverage", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "coverage could not be read")
		return
	}
	writeJSON(rw, http.StatusOK, resp)
}

// coverage lists every configured feed, in config order. A configured feed
// whose record is missing or belongs to another pairing has not started,
// and it shows as impaired.
func (w *Detector) coverage(ctx context.Context) (CoverageResponse, error) {
	statuses, err := w.store.FeedStatuses(ctx)
	if err != nil {
		return CoverageResponse{}, err
	}
	resp := CoverageResponse{Feeds: []FeedCoverage{}, DeliveryWarnings: []WatchDeliveryWarning{}}
	page, found, err := w.store.LastPage(ctx)
	if err != nil {
		return CoverageResponse{}, err
	}
	if found {
		resp.LastPage = &PageReport{CaseID: page.CaseID, Status: string(page.Status), Attempts: page.Attempts, At: page.At}
	}
	watches, err := w.store.Watches(ctx)
	if err != nil {
		return CoverageResponse{}, err
	}
	for _, wa := range watches {
		if dw := deliveryWarning(wa, wa.DeliveryWarning(), heldCounts{wa.PendingPages, wa.PendingCaseFiles, wa.HeldNotices}); dw != nil {
			resp.DeliveryWarnings = append(resp.DeliveryWarnings, WatchDeliveryWarning{WatchID: wa.WatchID(), DeliveryWarning: *dw})
		}
	}
	if resp.WatchEvidence, err = w.watchEvidence(ctx); err != nil {
		return CoverageResponse{}, err
	}
	if resp.WeeklyReport, err = w.weeklyWarning(ctx); err != nil {
		return CoverageResponse{}, err
	}
	byName := map[string]cases.FeedStatus{}
	for _, st := range statuses {
		byName[st.Name] = st
	}
	cursors, err := w.store.BaselineCursors(ctx)
	if err != nil {
		return CoverageResponse{}, err
	}
	baselines := map[string]cases.BaselineCursor{}
	for _, c := range cursors {
		baselines[c.Feed] = c
	}
	now := w.clock.Now()
	for _, f := range w.feeds {
		fc, err := w.feedReport(ctx, f, byName, baselines, now)
		if err != nil {
			return CoverageResponse{}, err
		}
		resp.Feeds = append(resp.Feeds, fc)
	}
	return resp, nil
}

// feedReport is the coverage of one configured feed. statuses and cursors
// are the store's feed records and baseline cursors by feed name.
func (w *Detector) feedReport(ctx context.Context, f config.Feed, statuses map[string]cases.FeedStatus,
	cursors map[string]cases.BaselineCursor, now time.Time) (FeedCoverage, error) {
	binding, _ := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	st, ok := statuses[f.Name]
	if !ok || binding == "" || st.FlyApp != f.FlyApp || st.Environment != f.Environment || st.Binding != binding {
		st = cases.FeedStatus{Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment}
	}
	gaps, err := w.store.FeedGaps(ctx, f.Name, maxClosedGaps)
	if err != nil {
		return FeedCoverage{}, err
	}
	open := 0
	reports := make([]GapReport, 0, len(gaps))
	for _, g := range gaps {
		if g.Open() {
			open++
		}
		reports = append(reports, GapReport{Reason: g.Reason, Start: g.Start, End: optionalTime(g.End), Lost: g.Lost})
	}
	c := feed.Assess(st, open, now)
	cursor, found := cursors[f.Name]
	return FeedCoverage{
		Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, Subject: feed.Subject(f.FlyApp),
		State: string(c.State), StateLabel: c.State.Label(), Reason: c.Reason,
		Connected: st.Connected, LastError: st.LastError,
		PairedAt:              optionalTime(st.PairedAt),
		LastSubscriptionCheck: optionalTime(st.LastCheckAt),
		LastMessage:           optionalTime(st.LastMessageAt),
		FirstVerifiedRequest:  optionalTime(st.FirstVerifiedAt),
		FirstRequestCheck:     firstRequestCheck,
		LastValidObservation:  optionalTime(st.LastObservationAt),
		LastValidCompletion:   optionalTime(st.LatestCompletedAt),
		LastFieldRejection:    optionalTime(st.LastFieldRejectAt),
		LastEvidenceAck:       optionalTime(st.LastEvidenceAckAt),
		EvidenceAck:           evidenceAckNote,
		Counts: FeedCounts{
			Messages: st.Messages, Stored: st.Stored, Duplicates: st.Duplicates, Conflicts: st.Conflicts, Ignored: st.Ignored,
			Rejected: st.Rejected, FieldRejects: st.FieldRejects, OtherApps: st.OtherApps, Dropped: st.Dropped,
			Excluded: st.Excluded,
		},
		Gaps:     reports,
		Baseline: w.baselineReport(cursor, found, now),
	}, nil
}
