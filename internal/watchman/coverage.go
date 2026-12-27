package watchman

import (
	"context"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/feed"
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

// CoverageResponse answers GET /v1/coverage: what Watchman can see of each
// paired feed.
type CoverageResponse struct {
	Feeds []FeedCoverage `json:"feeds"`
	// LastPage is the latest incident page in the outbox, or nil before
	// the first one. Test pages and case file exports do not count.
	LastPage *PageReport `json:"last_page"`
	// DeliveryWarnings lists the watches whose pages the outbox holds, or
	// would hold, until an operator approves their recipients again.
	DeliveryWarnings []WatchDeliveryWarning `json:"delivery_warnings"`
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
}

// GapReport is a period in which the feed may have lost lines. End is nil
// while the gap is open, and Lost is nil when the count is unknown.
type GapReport struct {
	Reason string     `json:"reason"`
	Start  time.Time  `json:"start"`
	End    *time.Time `json:"end"`
	Lost   *int64     `json:"lost"`
}

func (w *Watchman) handleCoverage(rw http.ResponseWriter, r *http.Request) {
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
func (w *Watchman) coverage(ctx context.Context) (CoverageResponse, error) {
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
		if dw := deliveryWarning(wa, wa.DeliveryWarning(), wa.PendingPages, wa.PendingCaseFiles); dw != nil {
			resp.DeliveryWarnings = append(resp.DeliveryWarnings, WatchDeliveryWarning{WatchID: wa.WatchID(), DeliveryWarning: *dw})
		}
	}
	byName := map[string]cases.FeedStatus{}
	for _, st := range statuses {
		byName[st.Name] = st
	}
	now := w.clock.Now()
	for _, f := range w.feeds {
		binding, _ := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
		st, ok := byName[f.Name]
		if !ok || binding == "" || st.FlyApp != f.FlyApp || st.Environment != f.Environment || st.Binding != binding {
			st = cases.FeedStatus{Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment}
		}
		gaps, err := w.store.FeedGaps(ctx, f.Name, maxClosedGaps)
		if err != nil {
			return CoverageResponse{}, err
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
		resp.Feeds = append(resp.Feeds, FeedCoverage{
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
			},
			Gaps: reports,
		})
	}
	return resp, nil
}
