package cases

import (
	"fmt"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var (
	weekStart = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	weekEnd   = weekStart.AddDate(0, 0, 7)
)

const weeklyOp = "GET /v1/guests/export"

func weeklyObservations(prefix string, n int, at time.Time) []observe.Observation {
	out := make([]observe.Observation, n)
	for i := range out {
		out[i] = observe.Observation{Source: "api", Service: "api", Environment: "production", Time: at, RequestID: fmt.Sprintf("%s-%d", prefix, i),
			Operation: weeklyOp, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: "key-1"}
	}
	return out
}

func (s *Store) mustRecord(t *testing.T, prefix string, n int, at time.Time) {
	t.Helper()
	if _, err := s.RecordObservations(ctx, "api", weeklyObservations(prefix, n, at), at); err != nil {
		t.Fatal(err)
	}
}

// The count takes the live requests that arrived in the period, with both
// edges right, once each and without a history import.
func TestReceivedBetween(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 1})
	if _, err := s.StartFeed(ctx, "api", "api", "production", "b", weekStart.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	s.mustRecord(t, "before", 3, weekStart.Add(-time.Millisecond))
	s.mustRecord(t, "first", 2, weekStart)
	s.mustRecord(t, "first", 2, weekStart)
	s.mustRecord(t, "hour", 4, weekStart.Add(time.Hour))
	s.mustRecord(t, "last", 5, weekEnd.Add(-time.Millisecond))
	s.mustRecord(t, "after", 7, weekEnd)
	h, err := s.ImportHistory(ctx, HistoryRequest{Scope: BaselineScope{Feed: "api", Bindings: []string{"b"}, PairedAt: weekStart.Add(-time.Hour)},
		Observations: weeklyObservations("old", 6, weekStart.AddDate(0, 0, -3)), Lines: 6, Hole: time.Hour, Actor: "jon"}, weekStart.AddDate(0, 0, 2))
	if err != nil || h.Stored != 6 {
		t.Fatalf("import = %+v, %v", h, err)
	}
	if n, err := s.ReceivedBetween(ctx, "api", weekStart, weekEnd); err != nil || n != 11 {
		t.Errorf("received = %d, %v; want 11", n, err)
	}
	if n, err := s.ReceivedBetween(ctx, "api", weekStart, weekStart.Add(90*time.Minute)); err != nil || n != 6 {
		t.Errorf("received in 90 minutes = %d, %v; want 6", n, err)
	}
	if n, err := s.ReceivedBetween(ctx, "other", weekStart, weekEnd); err != nil || n != 0 {
		t.Errorf("received from another feed = %d, %v", n, err)
	}
}

func TestFeedGapsBetween(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 1})
	if _, err := s.StartFeed(ctx, "api", "api", "production", "b", weekStart); err != nil {
		t.Fatal(err)
	}
	for _, g := range []struct {
		reason     string
		start, end time.Time
	}{
		{"ended_before", weekStart.Add(-2 * time.Hour), weekStart},
		{"into", weekStart.Add(-time.Hour), weekStart.Add(time.Hour)},
		{"open", weekStart.Add(2 * time.Hour), time.Time{}},
		{"inside", weekStart.Add(3 * time.Hour), weekStart.Add(4 * time.Hour)},
		{"after", weekEnd, weekEnd.Add(time.Hour)},
	} {
		if _, err := s.SaveFeedGap(ctx, FeedGap{Feed: "api", Reason: g.reason, Start: g.start, End: g.end}); err != nil {
			t.Fatal(err)
		}
	}
	gaps, total, err := s.FeedGapsBetween(ctx, "api", weekStart, weekEnd, 2)
	if err != nil || total != 3 || len(gaps) != 2 || gaps[0].Reason != "open" || gaps[1].Reason != "inside" {
		t.Errorf("gaps = %+v of %d, %v; want the open one first, then the newest of 3", gaps, total, err)
	}
}

// An open case gets the matches of many weeks. Only those of the period
// count, and a conflict leaves the count.
func TestWatchMatchesBetween(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 42})
	if _, err := s.StartFeed(ctx, "api", "api", "production", "b", weekStart.AddDate(0, 0, -20)); err != nil {
		t.Fatal(err)
	}
	w, err := s.AddWatch(ctx, detect.Watch{Source: "api", Service: "api", Environment: "production", Operation: weeklyOp}, 1, "jon",
		weekStart.AddDate(0, 0, -20))
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range []time.Time{weekStart.AddDate(0, 0, -10), weekStart.Add(-time.Minute), weekStart.Add(time.Minute), weekEnd.Add(-time.Minute), weekEnd} {
		s.mustRecord(t, fmt.Sprintf("m%d", i), 2, at)
		if _, err := s.EvaluateWatches(ctx, at, 100); err != nil {
			t.Fatal(err)
		}
	}
	after, err := s.LastObservationBefore(ctx, weekStart)
	if err != nil || after != 2 {
		t.Fatalf("last observation before = %d, %v; want 2, an hour before the start", after, err)
	}
	if n, err := s.WatchMatchesBetween(ctx, w.ID, after, weekStart, weekEnd); err != nil || n != 4 {
		t.Errorf("matches = %d, %v; want 4", n, err)
	}
	clash := weeklyObservations("m2", 1, weekStart.Add(time.Minute))
	clash[0].Status = 206
	if _, err := s.RecordObservations(ctx, "api", clash, weekStart.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.WatchMatchesBetween(ctx, w.ID, after, weekStart, weekEnd); err != nil || n != 3 {
		t.Errorf("matches after a conflict = %d, %v; want 3", n, err)
	}
	if n, err := s.LastObservationBefore(ctx, weekStart.AddDate(-1, 0, 0)); err != nil || n != 0 {
		t.Errorf("last observation before the first = %d, %v; want 0", n, err)
	}

	// The case of a watch without a question waits for a person.
	list, total, err := s.WaitingCases(ctx, 5)
	if err != nil || total != 1 || len(list) != 1 || list[0].ID != 42 || list[0].State != StateDetected {
		t.Errorf("waiting = %+v of %d, %v", list, total, err)
	}
	if _, err := s.Resolve(ctx, 42, "jon", "known", "", weekStart.AddDate(0, 0, 3)); err != nil {
		t.Fatal(err)
	}
	a, err := s.CasesBetween(ctx, weekStart, weekEnd, 5)
	if err != nil || a.Opened != 0 || a.OpenedWaiting != 0 || a.Resolved != 1 || a.Total != 1 || len(a.Cases) != 1 || a.Cases[0].ResolvedAt.IsZero() {
		t.Errorf("activity = %+v, %v; want one resolved case that opened earlier", a, err)
	}
	if _, total, _ := s.WaitingCases(ctx, 5); total != 0 {
		t.Errorf("waiting after the resolve = %d", total)
	}
}

func TestInvestigationsBetween(t *testing.T) {
	s := openedCase(t, Options{CaseIDStart: 42})
	c, ok, err := s.ClaimJob(ctx, minute.Add(2*time.Minute), time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	at := minute.Add(3 * time.Minute)
	if err := s.RecordJobResult(ctx, c, JobOutcome{Status: "reported", Verification: Rejected, State: StateNeedsHuman}, at); err != nil {
		t.Fatal(err)
	}
	if n, err := s.InvestigationsBetween(ctx, minute, at.Add(time.Second)); err != nil || n != (InvestigationCounts{Rejected: 1}) {
		t.Errorf("investigations = %+v, %v", n, err)
	}
	if n, err := s.InvestigationsBetween(ctx, minute, at); err != nil || n != (InvestigationCounts{}) {
		t.Errorf("investigations before the answer = %+v, %v", n, err)
	}

	s = openedCase(t, Options{CaseIDStart: 42})
	if c, _, err = s.ClaimJob(ctx, minute.Add(2*time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.FailJob(ctx, c, "status 503", "failed", at); err != nil {
		t.Fatal(err)
	}
	if n, err := s.InvestigationsBetween(ctx, minute, at.Add(time.Second)); err != nil || n != (InvestigationCounts{Failed: 1}) {
		t.Errorf("failed investigations = %+v, %v", n, err)
	}
}

func TestAlertsFailedSince(t *testing.T) {
	s := openedCase(t, Options{CaseIDStart: 42, Destination: "primary"})
	d, ok, err := s.ClaimDelivery(ctx, minute.Add(2*time.Minute), time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	at := minute.Add(3 * time.Minute)
	if err := s.MarkFailed(ctx, d, UnconfirmedDelivery+": no receipt", at); err != nil {
		t.Fatal(err)
	}
	list, total, err := s.AlertsFailedSince(ctx, minute, 5)
	if err != nil || total != 1 || len(list) != 1 || list[0].CaseID != "NW-42" || !list[0].At.Equal(at) || !list[0].MayHaveArrived {
		t.Errorf("failed alerts = %+v of %d, %v", list, total, err)
	}
	if _, total, _ := s.AlertsFailedSince(ctx, at.Add(time.Second), 5); total != 0 {
		t.Errorf("failed alerts later = %d, want 0", total)
	}
}
