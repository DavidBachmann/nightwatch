package cases

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func TestFeedStatusRoundTrip(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)

	st, err := s.StartFeed(ctx, "api", "fictionalco-api", "production", "binding-1", at)
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "api" || st.FlyApp != "fictionalco-api" || st.Environment != "production" || st.Binding != "binding-1" ||
		!st.PairedAt.Equal(at) || st.Connected || !st.LastMessageAt.IsZero() {
		t.Fatalf("new feed = %+v", st)
	}

	st.Connected = true
	st.LastCheckAt, st.LastMessageAt = at.Add(time.Second), at.Add(2*time.Second)
	st.FirstVerifiedAt, st.LastFieldRejectAt = at.Add(3*time.Second), at.Add(5*time.Second)
	st.LastError = "disconnected"
	st.Messages, st.Stored, st.Duplicates, st.Conflicts, st.Ignored, st.Rejected, st.FieldRejects, st.OtherApps, st.Dropped = 10, 6, 1, 2, 2, 1, 1, 3, 4
	if err := s.SaveFeedStatus(ctx, st); err != nil {
		t.Fatal(err)
	}
	again, err := s.StartFeed(ctx, "api", "fictionalco-api", "production", "binding-1", at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if again != st {
		t.Errorf("restarted feed = %+v, want %+v", again, st)
	}
	list, err := s.FeedStatuses(ctx)
	if err != nil || len(list) != 1 || list[0] != st {
		t.Errorf("FeedStatuses = %+v, %v", list, err)
	}

	if err := s.SaveFeedStatus(ctx, FeedStatus{Name: "missing", FlyApp: "x"}); err == nil {
		t.Error("saved the status of a feed that never started")
	}
}

func TestFeedWithAnotherBindingStartsAgain(t *testing.T) {
	for _, tc := range []struct{ name, app, env, binding string }{
		{"another app", "new-api", "production", "binding-1"},
		{"another environment", "old-api", "staging", "binding-1"},
		{"another mapping or routes", "old-api", "production", "binding-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, Options{})
			ctx := context.Background()
			at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
			st, err := s.StartFeed(ctx, "api", "old-api", "production", "binding-1", at)
			if err != nil {
				t.Fatal(err)
			}
			st.FirstVerifiedAt, st.Stored = at, 5
			if err := s.SaveFeedStatus(ctx, st); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SaveFeedGap(ctx, FeedGap{Feed: "api", Reason: "disconnected", Start: at}); err != nil {
				t.Fatal(err)
			}

			moved, err := s.StartFeed(ctx, "api", tc.app, tc.env, tc.binding, at.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if moved.FlyApp != tc.app || moved.Environment != tc.env || moved.Binding != tc.binding ||
				!moved.FirstVerifiedAt.IsZero() || moved.Stored != 0 || !moved.PairedAt.Equal(at.Add(time.Hour)) {
				t.Errorf("feed after the pairing changed = %+v; nothing about the old pairing may verify the new one", moved)
			}
			if gaps, err := s.FeedGaps(ctx, "api", 10); err != nil || len(gaps) != 1 {
				t.Errorf("gaps after the pairing changed = %+v, %v; history must stay", gaps, err)
			}
			if err := s.SaveFeedStatus(ctx, st); err == nil {
				t.Error("saved a record under the old pairing")
			}
		})
	}
}

func TestCheckObservation(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	o := observe.Observation{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production", Time: at,
		RequestID: "r1", Operation: "GET /v1/items/:id/export.csv", Status: 200, Outcome: observe.OutcomeSuccess}
	paired := at.Add(-time.Hour)
	if ok, err := s.CheckObservation(ctx, "api", paired, o); err != nil || ok {
		t.Errorf("check before the write = %v, %v", ok, err)
	}
	if _, err := s.RecordObservations(ctx, "api", []observe.Observation{o}, at); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CheckObservation(ctx, "api", paired, o); err != nil || !ok {
		t.Errorf("check after the write = %v, %v", ok, err)
	}
	if ok, err := s.CheckObservation(ctx, "api", at, o); err != nil || !ok {
		t.Errorf("check of a row received at the pairing's start = %v, %v", ok, err)
	}
	if ok, _ := s.CheckObservation(ctx, "api", at.Add(time.Millisecond), o); ok {
		t.Error("a row received before the pairing passed the check")
	}
	if ok, _ := s.CheckObservation(ctx, "other", paired, o); ok {
		t.Error("a row of another feed passed the check")
	}
	staging := o
	staging.Environment = "staging"
	if ok, _ := s.CheckObservation(ctx, "api", paired, staging); ok {
		t.Error("a staging copy passed the check")
	}
	if _, err := s.RecordObservations(ctx, "api", []observe.Observation{staging}, at); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.CheckObservation(ctx, "api", paired, o); ok {
		t.Error("an observation marked as a conflict passed the check")
	}
}

func TestRecordDeliveryReportsFreshRows(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	obs := func(id, op string) observe.Observation {
		return observe.Observation{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production", Time: at,
			RequestID: id, Operation: op, Status: 200, Outcome: observe.OutcomeSuccess}
	}
	old := obs("old", "GET /v1/items/:id")
	if _, fresh, err := s.RecordDelivery(ctx, "api", []observe.Observation{old}, at); err != nil || len(fresh) != 1 {
		t.Fatalf("first delivery: fresh %v, err %v", fresh, err)
	}

	batch := []observe.Observation{old, obs("new", "GET /v1/items/:id"), obs("old", "GET /v1/items/:id/export.csv")}
	later := at.Add(time.Minute)
	res, fresh, err := s.RecordDelivery(ctx, "api", batch, later)
	if err != nil || res != (RecordResult{Stored: 1, Duplicates: 1, Conflicts: 1}) || fmt.Sprint(fresh) != "[1]" {
		t.Errorf("mixed delivery = %+v, fresh %v, err %v; only the new row is fresh", res, fresh, err)
	}
	// A retry with the same receipt time finds its own rows as fresh
	// duplicates; the replay of the older delivery stays not fresh.
	res, fresh, err = s.RecordDelivery(ctx, "api", batch[:2], later)
	if err != nil || res != (RecordResult{Duplicates: 2}) || fmt.Sprint(fresh) != "[1]" {
		t.Errorf("retried delivery = %+v, fresh %v, err %v", res, fresh, err)
	}
	if r, err := s.RecordObservations(ctx, "api", batch[:2], later); err != nil || r != (RecordResult{Duplicates: 2}) {
		t.Errorf("RecordObservations = %+v, %v", r, err)
	}
}

func TestRetriedConflictIsLoggedOnce(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	o := observe.Observation{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production", Time: at,
		RequestID: "r1", Operation: "GET /v1/items/:id", Status: 200, Outcome: observe.OutcomeSuccess}
	if _, err := s.RecordObservations(ctx, "api", []observe.Observation{o}, at); err != nil {
		t.Fatal(err)
	}
	export := o
	export.Operation = "GET /v1/items/:id/export.csv"
	for range 2 {
		res, err := s.RecordObservations(ctx, "api", []observe.Observation{export}, at.Add(time.Second))
		if err != nil || res.Conflicts != 1 {
			t.Fatalf("retried conflicting delivery = %+v, %v", res, err)
		}
	}
	if n := count(t, s, "observation_conflicts"); n != 1 {
		t.Errorf("conflict log rows after a retry = %d, want 1", n)
	}
	if _, err := s.RecordObservations(ctx, "api", []observe.Observation{export}, at.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "observation_conflicts"); n != 2 {
		t.Errorf("conflict log rows after a later delivery = %d, want 2", n)
	}
}

func TestFeedGaps(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	if _, err := s.StartFeed(ctx, "api", "fictionalco-api", "production", "b", at); err != nil {
		t.Fatal(err)
	}
	lost := int64(7)
	for i, g := range []FeedGap{
		{Feed: "api", Reason: "disconnected", Start: at, End: at.Add(time.Minute)},
		{Feed: "api", Reason: "queue_full", Start: at.Add(2 * time.Minute), End: at.Add(3 * time.Minute), Lost: &lost},
		{Feed: "api", Reason: "collector_stopped", Start: at.Add(4 * time.Minute)},
		{Feed: "api", Reason: "disconnected", Start: at.Add(5 * time.Minute), End: at.Add(6 * time.Minute)},
	} {
		if _, err := s.SaveFeedGap(ctx, g); err != nil {
			t.Fatalf("gap %d: %v", i, err)
		}
	}

	// Two gaps that start in the same millisecond stay two gaps.
	first, second := int64(3), int64(4)
	sameStart := at.Add(7 * time.Minute)
	id1, err := s.SaveFeedGap(ctx, FeedGap{Feed: "api", Reason: "write_failed", Start: sameStart, Lost: &first})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.SaveFeedGap(ctx, FeedGap{Feed: "api", Reason: "write_failed", Start: sameStart, End: sameStart, Lost: &second})
	if err != nil || id1 == id2 {
		t.Fatalf("two gaps at one start: ids %d and %d, err %v", id1, id2, err)
	}
	// Saving with an ID closes that gap in place.
	more := int64(5)
	if id, err := s.SaveFeedGap(ctx, FeedGap{ID: id1, Feed: "api", Reason: "write_failed", Start: sameStart, End: at.Add(8 * time.Minute), Lost: &more}); err != nil || id != id1 {
		t.Fatalf("update by ID = %d, %v", id, err)
	}
	if _, err := s.SaveFeedGap(ctx, FeedGap{ID: id1, Feed: "other", Reason: "write_failed", Start: sameStart}); err == nil {
		t.Error("updated a gap through another feed")
	}

	gaps, err := s.FeedGaps(ctx, "api", 3)
	if err != nil {
		t.Fatal(err)
	}
	var reasons []string
	for _, g := range gaps {
		reasons = append(reasons, g.Reason)
	}
	// The open gap stays however old it is; closed ones are the newest three.
	if len(gaps) != 4 || gaps[0].Reason != "write_failed" || gaps[1].Reason != "write_failed" ||
		gaps[2].Reason != "disconnected" || gaps[3].Reason != "collector_stopped" {
		t.Fatalf("gaps = %v", reasons)
	}
	byID := map[int64]FeedGap{gaps[0].ID: gaps[0], gaps[1].ID: gaps[1]}
	if g := byID[id1]; g.Open() || g.Lost == nil || *g.Lost != 5 || !g.End.Equal(at.Add(8*time.Minute)) {
		t.Errorf("updated gap = %+v", g)
	}
	if g := byID[id2]; g.Lost == nil || *g.Lost != 4 {
		t.Errorf("second gap = %+v", g)
	}
	if !gaps[3].Open() || gaps[2].Lost != nil {
		t.Errorf("gaps = %+v", gaps)
	}
}

func TestLastPage(t *testing.T) {
	s := openStore(t, demo)
	at := minute.Add(70 * time.Second)
	if _, found, err := s.LastPage(ctx); err != nil || found {
		t.Fatalf("last page with an empty outbox = %v, %v", found, err)
	}
	if _, err := s.QueueTestPage(ctx, at); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.LastPage(ctx); found {
		t.Error("a test page counted as the last page")
	}
	if _, found, err := s.LastAcceptedPage(ctx); err != nil || found {
		t.Errorf("last accepted page before any acceptance = %v, %v", found, err)
	}

	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), at, fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
	p, found, err := s.LastPage(ctx)
	if err != nil || !found || p.CaseID != "NW-42" || p.Status != DeliveryPending || !p.At.Equal(at) {
		t.Errorf("last page while pending = %+v, %v, %v", p, found, err)
	}
	// The test page was queued first, so the next claim takes it; the
	// incident page comes after.
	for i := range 2 {
		d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Minute), time.Minute)
		if err != nil || !ok {
			t.Fatalf("ClaimDelivery() = %v, %v", ok, err)
		}
		accepted := at.Add(time.Minute + time.Duration(i)*time.Second)
		if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "email-1"}, accepted); err != nil {
			t.Fatal(err)
		}
		wantCase := map[int]string{0: "", 1: "NW-42"}[i]
		if p, found, err := s.LastAcceptedPage(ctx); err != nil || !found || p.CaseID != wantCase || p.Status != DeliveryAccepted ||
			p.Attempts != 1 || !p.At.Equal(accepted) {
			t.Errorf("last accepted page after acceptance %d = %+v, %v, %v; want case %q at %s", i+1, p, found, err, wantCase, accepted)
		}
	}
	p, found, err = s.LastPage(ctx)
	if err != nil || !found || p.Status != DeliveryAccepted || p.Attempts != 1 || !p.At.Equal(at.Add(time.Minute+time.Second)) {
		t.Errorf("last page after acceptance = %+v, %v, %v", p, found, err)
	}
}
