package cases

import (
	"context"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var observedAt = time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)

func liveRead(id, operation string, at time.Time) observe.Observation {
	return observe.Observation{Source: "api", Service: "api", Environment: "production", Time: at, RequestID: id,
		Operation: operation, Status: 200, Outcome: observe.OutcomeSuccess, Region: "fra", Instance: "i1", CredentialRef: "key_1"}
}

func TestRecordObservationsCountsRepeatsOnce(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	rows := 100
	export := liveRead("r1", "GET /v1/items/:id/export.csv", observedAt)
	export.TenantRef, export.Rows, export.RecordRefs = "t_1", &rows, []string{}
	denied := liveRead("r2", "GET /v1/items/:id", observedAt.Add(time.Second))
	denied.Status, denied.Outcome, denied.Arrived = 403, observe.OutcomeDenied, observedAt.Add(2*time.Second)

	r, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{export, denied}, observedAt.Add(3*time.Second))
	if err != nil || r != (RecordResult{Stored: 2}) {
		t.Fatalf("first delivery: %+v, err %v", r, err)
	}
	// A replay after a restart arrives later, through another transport.
	replay := export
	replay.Arrived = observedAt.Add(9 * time.Second)
	r, err = s.RecordObservations(ctx, "api-feed", []observe.Observation{replay}, observedAt.Add(10*time.Second))
	if err != nil || r != (RecordResult{Duplicates: 1}) {
		t.Fatalf("replayed delivery: %+v, err %v", r, err)
	}

	got, err := s.ObservationsSince(ctx, 0, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("read back %d observations, err %v", len(got), err)
	}
	first, second := got[0], got[1]
	if first.Feed != "api-feed" || first.Operation != export.Operation || first.Rows == nil || *first.Rows != 100 ||
		first.RecordRefs == nil || len(first.RecordRefs) != 0 || !first.Time.Equal(observedAt) || !first.Arrived.IsZero() || first.Conflict {
		t.Errorf("first observation = %+v", first)
	}
	if second.Outcome != observe.OutcomeDenied || second.Rows != nil || second.RecordRefs != nil || !second.Arrived.Equal(observedAt.Add(2*time.Second)) {
		t.Errorf("second observation = %+v", second)
	}
	if later, err := s.ObservationsSince(ctx, first.ID, 10); err != nil || len(later) != 1 || later[0].ID != second.ID {
		t.Errorf("cursor after the first: %v, %v", later, err)
	}
}

// The same trusted ID on an ordinary read and on an export is a conflict in
// either order: Nightwatch cannot tell which copy is true, so the stored
// observation is marked and both deliveries stay out of definitive counts.
func TestRecordObservationsMarksConflictsInEitherOrder(t *testing.T) {
	ordinary := liveRead("r7", "GET /v1/items/:id", observedAt)
	export := liveRead("r7", "GET /v1/items/:id/export.csv", observedAt)
	for name, order := range map[string][]observe.Observation{
		"ordinary first": {ordinary, export},
		"export first":   {export, ordinary},
	} {
		t.Run(name, func(t *testing.T) {
			s := openStore(t, Options{})
			ctx := context.Background()
			if r, err := s.RecordObservations(ctx, "api-feed", order[:1], observedAt); err != nil || r.Stored != 1 {
				t.Fatalf("first copy: %+v, %v", r, err)
			}
			r, err := s.RecordObservations(ctx, "api-feed", order[1:], observedAt.Add(time.Second))
			if err != nil || r != (RecordResult{Conflicts: 1}) {
				t.Fatalf("second copy: %+v, %v", r, err)
			}
			got, err := s.ObservationsSince(ctx, 0, 10)
			if err != nil || len(got) != 1 || !got[0].Conflict {
				t.Fatalf("stored = %+v, err %v; want one observation marked as a conflict", got, err)
			}
			var logged int
			if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM observation_conflicts WHERE key = ?`, ordinary.Key()).Scan(&logged); err != nil || logged != 1 {
				t.Errorf("logged conflicts = %d, err %v", logged, err)
			}
		})
	}
}
