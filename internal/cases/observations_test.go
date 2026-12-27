package cases

import (
	"context"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func TestRecordObservationsCountsRepeatsOnce(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	rows := 100
	obs := []observe.Observation{
		{Source: "api", Service: "api", Environment: "production", Time: at, RequestID: "r1",
			Operation: "GET /v1/items/:id/export.csv", Status: 200, Outcome: observe.OutcomeSuccess,
			Region: "fra", Instance: "i1", CredentialRef: "key_1", TenantRef: "t_1", Rows: &rows, RecordRefs: []string{}},
		{Source: "api", Service: "api", Environment: "production", Time: at.Add(time.Second), RequestID: "r2",
			Operation: "GET /v1/items/:id", Status: 403, Outcome: observe.OutcomeDenied, Arrived: at.Add(2 * time.Second)},
	}
	stored, dups, err := s.RecordObservations(ctx, "api-feed", obs, at.Add(3*time.Second))
	if err != nil || stored != 2 || dups != 0 {
		t.Fatalf("first delivery: stored %d, duplicates %d, err %v", stored, dups, err)
	}
	stored, dups, err = s.RecordObservations(ctx, "api-feed", obs[:1], at.Add(4*time.Second))
	if err != nil || stored != 0 || dups != 1 {
		t.Fatalf("retried delivery: stored %d, duplicates %d, err %v", stored, dups, err)
	}

	got, err := s.ObservationsSince(ctx, 0, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("read back %d observations, err %v", len(got), err)
	}
	first, second := got[0], got[1]
	if first.Feed != "api-feed" || first.Operation != obs[0].Operation || first.Rows == nil || *first.Rows != 100 ||
		first.RecordRefs == nil || len(first.RecordRefs) != 0 || !first.Time.Equal(at) || !first.Arrived.IsZero() {
		t.Errorf("first observation = %+v", first)
	}
	if second.Outcome != observe.OutcomeDenied || second.Rows != nil || second.RecordRefs != nil || !second.Arrived.Equal(at.Add(2*time.Second)) {
		t.Errorf("second observation = %+v", second)
	}
	if later, err := s.ObservationsSince(ctx, first.ID, 10); err != nil || len(later) != 1 || later[0].ID != second.ID {
		t.Errorf("cursor after the first: %v, %v", later, err)
	}
}
