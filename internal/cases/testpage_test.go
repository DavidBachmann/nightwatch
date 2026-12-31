package cases

import (
	"fmt"
	"testing"
	"time"
)

func TestQueueTestPageOpensNoIncident(t *testing.T) {
	s := openStore(t, demo)
	now := minute.Add(time.Hour)
	d, err := s.QueueTestPage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != KindTest || d.Status != DeliveryPending || d.Symptom != TestPageSymptom || d.IncidentID != 0 || d.CaseID() != "" {
		t.Errorf("test page = %+v", d)
	}
	if want := fmt.Sprintf("%s/test/%d/primary", d.InstallationID, d.ID); d.Key() != want || d.InstallationID == "" {
		t.Errorf("key = %q, want %q", d.Key(), want)
	}
	if n := count(t, s, "incidents"); n != 0 {
		t.Errorf("incidents = %d, want 0", n)
	}
	if n := count(t, s, "jobs"); n != 0 {
		t.Errorf("jobs = %d, want 0", n)
	}

	again, err := s.QueueTestPage(ctx, now.Add(time.Second))
	if err != nil || again.ID != d.ID {
		t.Errorf("second request while pending = %d, %v; want the pending page %d", again.ID, err, d.ID)
	}
}

func TestTestPageGoesThroughTheOutbox(t *testing.T) {
	s := openStore(t, demo)
	now := minute.Add(time.Hour)
	queued, err := s.QueueTestPage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, now, time.Minute)
	if err != nil || !ok || d.ID != queued.ID || d.Kind != KindTest {
		t.Fatalf("ClaimDelivery() = %+v, %v, %v; want the test page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_123"}, now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.TestPage(ctx, d.ID)
	if err != nil || !ok || got.Status != DeliveryAccepted || got.Provider != "resend" || got.ProviderRef != "re_123" || got.Attempts != 1 {
		t.Errorf("TestPage() = %+v, %v, %v", got, ok, err)
	}

	next, err := s.QueueTestPage(ctx, now.Add(time.Minute))
	if err != nil || next.ID == d.ID {
		t.Errorf("a request after the receipt = %d, %v; want a new test page", next.ID, err)
	}
}

func TestFailedTestPageLeavesHealthAlone(t *testing.T) {
	s := openStore(t, demo)
	now := minute.Add(time.Hour)
	if _, err := s.QueueTestPage(ctx, now); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.ClaimDelivery(ctx, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFailed(ctx, d, "invalid sender", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueTestPage(ctx, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	h, err := s.Health(ctx)
	if err != nil || h.FailedDeliveries != 0 || !h.OldestFailedDeliveryAt.IsZero() || !h.OldestPendingDeliveryAt.IsZero() {
		t.Errorf("Health() = %+v, %v; want no test page in it", h, err)
	}
}

func TestTestPageIgnoresOtherKinds(t *testing.T) {
	s := openedCase(t, demo)
	pages, err := s.Deliveries(ctx)
	if err != nil || len(pages) == 0 {
		t.Fatalf("Deliveries() = %d, %v; want the case's page", len(pages), err)
	}
	if _, ok, err := s.TestPage(ctx, pages[0].ID); err != nil || ok {
		t.Errorf("TestPage(case page) = %v, %v; want not found", ok, err)
	}
	if _, ok, err := s.TestPage(ctx, 999); err != nil || ok {
		t.Errorf("TestPage(999) = %v, %v; want not found", ok, err)
	}
}
