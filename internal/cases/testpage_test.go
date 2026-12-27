package cases

import (
	"database/sql"
	"fmt"
	"path/filepath"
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

// Migration 0004 copies the deliveries table. Pages and exports keep every
// column, and the table then takes a test page.
func TestMigrationKeepsDeliveries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	ts := formatTime(minute)
	stmts := []string{}
	for _, name := range []string{"0001_init.sql", "0002_dispatch.sql", "0003_confidence_payload.sql"} {
		script, err := migrationFiles.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		stmts = append(stmts, string(script))
	}
	stmts = append(stmts,
		"PRAGMA user_version = 3",
		`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
			first_seen, last_seen, opened_at, updated_at)
			VALUES (42, 'analytics', 'demo', 'analytics-sync', 'cred-17', 'integration_read_surge', 'critical',
			'resolved', '`+ts+`', '`+ts+`', '`+ts+`', '`+ts+`')`,
		`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at,
			case_link, attempts, next_try, provider, provider_ref, created_at, updated_at)
			VALUES (5, 42, 1, 'primary', 'accepted', 'critical', 'surge', '`+ts+`', 'https://x/cases/NW-42', 2,
			'`+ts+`', 'resend', 're_1', '`+ts+`', '`+ts+`')`,
		`INSERT INTO deliveries (id, incident_id, update_no, kind, destination, severity, symptom, observed_at,
			case_link, next_try, payload, created_at, updated_at)
			VALUES (6, 42, 2, 'export', 'primary', 'critical', 'resolved', '`+ts+`', 'https://x/cases/NW-42',
			'`+ts+`', X'6361736520', '`+ts+`', '`+ts+`')`,
	)
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%.60s: %v", stmt, err)
		}
	}
	db.Close()

	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	all, err := s.Deliveries(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("Deliveries() = %d, %v; want 2", len(all), err)
	}
	if p := all[0]; p.ID != 5 || p.IncidentID != 42 || p.Kind != KindPage || p.Status != DeliveryAccepted || p.Attempts != 2 || p.ProviderRef != "re_1" {
		t.Errorf("page after migration = %+v", p)
	}
	var payload []byte
	if err := s.db.QueryRowContext(ctx, `SELECT payload FROM deliveries WHERE id = 6`).Scan(&payload); err != nil || string(payload) != "case " {
		t.Errorf("export payload after migration = %q, %v", payload, err)
	}
	if all[1].Kind != KindExport {
		t.Errorf("export after migration = %+v", all[1])
	}
	if _, err := s.QueueTestPage(ctx, minute.Add(time.Hour)); err != nil {
		t.Errorf("QueueTestPage() after migration: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom,
		observed_at, case_link, next_try, created_at, updated_at)
		VALUES (NULL, 1, 'page', 'primary', '', 'x', ?, '', ?, ?, ?)`, ts, ts, ts, ts); err == nil {
		t.Error("a page without an incident was accepted")
	}
}
