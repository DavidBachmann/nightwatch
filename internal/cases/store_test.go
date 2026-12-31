package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

var (
	ctx    = context.Background()
	minute = time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	cred   = detect.CredentialKey{Service: "analytics", Environment: "demo", IntegrationRef: "analytics-sync", CredentialRef: "cred-17"}
	demo   = Options{CaseIDStart: 42, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases/"}
)

func openStore(t *testing.T, opts Options) *Store {
	t.Helper()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "nightwatch.db"), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func count(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func read(id string, at time.Time, region, outcome string) ingest.Event {
	return ingest.Event{
		Source: "access-audit", EventID: id, ObservedAt: at, Kind: ingest.KindReadCompleted,
		Service: cred.Service, Environment: cred.Environment, IntegrationRef: cred.IntegrationRef,
		CredentialRef: cred.CredentialRef, RequestRef: "req-" + id, RegionRef: region, Outcome: outcome,
	}
}

func reads(prefix string, n int, at time.Time, region string) []ingest.Event {
	out := make([]ingest.Event, n)
	for i := range out {
		out[i] = read(fmt.Sprintf("%s-%d", prefix, i), at.Add(time.Duration(i)*time.Millisecond), region, "success")
	}
	return out
}

func ingestAll(t *testing.T, s *Store, events []ingest.Event, at time.Time) IngestResult {
	t.Helper()
	res, err := s.IngestEvents(ctx, events, at)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func fire(signal detect.Signal) Rule {
	return func(detect.Window) Verdict { return Verdict{Signal: signal} }
}

func never(detect.Window) Verdict { return Verdict{} }

func auditActions(t *testing.T, s *Store) string {
	t.Helper()
	rows, err := s.db.QueryContext(ctx, "SELECT action FROM audit ORDER BY sequence")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a)
	}
	return strings.Join(actions, " ")
}

func windowID(t *testing.T, s *Store, start time.Time) int64 {
	t.Helper()
	ids, err := s.PendingWindows(ctx, start, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		w, _, err := loadWindow(ctx, s.db, id)
		if err != nil {
			t.Fatal(err)
		}
		if w.MinuteStart.Equal(start) {
			return id
		}
	}
	t.Fatalf("no pending window at %v", start)
	return 0
}

func TestOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	ingestAll(t, s, reads("a", 1, minute, "region-1"), minute)
	s.Close()

	s, err = Open(ctx, path, demo)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	var mode string
	var version, fk int
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || version != latestVersion(t) || fk != 1 {
		t.Errorf("journal_mode=%s user_version=%d foreign_keys=%d, want wal %d 1", mode, version, fk, latestVersion(t))
	}
	if n := count(t, s, "events"); n != 1 {
		t.Errorf("events after reopen = %d, want 1", n)
	}
}

func TestIngestEvents(t *testing.T) {
	s := openStore(t, demo)
	received := minute.Add(30 * time.Second)

	first := []ingest.Event{
		read("e1", minute.Add(1*time.Second), "region-1", "success"),
		read("e2", minute.Add(2*time.Second), "region-3", "success"),
		read("e2", minute.Add(2*time.Second), "region-3", "success"),
		read("e3", minute.Add(3*time.Second), "region-9", "denied"),
		{Source: "access-audit", EventID: "hb-1", ObservedAt: minute, Kind: ingest.KindHeartbeat, Service: "analytics", Environment: "demo"},
	}
	if got := ingestAll(t, s, first, received); got != (IngestResult{Accepted: 4, Duplicates: 1}) {
		t.Errorf("first batch = %+v, want 4 accepted and 1 duplicate", got)
	}
	again := []ingest.Event{
		read("e1", minute.Add(1*time.Second), "region-1", "success"),
		read("e4", minute.Add(4*time.Second), "region-1", "success"),
	}
	if got := ingestAll(t, s, again, received); got != (IngestResult{Accepted: 1, Duplicates: 1}) {
		t.Errorf("second batch = %+v, want 1 accepted and 1 duplicate", got)
	}

	w, ok, err := s.Window(ctx, cred, minute)
	if err != nil || !ok {
		t.Fatalf("Window() = %v, %v", ok, err)
	}
	if w.Reads != 3 {
		t.Errorf("reads = %d, want 3 (duplicates and failed reads do not count)", w.Reads)
	}
	if strings.Join(w.Regions, ",") != "region-1,region-3" {
		t.Errorf("regions = %v, want region-1 and region-3", w.Regions)
	}
	if n := count(t, s, "events"); n != 5 {
		t.Errorf("stored events = %d, want 5", n)
	}
	var heartbeat string
	if err := s.db.QueryRowContext(ctx, "SELECT last_heartbeat_at FROM collectors WHERE source = 'access-audit'").Scan(&heartbeat); err != nil {
		t.Fatal(err)
	}
	if heartbeat != formatTime(received) {
		t.Errorf("last heartbeat = %s, want %s", heartbeat, formatTime(received))
	}
	h, err := s.Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !h.LastEventAt.Equal(received) || !h.OldestPendingDeliveryAt.IsZero() {
		t.Errorf("health = %+v", h)
	}
}

func TestPendingWindowsOnlyComplete(t *testing.T) {
	s := openStore(t, demo)
	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
	ingestAll(t, s, reads("b", 3, minute.Add(time.Minute), "region-1"), minute)

	ids, err := s.PendingWindows(ctx, minute.Add(-time.Millisecond), 10)
	if err != nil || len(ids) != 0 {
		t.Errorf("before completion: %v, %v; want none", ids, err)
	}
	ids, err = s.PendingWindows(ctx, minute, 10)
	if err != nil || len(ids) != 1 {
		t.Errorf("first window complete: %v, %v; want one", ids, err)
	}

	if _, err := s.EvaluateWindow(ctx, ids[0], minute, never); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.PendingWindows(ctx, minute, 10); len(ids) != 0 {
		t.Errorf("evaluated window is still pending")
	}
	ingestAll(t, s, []ingest.Event{read("late", minute.Add(59*time.Second), "region-1", "success")}, minute.Add(3*time.Minute))
	if ids, _ := s.PendingWindows(ctx, minute, 10); len(ids) != 1 {
		t.Errorf("late event did not make its window pending again")
	}
}

func TestEvaluateWindowCritical(t *testing.T) {
	s := openStore(t, demo)
	now := minute.Add(70 * time.Second)
	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)

	ev, err := s.EvaluateWindow(ctx, windowID(t, s, minute), now, fire(detect.ReadSurge))
	if err != nil {
		t.Fatal(err)
	}
	inc := ev.Incident
	if !ev.Opened || inc.CaseID() != "NW-42" || inc.Severity != detect.Critical || inc.State != StateInvestigating {
		t.Fatalf("evaluation = %+v, want NW-42 opened, critical and investigating", ev)
	}

	jobs, err := s.PendingJobs(ctx, 10)
	if err != nil || len(jobs) != 1 || jobs[0].Step != StepInvestigate || jobs[0].IncidentID != 42 {
		t.Errorf("jobs = %+v, %v; want one investigate job for NW-42", jobs, err)
	}

	ds, err := s.Deliveries(ctx)
	if err != nil || len(ds) != 1 {
		t.Fatalf("deliveries = %+v, %v; want one", ds, err)
	}
	d := ds[0]
	if d.Key() != s.installationID+"/NW-42/1/primary" || d.Status != DeliveryPending || !d.NextTry.Equal(now) ||
		d.CaseLink != "https://nightwatch.example/cases/NW-42" || !d.ObservedAt.Equal(minute.Add(time.Minute)) ||
		d.Symptom != "analytics: 3 successful reads with one key in one minute. An investigation runs." {
		t.Errorf("delivery = %+v", d)
	}

	// A later firing window updates the active incident and pages no one.
	later := minute.Add(time.Minute)
	ingestAll(t, s, reads("b", 3, later, "region-1"), later)
	ev, err = s.EvaluateWindow(ctx, windowID(t, s, later), now.Add(time.Minute), fire(detect.ReadSurge))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Opened || ev.Incident.ID != 42 || ev.Incident.Version != 2 ||
		!ev.Incident.FirstSeen.Equal(minute) || !ev.Incident.LastSeen.Equal(later) {
		t.Errorf("second firing = %+v, want NW-42 updated to version 2", ev)
	}
	for table, want := range map[string]int{"incidents": 1, "jobs": 1, "deliveries": 1, "incident_windows": 2} {
		if n := count(t, s, table); n != want {
			t.Errorf("%s = %d, want %d", table, n, want)
		}
	}
	if got, want := auditActions(t, s), "incident.opened job.queued page.queued incident.updated"; got != want {
		t.Errorf("audit actions = %q, want %q", got, want)
	}
}

func TestEvaluateWindowModerate(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://x"})
	ingestAll(t, s, reads("a", 3, minute, "region-3"), minute)
	ev, err := s.EvaluateWindow(ctx, windowID(t, s, minute), minute, fire(detect.UnusualActivity))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Incident.CaseID() != "NW-1" || ev.Incident.Severity != detect.Moderate || ev.Incident.State != StateTriaging {
		t.Errorf("incident = %+v, want NW-1 moderate triaging", ev.Incident)
	}
	jobs, _ := s.PendingJobs(ctx, 10)
	if len(jobs) != 1 || jobs[0].Step != StepTriage {
		t.Errorf("jobs = %+v, want one triage job", jobs)
	}
	if n := count(t, s, "deliveries"); n != 0 {
		t.Errorf("deliveries = %d, want no page", n)
	}
}

func TestCaseIDsCountFromStart(t *testing.T) {
	s := openStore(t, demo)
	ingestAll(t, s, reads("a", 1, minute, "region-1"), minute)
	ingestAll(t, s, reads("b", 1, minute.Add(time.Minute), "region-1"), minute)
	first, err := s.EvaluateWindow(ctx, windowID(t, s, minute), minute, fire(detect.ReadSurge))
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.EvaluateWindow(ctx, windowID(t, s, minute.Add(time.Minute)), minute, fire(detect.UnusualActivity))
	if err != nil {
		t.Fatal(err)
	}
	if first.Incident.CaseID() != "NW-42" || second.Incident.CaseID() != "NW-43" {
		t.Errorf("case IDs = %s, %s; want NW-42, NW-43", first.Incident.CaseID(), second.Incident.CaseID())
	}
}

func TestFiringRollsBackAsOneTransaction(t *testing.T) {
	s := openStore(t, demo)
	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
	id := windowID(t, s, minute)

	// The delivery is the last write of a firing, so failing it proves the
	// incident, job, window link and audit rows roll back with it.
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_delivery BEFORE INSERT ON deliveries
		BEGIN SELECT RAISE(ABORT, 'injected delivery failure'); END`); err != nil {
		t.Fatal(err)
	}
	_, err := s.EvaluateWindow(ctx, id, minute, fire(detect.ReadSurge))
	if err == nil || !strings.Contains(err.Error(), "injected delivery failure") {
		t.Fatalf("EvaluateWindow() error = %v, want the injected failure", err)
	}
	for _, table := range []string{"incidents", "jobs", "deliveries", "incident_windows", "audit"} {
		if n := count(t, s, table); n != 0 {
			t.Errorf("%s = %d after rollback, want 0", table, n)
		}
	}
	if ids, _ := s.PendingWindows(ctx, minute, 10); len(ids) != 1 {
		t.Error("window is no longer pending after rollback")
	}

	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_delivery`); err != nil {
		t.Fatal(err)
	}
	ev, err := s.EvaluateWindow(ctx, id, minute, fire(detect.ReadSurge))
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Opened || ev.Incident.CaseID() != "NW-42" {
		t.Errorf("retry after rollback = %+v, want NW-42 opened", ev)
	}
}

// queuePage fires a surge for minute at queued and returns the store.
func queuePage(t *testing.T, queued time.Time) *Store {
	t.Helper()
	s := openStore(t, demo)
	ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), queued, fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOutbox(t *testing.T) {
	queued := minute.Add(70 * time.Second)
	s := queuePage(t, queued)
	lease := time.Minute

	claim := func(at time.Time) (Delivery, bool) {
		t.Helper()
		d, ok, err := s.ClaimDelivery(ctx, at, lease)
		if err != nil {
			t.Fatal(err)
		}
		return d, ok
	}

	first, ok := claim(queued)
	if !ok || first.Attempts != 1 || !first.NextTry.Equal(queued.Add(lease)) {
		t.Fatalf("first claim = %+v, %v", first, ok)
	}
	if _, ok := claim(queued); ok {
		t.Error("a claimed delivery was claimed again inside its lease")
	}
	second, ok := claim(queued.Add(lease))
	if !ok || second.Attempts != 2 {
		t.Fatalf("an abandoned claim did not become due when its lease ran out: %+v, %v", second, ok)
	}

	// The first attempt lost its claim, so its late result changes nothing.
	if err := s.MarkAccepted(ctx, first, Receipt{Provider: "slack", ProviderRef: "late"}, queued.Add(lease)); !errors.Is(err, ErrNotPending) {
		t.Errorf("result of a superseded attempt: error = %v, want ErrNotPending", err)
	}

	retryAt := queued.Add(lease + 4*time.Second)
	if err := s.ScheduleRetry(ctx, second, "notifier returned status 500", retryAt, queued.Add(lease)); err != nil {
		t.Fatal(err)
	}
	if _, ok := claim(retryAt.Add(-time.Millisecond)); ok {
		t.Error("delivery was due before its retry time")
	}
	third, ok := claim(retryAt)
	if !ok || third.Attempts != 3 || third.LastError != "notifier returned status 500" || third.Key() != second.Key() {
		t.Fatalf("retry claim = %+v, %v", third, ok)
	}

	if err := s.MarkAccepted(ctx, third, Receipt{Provider: "slack", ProviderRef: "1766806920.000100"}, retryAt); err != nil {
		t.Fatal(err)
	}
	if _, ok := claim(retryAt.Add(time.Hour)); ok {
		t.Error("an accepted delivery was claimed")
	}
	ds, _ := s.Deliveries(ctx)
	if ds[0].Status != DeliveryAccepted || ds[0].Provider != "slack" || ds[0].ProviderRef != "1766806920.000100" || ds[0].LastError != "" {
		t.Errorf("delivery = %+v, want accepted by slack", ds[0])
	}

	if err := s.MarkFailed(ctx, third, "late failure", retryAt); !errors.Is(err, ErrNotPending) {
		t.Errorf("result after acceptance: error = %v, want ErrNotPending", err)
	}
	if ds, _ := s.Deliveries(ctx); ds[0].Status != DeliveryAccepted {
		t.Error("a late result overwrote an accepted delivery")
	}

	want := "incident.opened job.queued page.queued " +
		"delivery.attempt delivery.attempt delivery.result delivery.attempt delivery.result"
	if got := auditActions(t, s); got != want {
		t.Errorf("audit actions:\n got %s\nwant %s", got, want)
	}
}

func TestReleaseDelivery(t *testing.T) {
	queued := minute.Add(70 * time.Second)
	s := queuePage(t, queued)
	d, _, err := s.ClaimDelivery(ctx, queued, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stopped := queued.Add(5 * time.Second)
	if err := s.ReleaseDelivery(ctx, d, "context canceled", stopped); err != nil {
		t.Fatal(err)
	}
	ds, _ := s.Deliveries(ctx)
	if ds[0].Status != DeliveryPending || ds[0].Attempts != 0 || !ds[0].NextTry.Equal(stopped) {
		t.Errorf("released delivery = %+v, want pending, attempt not counted, due at once", ds[0])
	}
	// The reason goes to the audit log only, so the page still shows no
	// outcome.
	if ds[0].LastError != "" {
		t.Errorf("last error = %q, want none after a release", ds[0].LastError)
	}
	if err := s.ReleaseDelivery(ctx, d, "again", stopped); !errors.Is(err, ErrNotPending) {
		t.Errorf("second release: error = %v, want ErrNotPending", err)
	}
}

func TestDeliveryFailedAndHealth(t *testing.T) {
	queued := minute.Add(70 * time.Second)
	s := queuePage(t, queued)
	h, _ := s.Health(ctx)
	if !h.OldestPendingDeliveryAt.Equal(queued) || h.FailedDeliveries != 0 || !h.OldestFailedDeliveryAt.IsZero() {
		t.Errorf("health with a pending delivery = %+v", h)
	}
	d, _, _ := s.ClaimDelivery(ctx, queued, time.Minute)
	if err := s.MarkFailed(ctx, d, "timeout", queued); err != nil {
		t.Fatal(err)
	}
	ds, _ := s.Deliveries(ctx)
	if ds[0].Status != DeliveryFailed || ds[0].LastError != "timeout" {
		t.Errorf("delivery = %+v, want failed", ds[0])
	}
	h, _ = s.Health(ctx)
	if !h.OldestPendingDeliveryAt.IsZero() || h.FailedDeliveries != 1 || !h.OldestFailedDeliveryAt.Equal(queued) {
		t.Errorf("health with a failed delivery = %+v, want 1 failed, queued at %v", h, queued)
	}
}

func TestCoverageWarning(t *testing.T) {
	s := openStore(t, demo)
	uncovered := func(detect.Window) Verdict { return Verdict{Uncovered: true} }
	ingestAll(t, s, reads("a", 3, minute, "region-5"), minute)
	ingestAll(t, s, reads("b", 3, minute.Add(time.Minute), "region-5"), minute)
	for _, start := range []time.Time{minute.Add(time.Minute), minute} {
		ev, err := s.EvaluateWindow(ctx, windowID(t, s, start), minute, uncovered)
		if err != nil {
			t.Fatal(err)
		}
		if !ev.Uncovered || ev.Signal != "" {
			t.Errorf("evaluation = %+v, want uncovered with no signal", ev)
		}
	}
	var first, last string
	var evaluations int
	if err := s.db.QueryRowContext(ctx, `SELECT first_seen, last_seen, evaluations FROM coverage_warnings`).
		Scan(&first, &last, &evaluations); err != nil {
		t.Fatal(err)
	}
	if first != formatTime(minute) || last != formatTime(minute.Add(time.Minute)) || evaluations != 2 {
		t.Errorf("coverage warning = %s %s %d", first, last, evaluations)
	}
	if h, _ := s.Health(ctx); h.CoverageWarnings != 1 {
		t.Errorf("health coverage warnings = %d, want 1", h.CoverageWarnings)
	}
	if n := count(t, s, "incidents"); n != 0 {
		t.Errorf("incidents = %d, want none", n)
	}
}

func TestInstallationID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	id := s.installationID
	s.Close()
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Errorf("installation ID = %q, want 32 hex digits", id)
	}
	s, err = Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.installationID != id {
		t.Errorf("installation ID changed on reopen: %q, then %q", id, s.installationID)
	}
	if other := openStore(t, demo); other.installationID == id {
		t.Error("two databases share an installation ID")
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(ctx, path, demo); err == nil || !strings.Contains(err.Error(), "newer than this binary supports") {
		t.Errorf("Open() error = %v, want a refusal", err)
	}
}

func TestOpenRefusesOlderSchema(t *testing.T) {
	for _, version := range []int{1, 26} {
		path := filepath.Join(t.TempDir(), "nightwatch.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(fmt.Sprintf("CREATE TABLE meta (key TEXT); PRAGMA user_version = %d", version)); err != nil {
			t.Fatal(err)
		}
		db.Close()
		want := fmt.Sprintf("schema version %d is too old: this release cannot upgrade a database from before version 27", version)
		if _, err := Open(ctx, path, demo); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Open() error = %v, want %q", err, want)
		}
	}
}

// The next migration applies once, on top of the stored rows.
func TestNextMigrationApplies(t *testing.T) {
	s := openStore(t, demo)
	ingestAll(t, s, reads("a", 1, minute, "region-1"), minute)
	next := latestVersion(t) + 1
	files := fstest.MapFS{fmt.Sprintf("migrations/%04d_next.sql", next): {Data: []byte(
		`ALTER TABLE events ADD COLUMN next TEXT NOT NULL DEFAULT 'added'`)}}
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		script, err := fs.ReadFile(migrationFiles, "migrations/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		files["migrations/"+e.Name()] = &fstest.MapFile{Data: script}
	}
	for range 2 {
		if err := s.migrate(ctx, files); err != nil {
			t.Fatal(err)
		}
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != next {
		t.Errorf("version = %d, %v; want %d", version, err, next)
	}
	if n := count(t, s, "events WHERE next = 'added'"); n != 1 {
		t.Errorf("events with the new column = %d, want 1", n)
	}
}

// latestVersion is the number of the newest migration.
func latestVersion(t *testing.T) int {
	t.Helper()
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	number, _, _ := strings.Cut(entries[len(entries)-1].Name(), "_")
	version, err := strconv.Atoi(number)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

// Another build can stamp a database with a version number that this build
// uses for other tables. Only the table check can refuse it.
func TestVersionWithoutItsTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP TABLE feed_gaps; DROP TABLE feeds"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	_, err = Open(ctx, path, demo)
	if err == nil || !strings.Contains(err.Error(), "missing tables: feeds, feed_gaps") ||
		!strings.Contains(err.Error(), fmt.Sprintf("schema version %d", latestVersion(t))) {
		t.Errorf("open a database without the feed tables: err = %v", err)
	}
}

func TestSchemaTables(t *testing.T) {
	s := openStore(t, Options{})
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var have []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		have = append(have, name)
	}
	want := slices.Sorted(slices.Values(schemaTables))
	if !slices.Equal(have, want) {
		t.Errorf("tables of a new database = %v, want schemaTables %v", have, want)
	}
}

// The schema itself refuses a second active incident with the same
// fingerprint, and a page without an incident.
func TestSchemaRefusals(t *testing.T) {
	s := openStore(t, demo)
	ts := formatTime(minute)
	insertIncident := `INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
		first_seen, last_seen, opened_at, updated_at)
		VALUES (?, 'analytics', 'demo', 'analytics-sync', 'cred-17', 'integration_read_surge', 'critical', 'investigating', ?, ?, ?, ?)`
	if _, err := s.db.Exec(insertIncident, 42, ts, ts, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(insertIncident, 43, ts, ts, ts, ts); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Errorf("a second active incident with the same fingerprint: err = %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom,
		observed_at, case_link, next_try, created_at, updated_at)
		VALUES (NULL, 1, 'page', 'primary', '', 'x', ?, '', ?, ?, ?)`, ts, ts, ts, ts); err == nil || !strings.Contains(err.Error(), "CHECK") {
		t.Errorf("a page without an incident: err = %v", err)
	}
}

func TestAuditIsAppendOnly(t *testing.T) {
	s := openStore(t, demo)
	if err := appendAudit(ctx, s.db, minute, "test", "NW-1", "ok"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"UPDATE audit SET result = 'changed'", "DELETE FROM audit"} {
		if _, err := s.db.ExecContext(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: error = %v, want append-only refusal", stmt, err)
		}
	}
}
