package cases

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// openedCase fires a surge of 5 reads from two regions and returns the store
// with NW-42 and its job. The baseline expects 12 requests from one region.
func openedCase(t *testing.T, opts Options) *Store {
	t.Helper()
	s := openStore(t, opts)
	ingestAll(t, s, append(reads("a", 3, minute, "region-1"), reads("b", 2, minute, "region-2")...), minute)
	rule := func(detect.Window) Verdict {
		return Verdict{Signal: detect.ReadSurge, ExpectedRequests: 12, ExpectedRegions: 1}
	}
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), minute.Add(70*time.Second), rule); err != nil {
		t.Fatal(err)
	}
	return s
}

// sendFirstPage records that the provider accepted the first page at at, so
// the job of its incident may run.
func sendFirstPage(t *testing.T, s *Store, at time.Time) {
	t.Helper()
	d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || d.Kind != KindPage || d.UpdateNo != 1 {
		t.Fatalf("ClaimDelivery() = %+v, %v, %v; want the first page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "email-1"}, at); err != nil {
		t.Fatal(err)
	}
}

func claim(t *testing.T, s *Store, at time.Time) JobClaim {
	t.Helper()
	c, ok, err := s.ClaimJob(ctx, at, time.Minute)
	if err != nil || !ok {
		t.Fatalf("ClaimJob() = %v, %v", ok, err)
	}
	return c
}

func outcome() JobOutcome {
	return JobOutcome{
		Status: "reported", Report: json.RawMessage(`{"assessment":"suspected_misuse"}`), Trace: json.RawMessage(`[]`),
		Usage: json.RawMessage(`{}`), DisplayedReport: json.RawMessage(`{"assessment":"suspected_misuse"}`),
		Verification: Verified, State: StateReported, Assessment: "suspected_misuse",
		Confidence: "medium", ConfidenceReasons: []string{"The identity history is unknown."}, ResponseModel: "anthropic/claude-opus-5.5",
		Symptom: "Investigation finished: suspected misuse of an integration credential, confidence medium. Human review needed.",
	}
}

func TestClaimJobFreezesSignalAndFences(t *testing.T) {
	s := openedCase(t, demo)
	// A late read changes the window after the job was queued.
	ingestAll(t, s, reads("late", 4, minute, "region-3"), minute.Add(80*time.Second))

	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	c := claim(t, s, at)
	want := JobSignal{Signal: detect.ReadSurge, Key: cred, WindowStart: minute, Reads: 5, Regions: 2,
		ExpectedRequests: 12, ExpectedRegions: 1}
	if c.Signal != want || c.Attempt != 1 || c.Fence != 1 || c.Step != StepInvestigate || c.Severity != detect.Critical {
		t.Errorf("claim = %+v, want the signal as queued: %+v", c, want)
	}
	if !c.LastSentAt.IsZero() {
		t.Errorf("last sent = %v, want zero before any send", c.LastSentAt)
	}
	if err := s.MarkJobSent(ctx, c, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(c.Key(), ".1") || len(c.Key()) != 34 {
		t.Errorf("job key = %q, want <installation>.1", c.Key())
	}
	if _, ok, _ := s.ClaimJob(ctx, at.Add(59*time.Second), time.Minute); ok {
		t.Error("a leased job was claimed again")
	}
	second := claim(t, s, at.Add(time.Minute))
	if second.Attempt != 2 || second.Fence != 2 || !second.LastSentAt.Equal(at.Add(time.Second)) {
		t.Errorf("second claim = attempt %d fence %d last sent %v, want 2, 2 and the first send", second.Attempt,
			second.Fence, second.LastSentAt)
	}
	if err := s.MarkJobSent(ctx, c, at); !errors.Is(err, ErrStaleFence) {
		t.Errorf("mark sent with a stale fence = %v, want ErrStaleFence", err)
	}
	// A deferral puts last_sent_at back to the send that started the run.
	if err := s.MarkJobSent(ctx, second, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeferJob(ctx, second, "job_running", at.Add(5*time.Minute), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	third := claim(t, s, at.Add(5*time.Minute))
	if third.Attempt != 2 || !third.LastSentAt.Equal(at.Add(time.Second)) {
		t.Errorf("claim after deferral = attempt %d last sent %v, want attempt 2 and the first send", third.Attempt, third.LastSentAt)
	}
	second = third

	for name, err := range map[string]error{
		"result":  s.RecordJobResult(ctx, c, outcome(), at),
		"retry":   s.ScheduleJobRetry(ctx, c, "x", at, at),
		"fail":    s.FailJob(ctx, c, "x", "y", at),
		"release": s.ReleaseJob(ctx, c, "x", at, at),
	} {
		if !errors.Is(err, ErrStaleFence) {
			t.Errorf("%s with a stale fence = %v, want ErrStaleFence", name, err)
		}
	}
	if err := s.RecordJobResult(ctx, second, outcome(), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordJobResult(ctx, second, outcome(), at.Add(time.Minute)); !errors.Is(err, ErrStaleFence) {
		t.Errorf("second result for a done job = %v, want ErrStaleFence", err)
	}
}

func TestRecordJobResultRollsBack(t *testing.T) {
	s := openedCase(t, demo)
	sendFirstPage(t, s, minute.Add(90*time.Second))
	c := claim(t, s, minute.Add(90*time.Second))
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_delivery BEFORE INSERT ON deliveries
		BEGIN SELECT RAISE(ABORT, 'injected delivery failure'); END`); err != nil {
		t.Fatal(err)
	}
	before := count(t, s, "audit")
	err := s.RecordJobResult(ctx, c, outcome(), minute.Add(2*time.Minute))
	if err == nil || !strings.Contains(err.Error(), "injected delivery failure") {
		t.Fatalf("RecordJobResult() = %v, want the injected failure", err)
	}
	if n := count(t, s, "job_results"); n != 0 {
		t.Errorf("job_results = %d after rollback", n)
	}
	if n := count(t, s, "audit"); n != before {
		t.Errorf("audit rows = %d, want %d", n, before)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Incident.State != StateInvestigating || rec.Jobs[0].Status != JobPending {
		t.Errorf("incident %s, job %s; want both unchanged", rec.Incident.State, rec.Jobs[0].Status)
	}
}

func TestJobOutcomes(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)

	c := claim(t, s, at)
	if err := s.ReleaseJob(ctx, c, "context canceled", at, at); err != nil {
		t.Fatal(err)
	}
	c = claim(t, s, at)
	if c.Attempt != 1 || c.Fence != 2 {
		t.Errorf("claim after release = attempt %d fence %d, want 1 and 2", c.Attempt, c.Fence)
	}
	if err := s.ScheduleJobRetry(ctx, c, "status 502", at.Add(10*time.Second), at); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.ClaimJob(ctx, at.Add(9*time.Second), time.Minute); ok {
		t.Error("the job was claimed before its retry was due")
	}
	c = claim(t, s, at.Add(10*time.Second))
	if err := s.FailJob(ctx, c, "status 502", "The investigation could not finish. Human review needed.", at.Add(11*time.Second)); err != nil {
		t.Fatal(err)
	}

	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if j := rec.Jobs[0]; j.Status != JobFailed || j.Attempts != 2 || j.LastError != "status 502" || j.Result != nil {
		t.Errorf("job = %+v, want failed after two counted attempts", j)
	}
	if rec.Incident.State != StateNeedsHuman || len(rec.Deliveries) != 2 || rec.Deliveries[1].UpdateNo != 2 {
		t.Errorf("incident %s with deliveries %+v, want needs_human and update 2", rec.Incident.State, rec.Deliveries)
	}
	var results []string
	for _, a := range rec.Audit {
		if a.Action == AuditJobResult {
			results = append(results, a.Result)
		}
	}
	if len(results) != 3 || !strings.Contains(results[0], "not counted, due again") || !strings.Contains(results[1], "retry at") ||
		!strings.Contains(results[2], "no attempts left") {
		t.Errorf("job results in the audit log = %q", results)
	}
	if _, found, err := s.LastAnswer(ctx); err != nil || found {
		t.Errorf("last answer after a failed job = %v, %v; want none", found, err)
	}
}

// The last answer is the newest stored result on any case, with the detector's
// check of it.
func TestLastAnswer(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	c := claim(t, s, at)
	o := outcome()
	o.Verification = Rejected
	if err := s.RecordJobResult(ctx, c, o, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	a, found, err := s.LastAnswer(ctx)
	if want := (LastAnswer{CaseID: "NW-42", Status: "reported", Verification: Rejected, ReceivedAt: at.Add(time.Second)}); err != nil ||
		!found || a != want {
		t.Errorf("last answer = %+v, %v, %v; want %+v", a, found, err, want)
	}
}

func TestResultForResolvedIncidentKeepsState(t *testing.T) {
	s := openedCase(t, demo)
	sendFirstPage(t, s, minute.Add(90*time.Second))
	c := claim(t, s, minute.Add(90*time.Second))
	if _, err := s.Resolve(ctx, 42, "dana", "Owner reviewed it", "", minute.Add(100*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordJobResult(ctx, c, outcome(), minute.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Incident.State != StateResolved || rec.Incident.Assessment != "suspected_misuse" || len(rec.Deliveries) != 1 {
		t.Errorf("incident %s %q with %d deliveries, want resolved, the assessment stored and no page",
			rec.Incident.State, rec.Incident.Assessment, len(rec.Deliveries))
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != Verified || r.Confidence != "medium" ||
		!slices.Equal(r.ConfidenceReasons, []string{"The identity history is unknown."}) || r.ResponseModel != "anthropic/claude-opus-5.5" {
		t.Errorf("result = %+v, want it stored with its confidence and its response model", r)
	}
}

func TestAcknowledgeAndResolve(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(2 * time.Minute)
	inc, created, err := s.Acknowledge(ctx, 42, "dana", at)
	if err != nil || !created || inc.AcknowledgedBy != "dana" || !inc.AcknowledgedAt.Equal(at) || inc.State != StateInvestigating {
		t.Fatalf("Acknowledge() = %+v, %v, %v", inc, created, err)
	}
	inc, created, err = s.Acknowledge(ctx, 42, "sam", at.Add(time.Minute))
	if err != nil || created || inc.AcknowledgedBy != "dana" || !inc.AcknowledgedAt.Equal(at) {
		t.Errorf("repeat = %+v, %v, %v; want the first acknowledgement", inc, created, err)
	}
	if _, _, err := s.Acknowledge(ctx, 7, "dana", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown incident = %v, want ErrNotFound", err)
	}

	inc, err = s.Resolve(ctx, 42, "dana", "Rotated the credential", "email", at.Add(2*time.Minute))
	if err != nil || inc.State != StateResolved || inc.Resolution != "Rotated the credential" {
		t.Fatalf("Resolve() = %+v, %v", inc, err)
	}
	if _, err := s.Resolve(ctx, 42, "dana", "again", "email", at.Add(3*time.Minute)); !errors.Is(err, ErrResolved) {
		t.Errorf("second resolve = %v, want ErrResolved", err)
	}
	ds, err := s.Deliveries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[1].Kind != KindExport || ds[1].Destination != "email" || ds[1].UpdateNo != 2 {
		t.Errorf("deliveries = %+v, want the export as update 2", ds)
	}

	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	var actors []string
	for _, a := range rec.Audit {
		if a.Action == AuditIncidentAcknowledged || a.Action == AuditIncidentResolved {
			actors = append(actors, a.Actor)
		}
	}
	if strings.Join(actors, " ") != "dana dana" {
		t.Errorf("operator audit actors = %v, want dana twice", actors)
	}
}

// The audit of NW-4 must not hold rows of NW-42, whose delivery keys also
// start with NW-4.
func TestCaseAuditMatchesWholeCaseID(t *testing.T) {
	s := openedCase(t, Options{CaseIDStart: 4, Destination: "primary", CaseLinkBase: "https://x/cases"})
	if err := appendAudit(ctx, s.db, minute, "test", "inst/NW-42/1/primary", "other case"); err != nil {
		t.Fatal(err)
	}
	rec, err := s.CaseRecord(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rec.Audit {
		if a.Result == "other case" {
			t.Errorf("NW-4 shows an audit row of NW-42: %+v", a)
		}
	}
	if len(rec.Audit) == 0 {
		t.Error("NW-4 has no audit rows")
	}
}

// A database that version 1 created gets the job signal backfilled from the
// incident's window.
func TestMigrationFromVersionOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	script, err := migrationFiles.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	ts := formatTime(minute)
	for _, stmt := range []string{
		string(script),
		"PRAGMA user_version = 1",
		`INSERT INTO windows (id, service, environment, integration_ref, credential_ref, minute_start, reads, pending)
			VALUES (7, 'analytics', 'demo', 'analytics-sync', 'cred-17', '` + ts + `', 600, 0)`,
		`INSERT INTO window_regions (window_id, region_ref) VALUES (7, 'region-1'), (7, 'region-2')`,
		`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
			first_seen, last_seen, opened_at, updated_at)
			VALUES (42, 'analytics', 'demo', 'analytics-sync', 'cred-17', 'integration_read_surge', 'critical',
			'investigating', '` + ts + `', '` + ts + `', '` + ts + `', '` + ts + `')`,
		`INSERT INTO incident_windows (incident_id, window_id) VALUES (42, 7)`,
		`INSERT INTO jobs (incident_id, step, created_at) VALUES (42, 'investigate', '` + ts + `')`,
	} {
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
	c := claim(t, s, minute.Add(time.Hour))
	want := JobSignal{Signal: detect.ReadSurge, Key: cred, WindowStart: minute, Reads: 600, Regions: 2}
	if c.Signal != want || c.IncidentID != 42 {
		t.Errorf("claim after migration = %+v, want signal %+v", c, want)
	}
	inc, err := s.Incident(ctx, 42)
	if err != nil || inc.Assessment != "" || !inc.AcknowledgedAt.IsZero() || !inc.OpenedAt.Equal(minute) {
		t.Errorf("migrated incident = %+v, %v", inc, err)
	}
}

// A restart releases the claims of the previous process at once, without
// counting their attempts. A job waiting for its retry keeps its time.
func TestReleaseLeasesAtStartup(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	c := claim(t, s, at)

	restart := at.Add(5 * time.Second)
	n, err := s.ReleaseLeases(ctx, restart)
	if err != nil || n != 1 {
		t.Fatalf("ReleaseLeases() = %d, %v; want 1", n, err)
	}
	again := claim(t, s, restart)
	if again.Attempt != 1 || again.Fence != c.Fence+1 {
		t.Errorf("claim after restart = attempt %d fence %d, want attempt 1 and a higher fence", again.Attempt, again.Fence)
	}
	if err := s.ScheduleJobRetry(ctx, again, "status 502", restart.Add(time.Minute), restart); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ReleaseLeases(ctx, restart.Add(time.Second)); err != nil || n != 0 {
		t.Errorf("ReleaseLeases() with a scheduled retry = %d, %v; want 0", n, err)
	}
	if _, ok, _ := s.ClaimJob(ctx, restart.Add(time.Second), time.Minute); ok {
		t.Error("the scheduled retry became due early")
	}
}

func TestClaimJobCancelsJobsOfResolvedIncidents(t *testing.T) {
	s := openedCase(t, demo)
	if _, err := s.Resolve(ctx, 42, "dana", "Owner reviewed it", "", minute.Add(80*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.ClaimJob(ctx, minute.Add(90*time.Second), time.Minute); ok || err != nil {
		t.Fatalf("ClaimJob() = %v, %v; want no job", ok, err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Jobs[0].Status != JobCancelled {
		t.Errorf("job status = %s, want cancelled", rec.Jobs[0].Status)
	}
	if got := auditActions(t, s); !strings.HasSuffix(got, "incident.resolved job.cancelled") {
		t.Errorf("audit = %s, want the cancellation recorded", got)
	}
}

// A job never waits for a page: not for one in flight, not for one under
// the triage hold. A moderate case, which sends no first page, runs too.
func TestJobRunsAtOnce(t *testing.T) {
	for _, opts := range []Options{demo, heldOpts} {
		s := openStore(t, opts)
		next := minute.Add(time.Minute)
		ingestAll(t, s, reads("a", 3, minute, "region-1"), minute)
		ingestAll(t, s, reads("b", 3, next, "region-1"), next)
		if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), minute.Add(70*time.Second), fire(detect.ReadSurge)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.EvaluateWindow(ctx, windowID(t, s, next), next.Add(70*time.Second), fire(detect.UnusualActivity)); err != nil {
			t.Fatal(err)
		}
		at := next.Add(90 * time.Second)
		if opts.TriageDeadline == 0 {
			if d, ok, err := s.ClaimDelivery(ctx, at, time.Minute); err != nil || !ok || d.IncidentID != 42 {
				t.Fatalf("ClaimDelivery() = %+v, %v, %v; want the page of NW-42 in flight", d, ok, err)
			}
		}
		if c := claim(t, s, at); c.IncidentID != 42 || c.Step != StepInvestigate || c.PageHeld() != (opts.TriageDeadline > 0) {
			t.Errorf("first claim = %+v, want the NW-42 job while its page waits", c)
		}
		if c := claim(t, s, at); c.IncidentID != 43 || c.Step != StepTriage || c.PageHeld() {
			t.Errorf("second claim = %+v, want the NW-43 triage", c)
		}
	}
}

func queueLaterPage(t *testing.T, s *Store, incidentID int64, at time.Time) {
	t.Helper()
	if err := s.inTx(ctx, func(tx *sql.Tx) error {
		inc, err := incidentByID(ctx, tx, incidentID)
		if err != nil {
			return err
		}
		return s.queueDelivery(ctx, tx, inc, queuedDelivery{kind: KindPage, destination: "primary", severity: inc.Severity,
			symptom: "later page", observedAt: at}, at)
	}); err != nil {
		t.Fatal(err)
	}
}

// A later page of a case waits while the first one can still go out, in
// flight, due for a retry or with a lost claim. Another case never waits.
func TestLaterPageWaitsForTheFirst(t *testing.T) {
	at := minute.Add(90 * time.Second)
	next := minute.Add(time.Minute)
	for name, end := range map[string]func(*Store, Delivery) error{
		"accepted": func(s *Store, d Delivery) error {
			return s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "email-1"}, at)
		},
		"failed for good": func(s *Store, d Delivery) error { return s.MarkFailed(ctx, d, "http_400", at) },
	} {
		t.Run(name, func(t *testing.T) {
			s := openedCase(t, demo)
			first, _, err := s.ClaimDelivery(ctx, at, time.Minute)
			if err != nil || first.UpdateNo != 1 {
				t.Fatalf("first page = %+v, %v", first, err)
			}
			queueLaterPage(t, s, 42, at)
			requireNoClaim(t, s, at, "the first page is in flight")
			if err := s.ScheduleRetry(ctx, first, "http_503", at.Add(10*time.Second), at); err != nil {
				t.Fatal(err)
			}
			requireNoClaim(t, s, at.Add(9*time.Second), "the first page waits for its retry")

			ingestAll(t, s, reads("other", 3, next, "region-1"), next)
			if _, err := s.EvaluateWindow(ctx, windowID(t, s, next), next.Add(70*time.Second), fire(detect.UnusualActivity)); err != nil {
				t.Fatal(err)
			}
			evaluated := next.Add(70 * time.Second)
			queueLaterPage(t, s, 43, evaluated)
			if first, _, err = s.ClaimDelivery(ctx, at.Add(10*time.Second), time.Second); err != nil || first.UpdateNo != 1 || first.IncidentID != 42 {
				t.Fatalf("retry = %+v, %v", first, err)
			}
			// The claim's lease is over, so the lost first page is due again
			// beside the page of the other case.
			var claimed []string
			for {
				d, ok, err := s.ClaimDelivery(ctx, evaluated, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if !ok {
					break
				}
				claimed = append(claimed, fmt.Sprintf("%s/%d", d.CaseID(), d.UpdateNo))
				if d.IncidentID == 42 {
					first = d
				}
			}
			if !slices.Equal(claimed, []string{"NW-42/1", "NW-43/1"}) {
				t.Fatalf("claimed %v, want the first page of each case", claimed)
			}
			if err := end(s, first); err != nil {
				t.Fatal(err)
			}
			if d, ok, err := s.ClaimDelivery(ctx, evaluated, time.Minute); err != nil || !ok || d.Symptom != "later page" {
				t.Errorf("claim = %+v, %v, %v; want the later page", d, ok, err)
			}
		})
	}
}

// The outbox finds the due deliveries and the earlier pages of a case by
// index.
func TestClaimDeliveryPlan(t *testing.T) {
	s := openStore(t, demo)
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+claimDeliverySQL, formatTime(minute))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	got := strings.Join(plan, "\n")
	if !strings.Contains(got, "SEARCH deliveries USING INDEX deliveries_due") || strings.Contains(got, "SCAN") ||
		!strings.Contains(got, "SEARCH e USING INDEX sqlite_autoindex_deliveries_1 (incident_id=? AND update_no<?)") {
		t.Errorf("the plan is\n%s", got)
	}
}

func TestPagesGoBeforeExports(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	// The export is queued first, but a later page is sent before it.
	if _, err := s.Resolve(ctx, 42, "dana", "done", "email", at); err != nil {
		t.Fatal(err)
	}
	queueLaterPage(t, s, 42, at.Add(time.Second))
	d, ok, err := s.ClaimDelivery(ctx, at.Add(2*time.Second), time.Minute)
	if err != nil || !ok || d.Kind != KindPage || d.Symptom != "later page" {
		t.Errorf("claim = %+v, %v, %v; want the later page first", d, ok, err)
	}
	if d, _, _ := s.ClaimDelivery(ctx, at.Add(2*time.Second), time.Minute); d.Kind != KindExport {
		t.Errorf("next claim = %+v, want the export", d)
	}
}

func TestExportPayloadIsFrozenOnce(t *testing.T) {
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	page, _, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || page.Kind != KindPage || page.Payload != nil {
		t.Fatalf("page = %+v, %v; want a page without a payload", page, err)
	}
	if err := s.FreezePayload(ctx, page, []byte("# NW-42"), at); !errors.Is(err, ErrNotPending) {
		t.Errorf("freeze a page = %v, want ErrNotPending", err)
	}
	if _, err := s.Resolve(ctx, 42, "dana", "done", "email", at); err != nil {
		t.Fatal(err)
	}

	first, _, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || first.Kind != KindExport || first.Payload != nil {
		t.Fatalf("first export claim = %+v, %v; want no payload yet", first, err)
	}
	if err := s.FreezePayload(ctx, first, nil, at); err == nil {
		t.Error("an empty payload was stored")
	}
	file := []byte("# NW-42 Suspected integration credential misuse\n")
	if err := s.FreezePayload(ctx, first, file, at); err != nil {
		t.Fatal(err)
	}
	if err := s.FreezePayload(ctx, first, []byte("# NW-42 rendered again"), at); !errors.Is(err, ErrNotPending) {
		t.Errorf("second freeze = %v, want ErrNotPending", err)
	}
	if err := s.ScheduleRetry(ctx, first, "timeout", at.Add(time.Second), at); err != nil {
		t.Fatal(err)
	}

	second, _, err := s.ClaimDelivery(ctx, at.Add(time.Second), time.Minute)
	if err != nil || second.Attempts != 2 || string(second.Payload) != string(file) {
		t.Fatalf("retry claim = attempt %d payload %q, %v; want attempt 2 with the stored file", second.Attempts, second.Payload, err)
	}
	if err := s.FreezePayload(ctx, first, []byte("# NW-42 stale"), at); !errors.Is(err, ErrNotPending) {
		t.Errorf("freeze from a stale attempt = %v, want ErrNotPending", err)
	}
	if ds, _ := s.Deliveries(ctx); ds[len(ds)-1].Payload != nil {
		t.Error("Deliveries loads the payload; only a claim should")
	}
}
