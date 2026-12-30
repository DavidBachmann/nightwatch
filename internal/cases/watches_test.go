package cases

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	app       = "fictionalco-api"
	guests    = "GET /api/v1/hotels/:hotelId/guests"
	export    = "GET /api/v1/hotels/:hotelId/guests/export.csv"
	vendorKey = "int_7f3a"
	hotel     = "hotel_042"
)

var (
	// The nightly run: 812 ordinary reads from 03:41:00, then the export
	// and its 46 repeats from 03:41:20.
	runStart    = time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	exportStart = runStart.Add(20 * time.Second)
	exportRule  = detect.Watch{Source: app, Service: app, Environment: "production", Operation: export, CredentialRef: vendorKey}
	// watchNow is the time of the operator actions, before the run.
	watchNow = runStart.Add(-time.Hour)
)

// completions returns n completions of op by cred, 10 ms apart from at.
func completions(prefix string, n int, op, cred string, status int, at time.Time) []observe.Observation {
	outcome := observe.OutcomeSuccess
	if status == 403 {
		outcome = observe.OutcomeDenied
	}
	out := make([]observe.Observation, n)
	for i := range out {
		out[i] = observe.Observation{
			Source: app, Service: app, Environment: "production", Time: at.Add(time.Duration(i) * 10 * time.Millisecond),
			RequestID: fmt.Sprintf("%s-%d", prefix, i), Operation: op, Status: status, Outcome: outcome,
			CredentialRef: cred, IntegrationRef: "analytics-vendor", TenantRef: hotel,
		}
	}
	return out
}

func record(t *testing.T, s *Store, obs []observe.Observation, at time.Time) {
	t.Helper()
	if r, err := s.RecordObservations(ctx, "fictionalco-feed", obs, at); err != nil || r != (RecordResult{Stored: len(obs)}) {
		t.Fatalf("RecordObservations() = %+v, %v; want %d stored", r, err, len(obs))
	}
}

// ordinaryRun is the 812 ordinary reads, with a denied export attempt by
// the vendor key and an export by another key that a credential rule must
// ignore.
func ordinaryRun(prefix string, at time.Time) []observe.Observation {
	obs := completions(prefix+"-read", 812, guests, vendorKey, 200, at)
	obs = append(obs, completions(prefix+"-denied", 1, export, vendorKey, 403, at.Add(5*time.Second))...)
	return append(obs, completions(prefix+"-other", 1, export, "int_other", 200, at.Add(6*time.Second))...)
}

// evaluateAll runs EvaluateWatches until it catches up and returns how many
// observations it read.
func evaluateAll(t *testing.T, s *Store, now time.Time, limit int) int {
	t.Helper()
	read := 0
	for range 1000 {
		ev, err := s.EvaluateWatches(ctx, now, limit)
		if err != nil {
			t.Fatal(err)
		}
		read += ev.Read
		if ev.Read < limit {
			return read
		}
	}
	t.Fatal("EvaluateWatches never caught up")
	return 0
}

func addWatch(t *testing.T, s *Store, rule detect.Watch) Watch {
	t.Helper()
	w, err := s.AddWatch(ctx, rule, 3, "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// The recipient versions that the notifier reports in these tests.
const (
	testedVersion  = "0123456789abcdef0123456789abcdef"
	changedVersion = "fedcba9876543210fedcba9876543210"
)

// enableWatch sends the watch's test page, accepts it and enables the
// watch.
func enableWatch(t *testing.T, s *Store, w Watch) WatchChange {
	t.Helper()
	acceptTestPage(t, s, w, testedVersion)
	c, err := tryEnable(s, w.ID, "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// acceptTestPage sends the watch's test page and accepts it with a receipt
// that names route resend and version.
func acceptTestPage(t *testing.T, s *Store, w Watch, version string) Delivery {
	t.Helper()
	_, tp, err := s.QueueWatchTestPage(ctx, w.ID, "", "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, watchNow, time.Minute)
	if err != nil || !ok || d.ID != tp.ID {
		t.Fatalf("ClaimDelivery() = %+v, %v, %v; want the test page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_9", Route: "resend", RecipientVersion: version}, watchNow); err != nil {
		t.Fatal(err)
	}
	return d
}

// tryEnable enables the watch for future pages, as the detector does, with a
// notifier that confirms every approval.
func tryEnable(s *Store, id int64, actor string, now time.Time) (WatchChange, error) {
	a, err := s.WatchApproval(ctx, id)
	if err != nil {
		return WatchChange{}, err
	}
	return s.EnableWatch(ctx, id, a, false, actor, now)
}

// enableReleasing enables the watch as tryEnable does, and releases its held
// pages and case files under the new approval.
func enableReleasing(t *testing.T, s *Store, id int64, actor string, now time.Time) WatchChange {
	t.Helper()
	a, err := s.WatchApproval(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.EnableWatch(ctx, id, a, true, actor, now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func casePages(t *testing.T, s *Store) []Delivery {
	t.Helper()
	all, err := s.Deliveries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pages []Delivery
	for _, d := range all {
		if d.Kind == KindPage {
			pages = append(pages, d)
		}
	}
	return pages
}

// The meet-point run: 812 ordinary reads, then one export and 46 repeats.
// An enabled watch opens one case with 47 matches and queues one page; an
// observing watch opens the same case and queues nothing.
func TestWatchMeetPoint(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			s := openStore(t, demo)
			w := addWatch(t, s, exportRule)
			if enabled {
				enableWatch(t, s, w)
			}
			// The detector evaluates after each delivery from the feed, as its
			// loop does once a second.
			read := 0
			record(t, s, ordinaryRun("night", runStart), runStart.Add(30*time.Second))
			read += evaluateAll(t, s, runStart.Add(31*time.Second), 100)
			record(t, s, completions("export", 1, export, vendorKey, 200, exportStart), exportStart.Add(time.Second))
			read += evaluateAll(t, s, exportStart.Add(time.Second), 100)
			record(t, s, completions("repeat", 46, export, vendorKey, 200, exportStart.Add(time.Second)), exportStart.Add(2*time.Second))
			read += evaluateAll(t, s, exportStart.Add(3*time.Second), 100)
			if read != 812+2+47 {
				t.Errorf("read %d observations, want each of the 861 once", read)
			}

			incs, err := s.Incidents(ctx)
			if err != nil || len(incs) != 1 {
				t.Fatalf("incidents = %d, %v; want 1", len(incs), err)
			}
			inc := incs[0]
			lastRepeat := exportStart.Add(time.Second + 45*10*time.Millisecond)
			if inc.Fingerprint.WatchID != w.ID || inc.Fingerprint.Signal != detect.WatchMatch || inc.WatchMatches != 47 ||
				!inc.FirstSeen.Equal(exportStart) || !inc.LastSeen.Equal(lastRepeat) || inc.State != StateDetected {
				t.Errorf("case = %+v", inc)
			}
			if n := count(t, s, "incident_observations"); n != 47 {
				t.Errorf("matched observations = %d, want 47", n)
			}
			if n := count(t, s, "jobs"); n != 0 {
				t.Errorf("jobs = %d, want none: a watch case needs no model", n)
			}

			pages := casePages(t, s)
			if !enabled {
				if len(pages) != 0 || inc.Severity != detect.Moderate {
					t.Errorf("observe only: pages = %+v, severity %s; want none, moderate", pages, inc.Severity)
				}
				return
			}
			if len(pages) != 1 || pages[0].IncidentID != inc.ID || pages[0].Severity != detect.Critical || inc.Severity != detect.Critical {
				t.Fatalf("pages = %+v; want one critical page for %s", pages, inc.CaseID())
			}
			want := "Watch W-1: 1 match for " + export + " on fictionalco-api (production), at 03:41:20 UTC on 2026-12-28."
			if pages[0].Symptom != want || !pages[0].ObservedAt.Equal(exportStart) {
				t.Errorf("page = %q at %v, want %q", pages[0].Symptom, pages[0].ObservedAt, want)
			}
		})
	}
}

// Three batches run in one process and the rest after a restart. The
// cursor makes every observation read exactly once.
func TestWatchEvaluationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	obs := ordinaryRun("night", runStart)
	obs = append(obs, completions("export", 47, export, vendorKey, 200, exportStart)...)
	// The export starts at position 814, so the restart falls between two
	// of its matches with a batch of 50.
	record(t, s, obs, exportStart.Add(time.Second))
	read := 0
	for range 17 {
		ev, err := s.EvaluateWatches(ctx, exportStart.Add(2*time.Second), 50)
		if err != nil {
			t.Fatal(err)
		}
		read += ev.Read
	}
	before, err := s.Incidents(ctx)
	if err != nil || len(before) != 1 || before[0].WatchMatches != 850-814 {
		t.Fatalf("before the restart: %+v, %v; want one case with 36 matches", before, err)
	}
	s.Close()

	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	read += evaluateAll(t, s, exportStart.Add(3*time.Second), 50)
	if read != len(obs) {
		t.Errorf("read %d observations across the restart, want %d", read, len(obs))
	}
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 1 || incs[0].WatchMatches != 47 {
		t.Fatalf("after the restart: %+v, %v; want one case with 47 matches", incs, err)
	}
	if n := count(t, s, "incident_observations"); n != 47 {
		t.Errorf("matched observations = %d, want 47", n)
	}
	if pages := casePages(t, s); len(pages) != 1 {
		t.Errorf("pages = %d, want 1", len(pages))
	}
	if p, err := s.WatchProgress(ctx); err != nil || p.Cursor != p.Latest {
		t.Errorf("progress = %+v, %v; want the cursor at the latest observation", p, err)
	}
}

// A watch added after observations exist starts after them, so it never
// pages for the past. The next live match still counts.
func TestWatchNeverMatchesHistory(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, completions("past", 47, export, vendorKey, 200, exportStart), exportStart)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	if w.StartAfter != 47 {
		t.Errorf("StartAfter = %d, want 47", w.StartAfter)
	}
	evaluateAll(t, s, exportStart.Add(time.Minute), 100)
	if n := count(t, s, "incidents"); n != 0 {
		t.Fatalf("incidents = %d, want none for the past", n)
	}
	if pages := casePages(t, s); len(pages) != 0 {
		t.Fatalf("pages = %d, want none for the past", len(pages))
	}

	record(t, s, completions("live", 1, export, vendorKey, 200, exportStart.Add(time.Hour)), exportStart.Add(time.Hour))
	evaluateAll(t, s, exportStart.Add(time.Hour), 100)
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 1 || incs[0].WatchMatches != 1 {
		t.Errorf("after a live match: %+v, %v; want one case with 1 match", incs, err)
	}
}

// An ordinary run never triggers the watch: not the reads, not a denied
// export, and not an export by another credential.
func TestOrdinaryRunNeverTriggers(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	for night := range 3 {
		at := runStart.Add(time.Duration(night) * 24 * time.Hour)
		record(t, s, ordinaryRun(fmt.Sprint("night", night), at), at.Add(time.Minute))
		evaluateAll(t, s, at.Add(time.Minute), 500)
	}
	if n := count(t, s, "incidents"); n != 0 {
		t.Errorf("incidents = %d, want none", n)
	}
	if pages := casePages(t, s); len(pages) != 0 {
		t.Errorf("pages = %d, want none", len(pages))
	}
	got, err := s.Watch(ctx, w.ID)
	if err != nil || !got.LastInScopeAt.Equal(runStart.Add(48*time.Hour+8110*time.Millisecond)) {
		t.Errorf("LastInScopeAt = %v, %v; want the last ordinary completion", got.LastInScopeAt, err)
	}
}

// A route-only rule matches the operation from any caller, also one the
// logs do not name.
func TestRouteOnlyWatchMatchesAnyCaller(t *testing.T) {
	s := openStore(t, demo)
	rule := exportRule
	rule.CredentialRef = ""
	addWatch(t, s, rule)
	obs := completions("a", 1, export, vendorKey, 200, exportStart)
	obs = append(obs, completions("b", 1, export, "int_other", 200, exportStart.Add(time.Second))...)
	obs = append(obs, completions("c", 1, export, "", 200, exportStart.Add(2*time.Second))...)
	obs = append(obs, completions("d", 1, export, "", 403, exportStart.Add(3*time.Second))...)
	record(t, s, obs, exportStart.Add(4*time.Second))
	evaluateAll(t, s, exportStart.Add(5*time.Second), 100)
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 1 || incs[0].WatchMatches != 3 || incs[0].Fingerprint.Key.CredentialRef != "" {
		t.Errorf("incidents = %+v, %v; want one case with 3 matches and no credential", incs, err)
	}
}

// Each watch has its own case, also two watches on the same credential.
// After a resolution the next match opens a new case, which pages again.
func TestWatchCaseGrouping(t *testing.T) {
	s := openStore(t, demo)
	exp := addWatch(t, s, exportRule)
	enableWatch(t, s, exp)
	readRule := exportRule
	readRule.Operation = guests
	reads := addWatch(t, s, readRule)

	record(t, s, completions("r", 2, guests, vendorKey, 200, runStart), runStart)
	record(t, s, completions("e", 2, export, vendorKey, 200, exportStart), exportStart)
	evaluateAll(t, s, exportStart, 100)
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 2 {
		t.Fatalf("incidents = %+v, %v; want one per watch", incs, err)
	}
	byWatch := map[int64]Incident{incs[0].Fingerprint.WatchID: incs[0], incs[1].Fingerprint.WatchID: incs[1]}
	if byWatch[exp.ID].WatchMatches != 2 || byWatch[reads.ID].WatchMatches != 2 {
		t.Errorf("cases = %+v", byWatch)
	}
	first := byWatch[exp.ID]
	if _, err := s.Resolve(ctx, first.ID, "jon", "vendor confirmed a test", "", exportStart.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	record(t, s, completions("e2", 1, export, vendorKey, 200, exportStart.Add(time.Hour)), exportStart.Add(time.Hour))
	evaluateAll(t, s, exportStart.Add(time.Hour), 100)
	if incs, err = s.Incidents(ctx); err != nil || len(incs) != 3 {
		t.Fatalf("incidents = %d, %v; want a new case after the resolution", len(incs), err)
	}
	second := incs[2]
	if second.Fingerprint.WatchID != exp.ID || second.WatchMatches != 1 || second.ID == first.ID {
		t.Errorf("new case = %+v", second)
	}
	pages := casePages(t, s)
	if len(pages) != 2 || pages[0].IncidentID != first.ID || pages[1].IncidentID != second.ID {
		t.Errorf("pages = %+v; want one per case of the enabled watch", pages)
	}
}

// A case that opened in observe-only mode pages on its next match after
// the watch is enabled, once. The page counts only the matches that the
// approval covers.
func TestEnabledLaterPagesOnce(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	record(t, s, completions("e", 3, export, vendorKey, 200, exportStart), exportStart)
	evaluateAll(t, s, exportStart, 100)
	if pages := casePages(t, s); len(pages) != 0 {
		t.Fatalf("pages in observe-only mode = %d", len(pages))
	}
	enableWatch(t, s, w)
	for i := range 2 {
		at := exportStart.Add(time.Duration(i+1) * time.Hour)
		record(t, s, completions(fmt.Sprint("later", i), 1, export, vendorKey, 200, at), at)
		evaluateAll(t, s, at, 100)
	}
	incs, _ := s.Incidents(ctx)
	pages := casePages(t, s)
	if len(incs) != 1 || incs[0].WatchMatches != 5 || incs[0].Severity != detect.Critical {
		t.Fatalf("incidents = %+v; want one critical case with 5 matches", incs)
	}
	if len(pages) != 1 || !strings.HasPrefix(pages[0].Symptom, "Watch W-1: 1 match for ") {
		t.Errorf("pages = %+v; want one page that counts only the match after the enabling", pages)
	}
	var raised int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE action = ? AND target = ? AND result LIKE ?`,
		AuditIncidentUpdated, incs[0].CaseID(), "severity moderate to critical%").Scan(&raised); err != nil || raised != 1 {
		t.Errorf("audit rows for the severity change = %d, %v; want 1", raised, err)
	}
}

// A credential watch counts only the conflicts of its credential. A
// route-only watch counts every caller's.
func TestConflictCountFollowsCredential(t *testing.T) {
	s := openStore(t, demo)
	addWatch(t, s, exportRule)
	routeOnly := exportRule
	routeOnly.CredentialRef = ""
	addWatch(t, s, routeOnly)
	exp := completions("other-1", 1, export, "int_other", 200, exportStart)
	read := completions("other-1", 1, guests, "int_other", 200, exportStart)
	record(t, s, exp, exportStart)
	if r, err := s.RecordObservations(ctx, "fictionalco-feed", read, exportStart); err != nil || r.Conflicts != 1 {
		t.Fatalf("second copy = %+v, %v; want a conflict", r, err)
	}
	ws, err := s.Watches(ctx)
	if err != nil || len(ws) != 2 || ws[0].Conflicts != 0 || ws[1].Conflicts != 1 {
		t.Errorf("conflicts = %+v, %v; want 0 for the credential watch and 1 for the route-only watch", ws, err)
	}
}

func TestEnableNeedsAcceptedTestPage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	if _, err := tryEnable(s, w.ID, "jon", watchNow); !errors.Is(err, ErrNoTestPage) {
		t.Errorf("enable without a test page: %v", err)
	}
	_, tp, err := s.QueueWatchTestPage(ctx, w.ID, "", "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tryEnable(s, w.ID, "jon", watchNow); !errors.Is(err, ErrNoTestPage) || !strings.Contains(err.Error(), "pending") {
		t.Errorf("enable with a pending test page: %v", err)
	}
	d, _, _ := s.ClaimDelivery(ctx, watchNow, time.Minute)
	if err := s.MarkFailed(ctx, d, "invalid sender", watchNow); err != nil {
		t.Fatal(err)
	}
	if _, err := tryEnable(s, w.ID, "jon", watchNow); !errors.Is(err, ErrNoTestPage) || !strings.Contains(err.Error(), "failed") {
		t.Errorf("enable with a failed test page: %v", err)
	}
	if got, _ := s.Watch(ctx, w.ID); got.Mode != WatchObserveOnly || got.TestPageID != tp.ID {
		t.Errorf("watch after refusals = %+v", got)
	}

	c := enableWatch(t, s, w)
	if c.Watch.Mode != WatchEnabled || c.Watch.EnabledTestPageID == 0 || c.TestPage == nil || c.TestPage.ProviderRef != "re_9" ||
		c.Watch.EnabledBy != "jon" || c.Previous != WatchObserveOnly || !c.Changed {
		t.Errorf("enable = %+v", c)
	}
	s.Close()

	// The pages now go to another route, which no test page has reached.
	other := demo
	other.Destination = "secondary"
	if s, err = Open(ctx, path, other); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.SetWatchMode(ctx, w.ID, WatchPaused, "jon", watchNow); err != nil {
		t.Fatal(err)
	}
	if _, err := tryEnable(s, w.ID, "jon", watchNow); !errors.Is(err, ErrNoTestPage) || !strings.Contains(err.Error(), "secondary") {
		t.Errorf("enable on another route: %v", err)
	}
}

// A pause records the matches stored before it. Matches that arrive during
// the pause are never recorded, also after the watch resumes. A disconnect
// keeps the watch and its cases and stops it for good.
func TestPauseAndDisconnect(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	record(t, s, completions("e", 2, export, vendorKey, 200, exportStart), exportStart)

	paused, err := s.SetWatchMode(ctx, w.ID, WatchPaused, "sara", exportStart)
	if err != nil {
		t.Fatal(err)
	}
	// The evaluation had not read the two matches. The pause records them
	// first, in enabled mode, so the case opens and pages.
	if !paused.Changed || paused.Previous != WatchEnabled || paused.LateMatches != 2 || len(paused.Cases) != 1 ||
		paused.Cases[0].Matches != 2 || paused.PendingPages != 1 {
		t.Errorf("pause receipt = %+v", paused)
	}
	record(t, s, completions("during", 3, export, vendorKey, 200, exportStart.Add(time.Minute)), exportStart.Add(time.Minute))
	evaluateAll(t, s, exportStart.Add(time.Minute), 100)
	if incs, _ := s.Incidents(ctx); len(incs) != 1 || incs[0].WatchMatches != 2 {
		t.Fatalf("incidents while paused = %+v; want the 2 matches from before the pause", incs)
	}
	resumed, err := s.SetWatchMode(ctx, w.ID, WatchObserveOnly, "sara", exportStart.Add(2*time.Minute))
	if err != nil || resumed.Watch.StartAfter != 5 || resumed.LateMatches != 0 {
		t.Fatalf("resume = %+v, %v; want a start after the 5 stored observations", resumed, err)
	}
	evaluateAll(t, s, exportStart.Add(2*time.Minute), 100)
	if incs, _ := s.Incidents(ctx); len(incs) != 1 || incs[0].WatchMatches != 2 {
		t.Fatalf("incidents after resuming = %+v; the pause must not be read back", incs)
	}

	if _, err := tryEnable(s, w.ID, "sara", exportStart.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	record(t, s, completions("after", 1, export, vendorKey, 200, exportStart.Add(3*time.Minute)), exportStart.Add(3*time.Minute))
	evaluateAll(t, s, exportStart.Add(3*time.Minute), 100)

	gone, err := s.DisconnectWatch(ctx, w.ID, "sara", exportStart.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !gone.Changed || gone.Previous != WatchEnabled || gone.Watch.Connected() || gone.Watch.DisconnectedBy != "sara" ||
		len(gone.Cases) != 1 || gone.Cases[0].Matches != 3 || gone.Cases[0].State != StateDetected ||
		gone.PendingPages != 1 || gone.LateMatches != 0 {
		t.Errorf("disconnect receipt = %+v", gone)
	}
	again, err := s.DisconnectWatch(ctx, w.ID, "jon", exportStart.Add(5*time.Minute))
	if err != nil || again.Changed || again.Watch.DisconnectedBy != "sara" {
		t.Errorf("second disconnect = %+v, %v; want the stored one", again, err)
	}
	if _, err := tryEnable(s, w.ID, "jon", exportStart); !errors.Is(err, ErrWatchDisconnected) {
		t.Errorf("enable after disconnect: %v", err)
	}
	if _, _, err := s.QueueWatchTestPage(ctx, w.ID, "", "jon", exportStart); !errors.Is(err, ErrWatchDisconnected) {
		t.Errorf("test page after disconnect: %v", err)
	}
	record(t, s, completions("gone", 1, export, vendorKey, 200, exportStart.Add(5*time.Minute)), exportStart.Add(5*time.Minute))
	evaluateAll(t, s, exportStart.Add(5*time.Minute), 100)
	if incs, _ := s.Incidents(ctx); len(incs) != 1 || incs[0].WatchMatches != 3 {
		t.Errorf("incidents after disconnect = %+v", incs)
	}
	if pages := casePages(t, s); len(pages) != 1 {
		t.Errorf("pages = %d, want the one page of the case", len(pages))
	}
	rec, err := s.CaseRecord(ctx, gone.Cases[0].ID)
	if err != nil || rec.Watch == nil || rec.Watch.Rule != exportRule || rec.Watch.Connected() {
		t.Errorf("case record watch = %+v, %v; want the disconnected watch with its scope", rec.Watch, err)
	}
}

// A match stored while the watch was active counts in the mode it had,
// whether the evaluation read it before the change or not: a held and a
// caught-up evaluation give the same case and the same pages.
func TestChangeRecordsLateMatches(t *testing.T) {
	for _, tc := range []struct {
		name  string
		from  WatchMode
		apply func(*Store, int64) (WatchChange, error)
		pages int
	}{
		{"pause enabled", WatchEnabled, func(s *Store, id int64) (WatchChange, error) {
			return s.SetWatchMode(ctx, id, WatchPaused, "sara", exportStart.Add(time.Minute))
		}, 1},
		{"disconnect enabled", WatchEnabled, func(s *Store, id int64) (WatchChange, error) {
			return s.DisconnectWatch(ctx, id, "sara", exportStart.Add(time.Minute))
		}, 1},
		{"pause observing", WatchObserveOnly, func(s *Store, id int64) (WatchChange, error) {
			return s.SetWatchMode(ctx, id, WatchPaused, "sara", exportStart.Add(time.Minute))
		}, 0},
		{"enabled to observe only", WatchEnabled, func(s *Store, id int64) (WatchChange, error) {
			return s.SetWatchMode(ctx, id, WatchObserveOnly, "sara", exportStart.Add(time.Minute))
		}, 1},
	} {
		for _, caughtUp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, caught up=%t", tc.name, caughtUp), func(t *testing.T) {
				s := openStore(t, demo)
				w := addWatch(t, s, exportRule)
				if tc.from == WatchEnabled {
					enableWatch(t, s, w)
				}
				record(t, s, completions("late", 1, export, vendorKey, 200, exportStart), exportStart)
				if caughtUp {
					evaluateAll(t, s, exportStart, 100)
				}
				c, err := tc.apply(s, w.ID)
				if err != nil {
					t.Fatal(err)
				}
				if want := map[bool]int{false: 1, true: 0}[caughtUp]; c.LateMatches != want {
					t.Errorf("late matches = %d, want %d", c.LateMatches, want)
				}
				evaluateAll(t, s, exportStart.Add(2*time.Minute), 100)
				incs, _ := s.Incidents(ctx)
				if len(incs) != 1 || incs[0].WatchMatches != 1 {
					t.Errorf("incidents = %+v; want one case with 1 match", incs)
				}
				if pages := casePages(t, s); len(pages) != tc.pages {
					t.Errorf("pages = %d, want %d", len(pages), tc.pages)
				}
			})
		}
	}
}

func TestAddWatchRefusesDuplicate(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	var exists *WatchExistsError
	if _, err := s.AddWatch(ctx, exportRule, 3, "jon", watchNow); !errors.As(err, &exists) || exists.ID != w.ID {
		t.Errorf("second add = %v; want W-1 already holds the rule", err)
	}
	routeOnly := exportRule
	routeOnly.CredentialRef = ""
	if _, err := s.AddWatch(ctx, routeOnly, 3, "jon", watchNow); err != nil {
		t.Errorf("a route-only rule is another rule: %v", err)
	}
	if _, err := s.DisconnectWatch(ctx, w.ID, "jon", watchNow); err != nil {
		t.Fatal(err)
	}
	if again, err := s.AddWatch(ctx, exportRule, 4, "jon", watchNow); err != nil || again.ID == w.ID || again.MappingVersion != 4 {
		t.Errorf("add after disconnect = %+v, %v", again, err)
	}
}

func TestWatchActionsAreAudited(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	if _, err := s.SetWatchMode(ctx, w.ID, WatchPaused, "sara", watchNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisconnectWatch(ctx, w.ID, "sara", watchNow); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT actor, action, result FROM audit WHERE target = 'W-1' ORDER BY sequence`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var actor, action, result string
		if err := rows.Scan(&actor, &action, &result); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(result, vendorKey) {
			t.Errorf("audit row %s names the credential: %q", action, result)
		}
		got = append(got, actor+" "+action)
	}
	want := []string{"jon watch.added", "jon watch.test_page", "jon watch.mode", "sara watch.mode", "sara watch.disconnected"}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

// The page text names the app, the operation, the count and the window,
// and no credential or tenant. A long operation still fits the notifier.
func TestWatchSymptom(t *testing.T) {
	w := Watch{ID: 1, Rule: exportRule}
	inc := Incident{WatchMatches: 47, FirstSeen: exportStart, LastSeen: exportStart.Add(32 * time.Second)}
	got := watchSymptom(w, inc.WatchMatches, inc.FirstSeen, inc.LastSeen)
	want := "Watch W-1: 47 matches for " + export + " on fictionalco-api (production), from 03:41:20 to 03:41:52 UTC on 2026-12-28."
	if got != want {
		t.Errorf("symptom = %q, want %q", got, want)
	}
	if strings.Contains(got, vendorKey) || strings.Contains(got, hotel) {
		t.Errorf("symptom names a credential or tenant: %q", got)
	}
	inc.LastSeen = exportStart.Add(24 * time.Hour)
	if got := watchSymptom(w, inc.WatchMatches, inc.FirstSeen, inc.LastSeen); !strings.HasSuffix(got, "from 2026-12-28 03:41:20 to 2026-12-29 03:41:20 UTC.") {
		t.Errorf("symptom across days = %q", got)
	}
	w.Rule.Operation = "GET /" + strings.Repeat("a/", 120) + "x"
	w.Rule.Service = strings.Repeat("s", 128)
	if got := watchSymptom(w, inc.WatchMatches, inc.FirstSeen, inc.LastSeen); len([]rune(got)) > maxSymptomRunes || !strings.HasPrefix(got, "Watch W-1: 47 matches") {
		t.Errorf("long symptom = %d runes: %q", len([]rune(got)), got)
	}
}

// Migration 0006 rebuilds the fingerprint index of the active incidents. An
// incident from before it still blocks a second active one, and the watch
// cursor starts after the observations already stored.
func TestWatchMigrationKeepsFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	ts := formatTime(minute)
	var stmts []string
	for _, name := range []string{"0001_init.sql", "0002_dispatch.sql", "0003_confidence_payload.sql", "0004_test_page.sql", "0005_observations.sql"} {
		script, err := migrationFiles.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		stmts = append(stmts, string(script))
	}
	insertIncident := `INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
		first_seen, last_seen, opened_at, updated_at)
		VALUES (%d, 'analytics', 'demo', 'analytics-sync', 'cred-17', 'integration_read_surge', 'critical',
		'investigating', '` + ts + `', '` + ts + `', '` + ts + `', '` + ts + `')`
	stmts = append(stmts, "PRAGMA user_version = 5", fmt.Sprintf(insertIncident, 42),
		`INSERT INTO observations (feed, key, source, service, environment, completed_at, received_at, request_id, id_scope,
			operation, status, outcome, region, instance, credential_ref, integration_ref, tenant_ref)
			VALUES ('f', 'k1', 'api', 'api', 'production', '`+ts+`', '`+ts+`', 'r1', '', 'GET /x', 200, 'success', '', '', '', '', '')`)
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
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(insertIncident, 43)); err == nil {
		t.Error("a second active incident with the same fingerprint was accepted")
	}
	if p, err := s.WatchProgress(ctx); err != nil || p.Cursor != 1 || p.Latest != 1 {
		t.Errorf("progress = %+v, %v; want the cursor after the stored observation", p, err)
	}
	inc, err := s.Incident(ctx, 42)
	if err != nil || inc.Fingerprint.WatchID != 0 || inc.WatchMatches != 0 {
		t.Errorf("incident after migration = %+v, %v", inc, err)
	}
}

// An ordinary read and an export with the same trusted request ID conflict
// in either order, and the watch shows the same conflict: one conflict on
// the watched operation and no definitive match. When the export matched
// before the read arrived, its case shows the match as later conflicted,
// and the page that was queued stays.
func TestConflictsInEitherOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		exportFirst bool
		evalBetween bool
	}{
		{"read first", false, false},
		{"read first, evaluated between", false, true},
		{"export first", true, false},
		{"export first, evaluated between", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, demo)
			w := addWatch(t, s, exportRule)
			enableWatch(t, s, w)
			read := completions("sl-28-822", 1, guests, vendorKey, 200, exportStart)[0]
			exp := completions("sl-28-822", 1, export, vendorKey, 200, exportStart)[0]
			first, second := read, exp
			if tc.exportFirst {
				first, second = exp, read
			}
			record(t, s, []observe.Observation{first}, exportStart.Add(time.Second))
			if tc.evalBetween {
				evaluateAll(t, s, exportStart.Add(time.Second), 100)
			}
			r, err := s.RecordObservations(ctx, "fictionalco-feed", []observe.Observation{second}, exportStart.Add(2*time.Second))
			if err != nil || r != (RecordResult{Conflicts: 1}) {
				t.Fatalf("second copy = %+v, %v; want a conflict", r, err)
			}
			evaluateAll(t, s, exportStart.Add(3*time.Second), 100)

			ws, err := s.Watches(ctx)
			if err != nil || len(ws) != 1 || ws[0].Conflicts != 1 {
				t.Fatalf("watches = %+v, %v; want one conflict", ws, err)
			}
			incs, _ := s.Incidents(ctx)
			pages := casePages(t, s)
			if !tc.exportFirst || !tc.evalBetween {
				if len(incs) != 0 || len(pages) != 0 {
					t.Errorf("incidents = %+v, pages = %d; a conflicting export never matches", incs, len(pages))
				}
				return
			}
			if len(incs) != 1 || incs[0].WatchMatches != 0 || incs[0].WatchConflicted != 1 {
				t.Fatalf("incidents = %+v; want one case with 0 matches and 1 later conflicted", incs)
			}
			if len(pages) != 1 {
				t.Errorf("pages = %d; the page queued before the conflict stays", len(pages))
			}
			if ws[0].OpenCase == nil || ws[0].OpenCase.Matches != 0 || ws[0].OpenCase.Conflicted != 1 {
				t.Errorf("open case = %+v", ws[0].OpenCase)
			}
		})
	}
}

// The same export delivered again after a restart is one stored
// observation and one logical page.
func TestIdenticalReplayAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	exp := completions("sl-28-822", 1, export, vendorKey, 200, exportStart)
	record(t, s, exp, exportStart.Add(time.Second))
	evaluateAll(t, s, exportStart.Add(time.Second), 100)
	d, ok, err := s.ClaimDelivery(ctx, exportStart.Add(2*time.Second), time.Minute)
	if err != nil || !ok || d.Kind != KindPage {
		t.Fatalf("ClaimDelivery() = %+v, %v, %v; want the page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_10"}, exportStart.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r, err := s.RecordObservations(ctx, "fictionalco-feed", exp, exportStart.Add(time.Minute)); err != nil || r != (RecordResult{Duplicates: 1}) {
		t.Fatalf("replay = %+v, %v; want a duplicate", r, err)
	}
	evaluateAll(t, s, exportStart.Add(time.Minute), 100)
	if n := count(t, s, "observations"); n != 1 {
		t.Errorf("observations = %d, want 1", n)
	}
	incs, _ := s.Incidents(ctx)
	if pages := casePages(t, s); len(pages) != 1 || len(incs) != 1 || incs[0].WatchMatches != 1 {
		t.Errorf("pages = %d, incidents = %+v; want one page and one case with 1 match", len(pages), incs)
	}
}

// A match stored in observe-only mode never pages, also when the
// evaluation reads it after the operator enables the watch and restarts.
// The case keeps it for review, and the next match pages. Held and
// caught-up evaluation give the same outcome.
func TestConsentWithDelayedEvaluator(t *testing.T) {
	for _, caughtUp := range []bool{false, true} {
		t.Run(fmt.Sprintf("caught up=%t", caughtUp), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nightwatch.db")
			s, err := Open(ctx, path, demo)
			if err != nil {
				t.Fatal(err)
			}
			w := addWatch(t, s, exportRule)
			record(t, s, completions("before", 1, export, vendorKey, 200, exportStart), exportStart)
			if caughtUp {
				evaluateAll(t, s, exportStart, 100)
			}
			enableWatch(t, s, w)
			s.Close()

			if s, err = Open(ctx, path, demo); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			evaluateAll(t, s, exportStart.Add(time.Minute), 100)
			incs, _ := s.Incidents(ctx)
			if pages := casePages(t, s); len(pages) != 0 {
				t.Fatalf("pages before a new match = %+v", pages)
			}
			if len(incs) != 1 || incs[0].WatchMatches != 1 || incs[0].Severity != detect.Moderate {
				t.Fatalf("incidents = %+v; want the earlier match kept in a case for review", incs)
			}

			record(t, s, completions("after", 1, export, vendorKey, 200, exportStart.Add(time.Hour)), exportStart.Add(time.Hour))
			evaluateAll(t, s, exportStart.Add(time.Hour), 100)
			incs, _ = s.Incidents(ctx)
			pages := casePages(t, s)
			if len(pages) != 1 || len(incs) != 1 || incs[0].WatchMatches != 2 || incs[0].Severity != detect.Critical {
				t.Errorf("after a new match: pages = %d, incidents = %+v; want one page and one critical case", len(pages), incs)
			}
		})
	}
}

// A production watch never matches a staging event.
func TestStagingNeverMatchesProduction(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	staging := completions("staging", 3, export, vendorKey, 200, exportStart)
	for i := range staging {
		staging[i].Environment = "staging"
	}
	record(t, s, staging, exportStart)
	evaluateAll(t, s, exportStart, 100)
	if n := count(t, s, "incidents"); n != 0 {
		t.Fatalf("incidents after staging events = %d", n)
	}
	if got, _ := s.Watch(ctx, w.ID); !got.LastInScopeAt.IsZero() {
		t.Errorf("a staging event counts as activity in scope: %v", got.LastInScopeAt)
	}
	record(t, s, completions("production", 1, export, vendorKey, 200, exportStart.Add(time.Minute)), exportStart.Add(time.Minute))
	evaluateAll(t, s, exportStart.Add(time.Minute), 100)
	if incs, _ := s.Incidents(ctx); len(incs) != 1 || incs[0].WatchMatches != 1 {
		t.Errorf("incidents = %+v; want one production match", incs)
	}
}

func TestPreviewWatch(t *testing.T) {
	s := openStore(t, demo)
	obs := completions("read", 5, guests, vendorKey, 200, runStart)
	obs = append(obs, completions("health", 2, "GET /health", "", 200, runStart)...)
	obs = append(obs, completions("export", 1, export, "int_other", 403, runStart)...)
	staging := completions("staging", 3, export, vendorKey, 200, runStart)
	for i := range staging {
		staging[i].Environment = "staging"
	}
	record(t, s, append(obs, staging...), runStart)

	p, err := s.PreviewWatch(ctx, exportRule)
	if err != nil {
		t.Fatal(err)
	}
	want := WatchPreview{
		Scopes:  []ScopeCount{{app, app, "production", 8}, {app, app, "staging", 3}},
		InScope: 8, WatchedSeen: 1,
		Excluded: []OperationCount{{guests, 5}, {"GET /health", 2}}, ExcludedTotal: 2,
	}
	if fmt.Sprint(p) != fmt.Sprint(want) {
		t.Errorf("preview = %+v, want %+v", p, want)
	}
	w := addWatch(t, s, exportRule)
	if p, err = s.PreviewWatch(ctx, exportRule); err != nil || p.Existing == nil || *p.Existing != (WatchExistsError{ID: w.ID}) {
		t.Errorf("preview after adding = %+v, %v; want the existing watch", p, err)
	}
}
