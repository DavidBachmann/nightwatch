package cases

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func archived(o Options) Options {
	o.Archive = "Box"
	return o
}

// openCase opens NW-42 from one window, and matchAgain lets the window fire
// once more.
func openCase(t *testing.T, s *Store, at time.Time) {
	t.Helper()
	ingestAll(t, s, reads("a", 3, minute, "region-1"), at)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), at, fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
}

func matchAgain(t *testing.T, s *Store, id string, at time.Time) {
	t.Helper()
	ingestAll(t, s, reads(id, 1, minute.Add(10*time.Second), "region-1"), at)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), at, fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
}

func claimArchive(t *testing.T, s *Store, at time.Time) (ArchiveClaim, bool) {
	t.Helper()
	c, ok, err := s.ClaimArchive(ctx, at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return c, ok
}

func mustArchive(t *testing.T, s *Store, at time.Time) ArchiveClaim {
	t.Helper()
	c, ok := claimArchive(t, s, at)
	if !ok {
		t.Fatalf("no archive copy is due at %s", at)
	}
	if err := s.StoreArchive(ctx, c, ArchiveFile{Handle: "77", Link: "https://x.test/77"}, at); err != nil {
		t.Fatal(err)
	}
	return c
}

func notDue(t *testing.T, s *Store, at time.Time, why string) {
	t.Helper()
	if c, ok := claimArchive(t, s, at); ok {
		t.Fatalf("%s: claim = %+v, want none", why, c)
	}
}

func TestArchivePace(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	first := mustArchive(t, s, now)
	if first.File.Handle != "" || first.Attempts != 1 || first.IncidentID != 42 {
		t.Errorf("first claim = %+v", first)
	}
	notDue(t, s, now.Add(24*time.Hour), "a case at rest")

	// A change that a person looks for waits for the short gap only.
	if _, _, err := s.Acknowledge(ctx, 42, "ada", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(ArchiveGap-time.Second), "inside the gap")
	now = now.Add(ArchiveGap)
	if c := mustArchive(t, s, now); c.File.Handle != "77" || c.Revision <= first.Revision {
		t.Errorf("second claim = %+v", c)
	}

	// More matches alone wait for the slow pace, and many of them make one
	// upload.
	for i, id := range []string{"b", "c", "d"} {
		matchAgain(t, s, id, now.Add(time.Duration(i+1)*time.Minute))
	}
	notDue(t, s, now.Add(ArchiveSlowGap), "only more matches")
	now = now.Add(time.Minute + ArchiveSlowGap)
	c, ok := claimArchive(t, s, now)
	if !ok {
		t.Fatal("the matches never reach the archive")
	}

	// A change during the upload is not lost, whichever kind it is.
	matchAgain(t, s, "e", now.Add(time.Second))
	if err := s.StoreArchive(ctx, c, ArchiveFile{Handle: "77", Link: "https://x.test/77"}, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(ArchiveSlowGap), "a match during the upload")
	if _, err := s.Resolve(ctx, 42, "ada", "done", "", now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2*time.Second + ArchiveGap)
	c, ok = claimArchive(t, s, now)
	if !ok {
		t.Fatal("the resolution did not hurry the upload")
	}
	mustRecord := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mustRecord(s.StoreArchive(ctx, c, ArchiveFile{Handle: "77", Link: "https://x.test/77"}, now))
	notDue(t, s, now.Add(24*time.Hour), "a resolved case at rest")
	if rec, err := s.CaseRecord(ctx, 42); err != nil || rec.Archive == nil || *rec.Archive != (ArchiveCopy{Link: "https://x.test/77", Current: true}) {
		t.Errorf("copy = %+v, %v", rec.Archive, err)
	}
}

// A question alone sends no file. Its answer waits for the slow pace.
func TestArchiveTakesAQuestionWithItsAnswer(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	mustArchive(t, s, now)
	if err := s.AddQuestion(ctx, 42, "1766807001.000100", "Which region?", "", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(24*time.Hour), "a question without an answer")
	q, ok, err := s.DueQuestion(ctx, now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("due question = %t, %v", ok, err)
	}
	if err := s.AnswerQuestion(ctx, q, "region-1", true, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(ArchiveSlowGap), "an answer")
	mustArchive(t, s, now.Add(2*time.Minute+ArchiveSlowGap))
}

// A new change does not cut the wait after a failure short.
func TestArchiveRetry(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	c, _ := claimArchive(t, s, now)
	if err := s.RetryArchive(ctx, c, ArchiveFile{}, "http_503", now.Add(5*time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Acknowledge(ctx, 42, "ada", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(4*time.Minute), "before the next try")
	if rec, err := s.CaseRecord(ctx, 42); err != nil || *rec.Archive != (ArchiveCopy{LastError: "http_503"}) {
		t.Errorf("copy = %+v, %v", rec.Archive, err)
	}
	if c := mustArchive(t, s, now.Add(5*time.Minute)); c.Attempts != 2 {
		t.Errorf("claim = %+v, want the second attempt", c)
	}
}

// Cases from before archiving stay out until they change again, and the
// setting counts at each start.
func TestArchiveLeavesOldCasesOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	open := func(o Options) *Store {
		s, err := Open(ctx, path, o)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	now := minute.Add(2 * time.Minute)
	s := open(demo)
	openCase(t, s, now)
	s.Close()

	s = open(archived(demo))
	notDue(t, s, now.Add(time.Hour), "an old case")
	if rec, err := s.CaseRecord(ctx, 42); err != nil || rec.Archive != nil {
		t.Errorf("copy of an old case = %+v, %v", rec.Archive, err)
	}
	if _, _, err := s.Acknowledge(ctx, 42, "ada", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mustArchive(t, s, now.Add(time.Hour))
	s.Close()

	s = open(demo)
	defer s.Close()
	if _, err := s.Resolve(ctx, 42, "ada", "done", "email", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	notDue(t, s, now.Add(3*time.Hour), "archiving is off")
	for {
		d, ok, err := s.ClaimDelivery(ctx, now.Add(3*time.Hour), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if d.ArchiveLink || d.ArchiveHandle != "" {
			t.Errorf("%s links to the archive while archiving is off", d.Key())
		}
	}
}

// The first attempt fixes the file that a delivery names, also when it
// names none and when the attempt does not count.
func TestDeliveryKeepsItsArchiveFile(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	claim := func(at time.Time) Delivery {
		t.Helper()
		d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
		if err != nil || !ok {
			t.Fatalf("claim = %v, %v", ok, err)
		}
		return d
	}
	d := claim(now)
	if !d.ArchiveLink || d.ArchiveHandle != "" {
		t.Fatalf("first attempt = %v %q, want the folder", d.ArchiveLink, d.ArchiveHandle)
	}
	if err := s.ReleaseDelivery(ctx, d, "shutdown", now); err != nil {
		t.Fatal(err)
	}
	mustArchive(t, s, now)
	d = claim(now.Add(time.Second))
	if !d.ArchiveLink || d.ArchiveHandle != "" || d.Attempts != 1 {
		t.Errorf("retry = attempt %d with the file %q, want none", d.Attempts, d.ArchiveHandle)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_1"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(ctx, 42, "ada", "done", "email", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d = claim(now.Add(time.Minute)); d.Kind != KindExport || !d.ArchiveLink || d.ArchiveHandle != "77" {
		t.Errorf("case file = %s with the file %q, want 77", d.Kind, d.ArchiveHandle)
	}
}

// An attempt from before archiving fixed the text without a link, also when
// a shutdown gave it back.
func TestDeliveryFromBeforeTheArchiveKeepsItsText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	now := minute.Add(2 * time.Minute)
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	openCase(t, s, now)
	d, ok, err := s.ClaimDelivery(ctx, now, time.Minute)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := s.ReleaseDelivery(ctx, d, "shutdown", now); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(ctx, path, archived(demo)); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := range 2 {
		if d, ok, err = s.ClaimDelivery(ctx, now.Add(time.Duration(i)*time.Hour), time.Minute); err != nil || !ok || d.ArchiveLink {
			t.Errorf("retry %d = %v, %v, link %v; want the text of the first attempt", i, ok, err, d.ArchiveLink)
		}
	}
}

// Without the archive, the database holds no trace beyond two empty tables.
func TestNoArchiveLeavesNoTrace(t *testing.T) {
	s := openStore(t, demo)
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	if _, _, err := s.ClaimDelivery(ctx, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	var triggers int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'case_archive_audit'`).Scan(&triggers); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "case_archive") + count(t, s, "delivery_archive") + triggers; n != 0 {
		t.Errorf("%d rows and triggers, want none", n)
	}
}

// The audit row of an import names its feed, and a feed can have a name that
// looks like a case ID in lower case. No audit row may make a change fail.
func TestArchiveIgnoresOtherAuditTargets(t *testing.T) {
	s := openStore(t, archived(demo))
	if _, err := s.StartFeed(ctx, "nw-42", "api", "production", "b", observedAt); err != nil {
		t.Fatal(err)
	}
	sc := apiScope("b", time.Time{})
	sc.Feed = "nw-42"
	if _, err := s.ImportHistory(ctx, HistoryRequest{Scope: sc, Observations: completions("h", 3, export, vendorKey, 200, observedAt.Add(-time.Hour)),
		Lines: 3, Actor: "ada", Hole: time.Minute}, observedAt); err != nil {
		t.Errorf("import: %v", err)
	}
	for _, target := range []string{"NW-7", "NW-", "NW-x", "a/NW-7/1/primary", "NW-99999999999999999999", "nw-7"} {
		if err := appendAudit(ctx, s.db, observedAt, AuditIncidentState, target, "x"); err != nil {
			t.Errorf("audit of %s: %v", target, err)
		}
	}
	if n := count(t, s, "case_archive"); n != 0 {
		t.Errorf("%d rows for cases that do not exist", n)
	}
}

// Only a real change of the effect makes the copy out of date.
func TestArchiveEffect(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	mustArchive(t, s, now)
	effects := func(at time.Time) int {
		t.Helper()
		ids, err := s.ArchiveEffects(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return len(ids)
	}
	if n := effects(now); n != 0 {
		t.Fatalf("%d effects without an action", n)
	}
	if _, err := s.db.Exec(`INSERT INTO containment (incident_id, state) VALUES (42, 'done')`); err != nil {
		t.Fatal(err)
	}
	record := func(effect string, next time.Time) {
		t.Helper()
		if err := s.RecordArchiveEffect(ctx, 42, effect, next); err != nil {
			t.Fatal(err)
		}
	}
	record("pending", now.Add(time.Minute))
	record("", now.Add(time.Minute))
	if effects(now) != 0 || effects(now.Add(time.Minute)) != 1 {
		t.Error("the next look has the wrong time")
	}
	notDue(t, s, now.Add(time.Hour), "the same effect")
	record("verified", now.Add(time.Minute))
	mustArchive(t, s, now.Add(ArchiveGap))
	record("failed", time.Time{})
	if n := effects(now.Add(1000 * time.Hour)); n != 0 {
		t.Errorf("%d effects after the last look", n)
	}
	mustArchive(t, s, now.Add(2*ArchiveGap))
	notDue(t, s, now.Add(1000*time.Hour), "a final effect")
}

// A match whose observation later conflicts changes the counts of the case.
func TestArchiveFollowsALaterConflict(t *testing.T) {
	s := openStore(t, archived(demo))
	now := minute.Add(2 * time.Minute)
	openCase(t, s, now)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", observedAt); err != nil {
		t.Fatal(err)
	}
	o := liveRead("r-1", "GET /v1/items", observedAt)
	if _, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{o}, observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO incident_observations (incident_id, observation_id) SELECT 42, id FROM observations`); err != nil {
		t.Fatal(err)
	}
	mustArchive(t, s, now)
	o.Status = 500
	if res, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{o}, observedAt.Add(time.Second)); err != nil || res.Conflicts != 1 {
		t.Fatalf("conflict = %+v, %v", res, err)
	}
	notDue(t, s, now.Add(ArchiveSlowGap), "inside the slow gap")
	mustArchive(t, s, now.Add(ArchiveGap+ArchiveSlowGap))
}

// The file of a case stays in the storage that holds it. After a change of
// the storage, the case shows no copy until the new one has it.
func TestArchiveInAnotherStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	now := minute.Add(2 * time.Minute)
	reopen := func(s *Store, label string) *Store {
		t.Helper()
		if s != nil {
			s.Close()
		}
		o := demo
		o.Archive = label
		s, err := Open(ctx, path, o)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	state := func(s *Store) *ArchiveCopy {
		t.Helper()
		rec, err := s.CaseRecord(ctx, 42)
		if err != nil {
			t.Fatal(err)
		}
		return rec.Archive
	}
	s := reopen(nil, "Box")
	openCase(t, s, now)
	mustArchive(t, s, now)
	s = reopen(s, "Documents")
	defer func() { s.Close() }()
	if a := state(s); a != nil {
		t.Errorf("copy = %+v, want none in the new storage", a)
	}
	if _, err := s.Resolve(ctx, 42, "ada", "done", "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if a := state(s); a == nil || *a != (ArchiveCopy{}) {
		t.Errorf("copy = %+v, want one that waits without a link", a)
	}
	c, ok := claimArchive(t, s, now.Add(time.Hour))
	if !ok || c.File.Handle != "77" {
		t.Fatalf("claim = %+v, %v", c, ok)
	}
	// A failure keeps the old file, and it does not count as one here.
	if err := s.RetryArchive(ctx, c, c.File, "http_503", now.Add(2*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if a := state(s); a == nil || *a != (ArchiveCopy{LastError: "http_503"}) {
		t.Errorf("copy = %+v, want a failure without a link", a)
	}
	mustArchive(t, s, now.Add(2*time.Hour))
	if a := state(s); a == nil || !a.Current || a.Link == "" {
		t.Errorf("copy = %+v, want the new file", a)
	}
}

// What changed while the archive was off counts when it is on again. What
// did not change stays at rest.
func TestArchiveOnAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	now := minute.Add(2 * time.Minute)
	var s *Store
	reopen := func(o Options) {
		t.Helper()
		if s != nil {
			s.Close()
		}
		var err error
		if s, err = Open(ctx, path, o); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { s.Close() }()
	reopen(archived(demo))
	openCase(t, s, now)
	mustArchive(t, s, now)
	reopen(demo)
	reopen(archived(demo))
	notDue(t, s, now.Add(24*time.Hour), "nothing changed")
	reopen(demo)
	if _, err := s.Resolve(ctx, 42, "ada", "done", "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	reopen(archived(demo))
	mustArchive(t, s, now.Add(time.Hour))
	reopen(archived(demo))
	notDue(t, s, now.Add(24*time.Hour), "after a plain restart")
}

// The notifier refused the recipients, so nothing went out. The page that a
// new approval releases links to the file that exists by then.
func TestHeldPageFixesItsLinkAgain(t *testing.T) {
	s := openStore(t, archived(demo))
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if !d.ArchiveLink || d.ArchiveHandle != "" {
		t.Fatalf("first attempt = %v %q", d.ArchiveLink, d.ArchiveHandle)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "delivery_archive"); n != 0 {
		t.Errorf("%d fixed links after the hold", n)
	}
}
