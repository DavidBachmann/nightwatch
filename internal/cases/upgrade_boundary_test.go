package cases

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An upgrade from version 17, the schema without an approval boundary. A
// watch is degraded under recipients A, its delivery is held, and Jón
// approves B and keeps the backlog private. Version 17 then queued a
// current warning with the counts and the time of A's requests, and the
// notifier was offline, so it waits for a retry. The upgrade replaces that
// warning: B gets only the current condition and the logging advice. The
// held notice of A keeps its counts for an explicit release, and health
// counts no failure.
func TestUpgradeWithholdsCountsThatNoBoundaryChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	if _, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil {
		t.Fatal(err)
	}
	sendNotices(t, s, watchNow)
	at := runStart
	anon := completions("anon", 10, records, "", 200, at)
	record(t, s, anon, at)
	record(t, s, completions("named", 1, records, vendorKey, 200, at.Add(time.Second)), at)
	monitor(t, s, at)
	acceptTestPage(t, s, w, changedVersion)
	if _, err := tryEnable(s, w.ID, "sara", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	current := monitor(t, s, at.Add(time.Minute)).Notices
	if len(current) != 1 {
		t.Fatalf("current notices = %d, want 1", len(current))
	}
	// Version 17 stored the counts and the time of A's requests in it.
	old := WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeDegraded, Operation: records,
		Missing: 10, Window: 11, At: anon[9].Time}
	payload, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE deliveries SET payload = ?, symptom = ? WHERE id = ?`, payload,
		"Notice: watch W-1 cannot tell who calls GET /v1/records: 10 of the last 11 successful requests lack caller identity.",
		current[0].ID); err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Minute), time.Minute)
	if err != nil || !ok || d.ID != current[0].ID {
		t.Fatalf("claim = %+v, %v, %v; want the current warning", d, ok, err)
	}
	if err := s.ScheduleRetry(ctx, d, "the notifier did not answer", at.Add(2*time.Minute), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Back to the schema of version 17.
	for _, column := range []string{"shown_after", "shown", "since_id", "gap_missing"} {
		if _, err := s.db.Exec(`ALTER TABLE watch_health DROP COLUMN ` + column); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`ALTER TABLE job_results DROP COLUMN response_model`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`ALTER TABLE jobs DROP COLUMN rule_decides`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(undoWatchTriggers + `DROP TABLE containment; DROP TABLE watch_questions; DROP TABLE job_request_sets;
		ALTER TABLE jobs DROP COLUMN question`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = 17`); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := monitor(t, s, at.Add(time.Hour))
	if len(r.Notices) != 1 {
		t.Fatalf("notices after the upgrade = %+v, want one new current warning", r.Notices)
	}
	ns := watchNotices(t, s)
	if len(ns) != 3 {
		t.Fatalf("notices = %+v, want A's held one, the replaced one and the new one", ns)
	}
	if n := ns[0]; n.status != DeliveryPending || n.approvedVersion != testedVersion || n.notice.Missing != 10 {
		t.Errorf("A's held notice = %+v, want it held with its counts", n)
	}
	var replaced string
	if err := s.db.QueryRow(`SELECT last_error FROM deliveries WHERE id = ?`, ns[1].id).Scan(&replaced); err != nil ||
		ns[1].status != DeliveryFailed || replaced != ReplacedAtUpgrade {
		t.Errorf("the old current warning = %+v, last error %q, %v; want it replaced", ns[1], replaced, err)
	}
	want := WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeDegraded, Operation: records,
		SinceApproval: true}
	if n := ns[2]; n.status != DeliveryPending || n.approvedVersion != changedVersion || n.notice != want ||
		n.symptom != "Notice: watch W-1 cannot tell who calls GET /v1/records. The counts from before the approval stay private." {
		t.Errorf("new current warning = %+v, want %+v without counts or time", n, want)
	}
	d, ok, err = s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute)
	if err != nil || !ok || d.ID != ns[2].id || strings.Contains(string(d.Payload), `"at"`) ||
		strings.Contains(string(d.Payload), `"missing":10`) {
		t.Errorf("claim after the upgrade = %+v, %v, %v; want the new warning without counts", d, ok, err)
	}
	if h, err := s.Health(ctx); err != nil || h.FailedDeliveries != 0 {
		t.Errorf("health = %+v, %v; want no failed delivery", h, err)
	}
	if r := monitor(t, s, at.Add(2*time.Hour)); len(r.Notices) != 0 {
		t.Errorf("a second monitor = %+v, want no notice", r.Notices)
	}
}
