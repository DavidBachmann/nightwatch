package cases

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const records = "GET /v1/records"

var (
	recordsRule = detect.Watch{Source: app, Service: app, Environment: "production", Operation: records, CredentialRef: vendorKey}
	// healthDefaults are the defaults of the watch_health section.
	healthDefaults = HealthSettings{Window: 20, DegradedMissing: 10, RecoveredMissing: 2}
)

func monitor(t *testing.T, s *Store, at time.Time) EvidenceReview {
	t.Helper()
	r, err := s.MonitorWatches(ctx, at, healthDefaults)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// evidenceOf returns the caller identity record of the watch.
func evidenceOf(t *testing.T, s *Store, id int64) (EvidenceRecord, WatchEvidence) {
	t.Helper()
	list, err := s.WatchEvidence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Watch.ID == id {
			if len(e.Records) != 1 || e.Records[0].Condition != ConditionCallerIdentity {
				t.Fatalf("records of %s = %+v", e.Watch.WatchID(), e.Records)
			}
			return e.Records[0], e
		}
	}
	t.Fatalf("no evidence for %s", WatchID(id))
	return EvidenceRecord{}, WatchEvidence{}
}

func requireRecord(t *testing.T, when string, rec EvidenceRecord, state EvidenceState, missing, window int) {
	t.Helper()
	if rec.State != state || rec.Missing != missing || rec.Window != window {
		t.Errorf("%s: evidence = %s, %d of %d; want %s, %d of %d", when, rec.State, rec.Missing, rec.Window, state, missing, window)
	}
}

// storedNotice is a notice about one watch as the outbox stores it.
type storedNotice struct {
	id              int64
	status          DeliveryStatus
	watchID         int64
	approvedVersion string
	notice          WatchNotice
	symptom         string
}

func watchNotices(t *testing.T, s *Store) []storedNotice {
	t.Helper()
	rows, err := s.db.Query(`SELECT id, status, watch_id, approved_version, payload, symptom FROM deliveries
		WHERE kind = 'notice' AND watch_id IS NOT NULL ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedNotice
	for rows.Next() {
		var (
			n       storedNotice
			payload []byte
		)
		if err := rows.Scan(&n.id, &n.status, &n.watchID, &n.approvedVersion, &payload, &n.symptom); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if n.notice, ok = (Delivery{Kind: KindNotice, Payload: payload}).WatchNotice(); !ok {
			t.Fatalf("notice %d has payload %s", n.id, payload)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// intermittent returns rounds of 9 completions without caller identity and
// one by another credential.
func intermittent(prefix string, rounds int, at time.Time) []observe.Observation {
	var obs []observe.Observation
	for i := range rounds {
		start := at.Add(time.Duration(i) * time.Second)
		obs = append(obs, completions(fmt.Sprintf("%s-%d-anon", prefix, i), 9, records, "", 200, start)...)
		obs = append(obs, completions(fmt.Sprintf("%s-%d-named", prefix, i), 1, records, "int_other", 200, start.Add(500*time.Millisecond))...)
	}
	return obs
}

// The owner's experiment in the store: 5 completions by another
// credential, 9 and then 1 without caller identity, a restart, 3 more
// without, a short burst by the watched credential that does not recover,
// and a sustained run that does.
func TestEvidenceDegradesAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	at := runStart

	if r := monitor(t, s, at); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("monitor before any completion = %+v", r)
	}
	if rec, e := evidenceOf(t, s, w.ID); rec.State != EvidenceUnknown || e.State() != EvidenceUnknown || !rec.Since.IsZero() {
		t.Errorf("evidence before any completion = %+v", rec)
	}

	record(t, s, completions("other", 5, records, "int_other", 200, at), at)
	r := monitor(t, s, at)
	if len(r.Changes) != 1 || r.Changes[0].State != EvidenceOK || len(r.Notices) != 0 {
		t.Errorf("monitor after another credential = %+v", r)
	}
	record(t, s, completions("anon", 9, records, "", 200, at.Add(time.Second)), at)
	if r := monitor(t, s, at); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("monitor after 9 without identity = %+v", r)
	}
	rec, e := evidenceOf(t, s, w.ID)
	requireRecord(t, "after 9 without identity", rec, EvidenceOK, 9, 14)
	if e.State() != EvidenceGap || !rec.MissingStart.Equal(runStart.Add(time.Second)) || rec.Noticed {
		t.Errorf("evidence after 9 without identity = %+v, state %s; want a gap without a notice", rec, e.State())
	}

	tenth := completions("anon-tenth", 1, records, "", 200, at.Add(2*time.Second))
	record(t, s, tenth, at)
	r = monitor(t, s, at)
	if len(r.Changes) != 1 || r.Changes[0].State != EvidenceDegraded || r.Changes[0].Missing != 10 || r.Changes[0].Window != 15 ||
		!r.Changes[0].Since.Equal(tenth[0].Time) {
		t.Errorf("monitor after the tenth = %+v", r)
	}
	notices := watchNotices(t, s)
	if len(notices) != 1 || len(r.Notices) != 1 || r.Notices[0].ID != notices[0].id {
		t.Fatalf("notices after the tenth = %+v, review %+v", notices, r.Notices)
	}
	want := WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeDegraded, Operation: records,
		Missing: 10, Window: 15, At: tenth[0].Time}
	if n := notices[0]; n.notice != want || n.watchID != w.ID || n.approvedVersion != testedVersion ||
		n.symptom != "Notice: watch W-1 cannot tell who calls GET /v1/records: 10 of the last 15 successful requests lack caller identity." {
		t.Errorf("degraded notice = %+v", n)
	}
	if d := r.Notices[0]; d.ApprovedRoute != "resend" || !d.NamesApproval() || d.CaseID() != "" {
		t.Errorf("degraded notice delivery = %+v", d)
	}
	if r := monitor(t, s, at.Add(time.Minute)); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("a second monitor = %+v", r)
	}

	s.Close()
	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rec, e = evidenceOf(t, s, w.ID)
	requireRecord(t, "after a restart", rec, EvidenceDegraded, 10, 15)
	if !rec.Noticed || e.State() != EvidenceDegraded || !rec.GapStart.Equal(tenth[0].Time) || !rec.GapEnd.IsZero() || rec.Gaps != 1 {
		t.Errorf("evidence after a restart = %+v", rec)
	}
	if r := monitor(t, s, at.Add(time.Hour)); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("monitor after a restart = %+v", r)
	}
	record(t, s, completions("anon-more", 3, records, "", 200, at.Add(3*time.Second)), at)
	record(t, s, completions("burst", 2, records, vendorKey, 200, at.Add(4*time.Second)), at)
	if r := monitor(t, s, at.Add(time.Hour)); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("monitor after a short burst with identity = %+v", r)
	}
	rec, _ = evidenceOf(t, s, w.ID)
	requireRecord(t, "after a short burst", rec, EvidenceDegraded, 13, 20)

	// The window drops the 5 completions by another credential, then the
	// 13 without identity, one per completion with identity.
	var back []observe.Observation
	for i := range 16 {
		c := completions(fmt.Sprintf("back-%d", i), 1, records, vendorKey, 200, at.Add(5*time.Second+time.Duration(i)*time.Second))
		record(t, s, c, at)
		back = append(back, c...)
		r = monitor(t, s, at.Add(time.Hour))
		if len(r.Changes) > 0 {
			break
		}
	}
	if len(back) != 16 || len(r.Changes) != 1 || r.Changes[0].State != EvidenceOK || r.Changes[0].Missing != 2 || len(r.Notices) != 1 {
		t.Fatalf("recovery after %d completions with identity = %+v", len(back), r)
	}
	notices = watchNotices(t, s)
	want = WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeRecovered, Operation: records,
		Missing: 2, Window: 20, At: back[15].Time}
	if len(notices) != 2 || notices[1].notice != want ||
		notices[1].symptom != "Notice: the warning threshold of watch W-1 for GET /v1/records has cleared: 2 of the last 20 successful requests still lack caller identity and stay unattributed." {
		t.Errorf("notices after the recovery = %+v", notices)
	}
	rec, _ = evidenceOf(t, s, w.ID)
	if rec.State != EvidenceOK || rec.Noticed || !rec.Since.Equal(back[15].Time) || !rec.GapStart.Equal(tenth[0].Time) ||
		!rec.GapEnd.Equal(back[15].Time) || rec.Gaps != 1 {
		t.Errorf("evidence after the recovery = %+v", rec)
	}
	if n := count(t, s, "audit WHERE action = 'watch.evidence' AND target = 'W-1'"); n != 3 {
		t.Errorf("evidence audit rows = %d, want 3", n)
	}
}

// Nine completions without caller identity and one with it, ten times:
// the watch degrades once, at the tenth without identity, and stays
// degraded. A short burst with identity does not end the episode, a
// sustained one does, and a later loss is a second episode.
func TestIntermittentLossDegradesOnce(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	at := runStart
	monitor(t, s, at)

	var changes []EvidenceChange
	var notices []Delivery
	pattern := intermittent("loss", 10, at)
	for i := 0; i < len(pattern); i += 10 {
		record(t, s, pattern[i:i+10], at)
		r := monitor(t, s, at)
		changes, notices = append(changes, r.Changes...), append(notices, r.Notices...)
	}
	if len(changes) != 2 || changes[0].State != EvidenceOK || changes[1].State != EvidenceDegraded ||
		changes[1].Missing != 10 || changes[1].Window != 11 || !changes[1].Since.Equal(pattern[10].Time) {
		t.Errorf("changes over 100 completions = %+v, want ok and then degraded at the 11th completion", changes)
	}
	if len(notices) != 1 {
		t.Fatalf("notices over 100 completions = %d, want 1", len(notices))
	}
	rec, _ := evidenceOf(t, s, w.ID)
	requireRecord(t, "after 90 of 100 without identity", rec, EvidenceDegraded, 18, 20)

	burst := completions("burst", 5, records, vendorKey, 200, at.Add(time.Minute))
	record(t, s, burst, at)
	if r := monitor(t, s, at); len(r.Changes) != 0 || len(r.Notices) != 0 {
		t.Errorf("monitor after a burst of 5 with identity = %+v", r)
	}
	rec, _ = evidenceOf(t, s, w.ID)
	requireRecord(t, "after a burst of 5", rec, EvidenceDegraded, 13, 20)

	// 12 more with identity leave 2 without it in the window.
	steady := completions("steady", 12, records, "int_other", 200, at.Add(2*time.Minute))
	record(t, s, steady[:11], at)
	if r := monitor(t, s, at); len(r.Changes) != 0 {
		t.Errorf("monitor after 16 with identity = %+v", r)
	}
	record(t, s, steady[11:], at)
	r := monitor(t, s, at)
	if len(r.Changes) != 1 || r.Changes[0].State != EvidenceOK || r.Changes[0].Missing != 2 || len(r.Notices) != 1 {
		t.Errorf("monitor after 17 with identity = %+v", r)
	}
	ns := watchNotices(t, s)
	if len(ns) != 2 || ns[0].notice.State != NoticeDegraded || ns[1].notice.State != NoticeRecovered ||
		!ns[1].notice.At.Equal(steady[11].Time) {
		t.Errorf("notices = %+v, want one degraded and one recovery notice", ns)
	}

	// Within the band between the two counts, the state stays as it is.
	record(t, s, completions("later", 9, records, "", 200, at.Add(3*time.Minute)), at)
	if r := monitor(t, s, at); len(r.Changes) != 0 {
		t.Errorf("monitor after 9 more without identity = %+v", r)
	}
	record(t, s, completions("later-tenth", 1, records, "", 200, at.Add(4*time.Minute)), at)
	if r := monitor(t, s, at); len(r.Changes) != 1 || r.Changes[0].State != EvidenceDegraded || len(r.Notices) != 1 {
		t.Errorf("monitor of the second episode = %+v", r)
	}
	if rec, _ := evidenceOf(t, s, w.ID); rec.Gaps != 2 || !rec.GapEnd.IsZero() {
		t.Errorf("evidence of the second episode = %+v", rec)
	}
}

// A route-only watch matches any caller, so the same loss leaves it
// healthy, and its window still shows the share without identity.
func TestRouteOnlyWatchStaysHealthy(t *testing.T) {
	s := openStore(t, demo)
	rule := recordsRule
	rule.CredentialRef = ""
	w := addWatch(t, s, rule)
	enableWatch(t, s, w)
	record(t, s, intermittent("loss", 10, runStart), runStart)
	r := monitor(t, s, runStart)
	if len(r.Changes) != 1 || r.Changes[0].State != EvidenceOK || len(r.Notices) != 0 {
		t.Errorf("monitor = %+v", r)
	}
	rec, e := evidenceOf(t, s, w.ID)
	requireRecord(t, "route-only", rec, EvidenceOK, 18, 20)
	if e.State() != EvidenceOK || rec.Gaps != 0 {
		t.Errorf("route-only evidence = %+v", rec)
	}
}

// An observe-only watch gets the state and no notice. Enabling it while
// it is degraded sends the episode's notice once.
func TestObserveOnlyEvidenceSendsNoNotice(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, recordsRule)
	record(t, s, completions("anon", 12, records, "", 200, runStart), runStart)
	r := monitor(t, s, runStart)
	if len(r.Changes) != 1 || r.Changes[0].State != EvidenceDegraded || len(r.Notices) != 0 {
		t.Errorf("monitor of an observe-only watch = %+v", r)
	}
	rec, _ := evidenceOf(t, s, w.ID)
	requireRecord(t, "observe-only", rec, EvidenceDegraded, 12, 12)
	if rec.Noticed {
		t.Errorf("evidence = %+v", rec)
	}
	if n := watchNotices(t, s); len(n) != 0 {
		t.Errorf("notices = %+v, want none", n)
	}

	enableWatch(t, s, w)
	r = monitor(t, s, runStart.Add(time.Minute))
	if len(r.Changes) != 0 || len(r.Notices) != 1 {
		t.Errorf("monitor after enabling = %+v", r)
	}
	if n := watchNotices(t, s); len(n) != 1 || n[0].notice.State != NoticeDegraded || n[0].notice.Missing != 12 || n[0].notice.Window != 12 {
		t.Errorf("notices after enabling = %+v", n)
	}
	if r := monitor(t, s, runStart.Add(time.Hour)); len(r.Notices) != 0 {
		t.Errorf("a second monitor = %+v", r)
	}
}

// A watch that the store held already met its own completions: the
// monitor starts with the latest 20 of them, so the watch shows degraded
// at once. A watch whose operation has no successful completion stays
// unknown. Denied, unapproved and conflicting completions do not count.
func TestEvidenceStartsFromStoredCompletions(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, completions("anon", 25, records, "", 200, runStart), runStart)
	cred := addWatch(t, s, recordsRule)
	unseen := recordsRule
	unseen.Operation = export
	quiet := addWatch(t, s, unseen)

	monitor(t, s, runStart)
	rec, _ := evidenceOf(t, s, cred.ID)
	requireRecord(t, "credential watch", rec, EvidenceDegraded, 20, 20)
	if rec, _ := evidenceOf(t, s, quiet.ID); rec.State != EvidenceUnknown {
		t.Errorf("watch without completions = %+v", rec)
	}

	record(t, s, completions("named", 1, records, vendorKey, 200, runStart.Add(time.Second)), runStart)
	record(t, s, completions("denied", 20, records, "", 403, runStart.Add(2*time.Second)), runStart)
	record(t, s, completions("unseen-denied", 3, export, "", 403, runStart.Add(2*time.Second)), runStart)
	record(t, s, completions("unapproved", 10, records, "", 200, runStart.Add(3*time.Second)), runStart)
	record(t, s, completions("conflicted", 10, records, "", 200, runStart.Add(4*time.Second)), runStart)
	if _, err := s.db.Exec(`UPDATE observations SET unapproved = 1 WHERE request_id LIKE 'unapproved-%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE observations SET conflict = 1 WHERE request_id LIKE 'conflicted-%'`); err != nil {
		t.Fatal(err)
	}
	monitor(t, s, runStart)
	rec, _ = evidenceOf(t, s, cred.ID)
	requireRecord(t, "after one named completion and others that do not count", rec, EvidenceDegraded, 19, 20)
	if rec, _ := evidenceOf(t, s, quiet.ID); rec.State != EvidenceUnknown {
		t.Errorf("watch with only denials = %+v", rec)
	}
	if n := watchNotices(t, s); len(n) != 0 {
		t.Errorf("observe-only watches queued notices: %+v", n)
	}
}

// One successful completion without caller identity opens a gap at once,
// long before the degraded count, and queues no notice. The gap lasts
// while the window holds such a completion, also after a recovery, and the
// record keeps the closed gap until the next one opens. A route-only watch
// with the same traffic never has a gap.
func TestGapShowsAtTheFirstCompletionWithoutIdentity(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	rule := recordsRule
	rule.CredentialRef = ""
	routeOnly := addWatch(t, s, rule)
	enableWatch(t, s, routeOnly)
	at := runStart
	monitor(t, s, at)

	anon := completions("anon", 1, records, "", 200, at)
	record(t, s, anon, at)
	if r := monitor(t, s, at); len(r.Notices) != 0 || len(r.Changes) != 2 {
		t.Errorf("monitor after one completion without identity = %+v, want two changes to ok and no notice", r)
	}
	rec, e := evidenceOf(t, s, w.ID)
	requireRecord(t, "after one without identity", rec, EvidenceOK, 1, 1)
	if e.StateOf(rec) != EvidenceGap || e.State() != EvidenceGap || !rec.MissingStart.Equal(anon[0].Time) || !rec.MissingEnd.IsZero() ||
		rec.Gaps != 0 {
		t.Errorf("evidence after one without identity = %+v, state %s", rec, e.State())
	}
	if rec, e := evidenceOf(t, s, routeOnly.ID); e.State() != EvidenceOK || !rec.MissingStart.IsZero() {
		t.Errorf("route-only evidence = %+v, state %s", rec, e.State())
	}

	named := completions("named", 20, records, vendorKey, 200, at.Add(time.Second))
	record(t, s, named[:19], at)
	monitor(t, s, at)
	if rec, e := evidenceOf(t, s, w.ID); e.State() != EvidenceGap || rec.Missing != 1 || rec.Window != 20 || !rec.MissingEnd.IsZero() {
		t.Errorf("evidence after 19 with identity = %+v, state %s", rec, e.State())
	}
	record(t, s, named[19:], at)
	monitor(t, s, at)
	rec, e = evidenceOf(t, s, w.ID)
	requireRecord(t, "after 20 with identity", rec, EvidenceOK, 0, 20)
	if e.State() != EvidenceOK || !rec.MissingStart.Equal(anon[0].Time) || !rec.MissingEnd.Equal(named[19].Time) {
		t.Errorf("evidence after the gap closed = %+v, state %s", rec, e.State())
	}

	again := completions("again", 1, records, "", 200, at.Add(2*time.Second))
	record(t, s, again, at)
	monitor(t, s, at)
	if rec, e := evidenceOf(t, s, w.ID); e.State() != EvidenceGap || !rec.MissingStart.Equal(again[0].Time) || !rec.MissingEnd.IsZero() {
		t.Errorf("evidence after a second gap opened = %+v, state %s", rec, e.State())
	}
	if n := watchNotices(t, s); len(n) != 0 {
		t.Errorf("notices = %+v, want none", n)
	}
}

// A watch whose approval the notifier refused holds its notice, as it
// holds its pages. A new approval keeps the old notice private, and the
// watch shows it as a held backlog. The watch is still degraded, so the
// monitor queues one current notice under the new approval. Only a release
// of notices sends the old one on.
func TestHeldWatchHoldsItsNotice(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil || !ok {
		t.Fatalf("refusal = %t, %v", ok, err)
	}
	if got := sendNotices(t, s, watchNow); len(got) != 1 || got[0] != `["W-1"]` {
		t.Fatalf("hold notices = %q", got)
	}

	at := runStart
	record(t, s, completions("anon", 10, records, "", 200, at), at)
	if r := monitor(t, s, at); len(r.Notices) != 1 {
		t.Fatalf("monitor = %+v, want one notice", r)
	}
	if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim = %+v, %v, %v; want the notice held", d, ok, err)
	}
	if _, e := evidenceOf(t, s, w.ID); e.HeldNotices != 1 {
		t.Errorf("held notices = %d, want 1", e.HeldNotices)
	}
	if h, err := s.Health(ctx); err != nil || h.HeldDeliveries != 1 || !h.OldestPendingDeliveryAt.IsZero() {
		t.Errorf("health = %+v, %v; want one held delivery and none pending", h, err)
	}

	acceptTestPage(t, s, w, changedVersion)
	c, err := tryEnable(s, w.ID, "sara", at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c.Recovery == nil || c.Recovery.BacklogChoice != BacklogKeptPrivate || c.Released != 0 {
		t.Errorf("enabling = %+v, want the held notice kept private", c)
	}
	if got := watchFromList(t, s, w.ID); got.HeldNotices != 1 || got.DeliveryWarning() != WarningHeldBacklog {
		t.Errorf("watch after the new approval = %+v, want one held notice as a backlog", got)
	}
	r := monitor(t, s, at.Add(time.Minute))
	if len(r.Notices) != 1 || len(r.Changes) != 0 {
		t.Fatalf("monitor after the new approval = %+v, want one current notice", r)
	}
	d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Minute), time.Minute)
	if err != nil || !ok || d.ID != r.Notices[0].ID || d.ApprovedVersion != changedVersion || d.ApprovedRoute != "resend" {
		t.Fatalf("claim after the new approval = %+v, %v, %v; want the current notice", d, ok, err)
	}
	// The enabling kept the backlog private, so the current notice holds no
	// count and no time from before the approval.
	if n, ok := d.WatchNotice(); !ok || n.State != NoticeDegraded || n.Missing != 0 || n.Window != 0 || !n.At.IsZero() ||
		!n.SinceApproval || strings.Contains(string(d.Payload), `"at"`) {
		t.Errorf("current notice payload = %s", d.Payload)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_c", Route: "resend", RecipientVersion: changedVersion},
		at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim after the current notice = %+v, %v, %v; want the old notice held", d, ok, err)
	}
	if r := monitor(t, s, at.Add(time.Hour)); len(r.Notices) != 0 {
		t.Errorf("a second monitor = %+v, want no notice", r)
	}

	rel, err := s.ReleaseHeld(ctx, w.ID, ReleaseKinds{Notices: true}, "sara", at.Add(2*time.Hour))
	if err != nil || rel.Released != 1 || rel.Watch.HeldNotices != 0 {
		t.Fatalf("release = %+v, %v; want the old notice released", rel, err)
	}
	d, ok, err = s.ClaimDelivery(ctx, at.Add(2*time.Hour), time.Minute)
	if err != nil || !ok || d.Kind != KindNotice || d.ApprovedVersion != changedVersion {
		t.Fatalf("claim after the release = %+v, %v, %v", d, ok, err)
	}
	if n, ok := d.WatchNotice(); !ok || n.State != NoticeDegraded || n.WatchID != "W-1" {
		t.Errorf("released notice payload = %s", d.Payload)
	}
	if _, e := evidenceOf(t, s, w.ID); e.HeldNotices != 0 {
		t.Errorf("held notices after the release = %d", e.HeldNotices)
	}
}

// An approval of new recipients that keeps the backlog private bounds the
// watch's later notices: they count only completions stored after the
// approval, also when the monitor reads earlier ones after it, and they
// show no earlier time. A release shows the whole window.
func TestApprovalBoundsEvidenceNotices(t *testing.T) {
	for _, release := range []bool{false, true} {
		t.Run(fmt.Sprintf("release %t", release), func(t *testing.T) {
			s := openStore(t, demo)
			w := addWatch(t, s, recordsRule)
			enableWatch(t, s, w)
			if _, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil {
				t.Fatal(err)
			}
			sendNotices(t, s, watchNow)
			at := runStart
			anon := completions("anon", 10, records, "", 200, at)
			record(t, s, anon, at)
			monitor(t, s, at)
			// Two more arrive before the approval, and the monitor reads them
			// after it.
			record(t, s, completions("late", 2, records, "", 200, at.Add(time.Second)), at)
			acceptTestPage(t, s, w, changedVersion)
			a, err := s.WatchApproval(ctx, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.EnableWatch(ctx, w.ID, a, release, "sara", at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			current := monitor(t, s, at.Add(time.Minute)).Notices
			if len(current) != 1 {
				t.Fatalf("current notices = %d, want 1", len(current))
			}
			stored := watchNotices(t, s)
			n := stored[len(stored)-1].notice
			want := WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeDegraded, Operation: records,
				Missing: 12, Window: 12, At: anon[9].Time}
			if !release {
				want.Missing, want.Window, want.At, want.SinceApproval = 0, 0, time.Time{}, true
			}
			if n != want {
				t.Errorf("current notice = %+v, want %+v", n, want)
			}

			named := completions("named", 18, records, vendorKey, 200, at.Add(2*time.Second))
			record(t, s, named[:17], at)
			if r := monitor(t, s, at.Add(time.Minute)); len(r.Notices) != 0 {
				t.Fatalf("notices after 17 with identity = %+v", r.Notices)
			}
			record(t, s, named[17:], at)
			r := monitor(t, s, at.Add(time.Minute))
			if len(r.Notices) != 1 {
				t.Fatalf("notices after 18 with identity = %+v, want the recovery notice", r.Notices)
			}
			stored = watchNotices(t, s)
			n = stored[len(stored)-1].notice
			want = WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeRecovered, Operation: records,
				Missing: 2, Window: 20, At: named[17].Time}
			if !release {
				want.Missing, want.Window, want.SinceApproval = 0, 18, true
			}
			if n != want {
				t.Errorf("recovery notice = %+v, want %+v", n, want)
			}
		})
	}
}

// The notifier refuses a notice because the recipients changed after the
// test page. The notice waits, the watch's approval gets the refusal and
// one hold notice goes to the primary route. A disconnect cancels the
// waiting notice, and health does not count it as failed.
func TestRefusedWatchNoticeWaits(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, recordsRule)
	enableWatch(t, s, w)
	at := runStart
	record(t, s, completions("anon", 10, records, "", 200, at), at)
	monitor(t, s, at)
	d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || d.Kind != KindNotice || !d.NamesApproval() {
		t.Fatalf("claim = %+v, %v, %v; want the watch notice", d, ok, err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	if got := watchFromList(t, s, w.ID); got.ApprovalRefused != WarningRecipientsChanged {
		t.Errorf("watch after the refusal = %+v", got)
	}
	hold, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || hold.Kind != KindNotice || string(hold.Payload) != `["W-1"]` {
		t.Fatalf("claim after the refusal = %+v, %v, %v; want the hold notice", hold, ok, err)
	}
	if err := s.MarkAccepted(ctx, hold, Receipt{Provider: "resend", ProviderRef: "re_h"}, at); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim after the hold notice = %+v, %v, %v; want the watch notice held", d, ok, err)
	}
	if n := watchNotices(t, s); len(n) != 1 || n[0].status != DeliveryPending {
		t.Errorf("watch notices = %+v, want the one pending", n)
	}
	var refusal, held string
	if err := s.db.QueryRow(`SELECT result FROM audit WHERE action = ? ORDER BY sequence DESC LIMIT 1`, AuditWatchApprovalRefused).Scan(&refusal); err != nil ||
		!strings.Contains(refusal, "a notice of W-1") {
		t.Errorf("refusal audit = %q, %v", refusal, err)
	}
	if err := s.db.QueryRow(`SELECT result FROM audit WHERE action = ? AND target = ? AND result LIKE 'held:%'`,
		AuditDeliveryResult, d.Key()).Scan(&held); err != nil ||
		!strings.HasSuffix(held, "it stays private until an operator releases it under a new approval of W-1") {
		t.Errorf("hold audit = %q, %v", held, err)
	}

	if _, err := s.DisconnectWatch(ctx, w.ID, "jon", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r := monitor(t, s, at.Add(time.Minute)); r.Cancelled != 1 {
		t.Errorf("monitor after the disconnect = %+v, want the notice cancelled", r)
	}
	if n := watchNotices(t, s); len(n) != 1 || n[0].status != DeliveryFailed {
		t.Errorf("watch notices after the disconnect = %+v", n)
	}
	if h, err := s.Health(ctx); err != nil || h.FailedDeliveries != 0 || h.HeldDeliveries != 0 {
		t.Errorf("health = %+v, %v", h, err)
	}
	if list, err := s.WatchEvidence(ctx); err != nil || len(list) != 0 {
		t.Errorf("evidence of a disconnected watch = %+v, %v", list, err)
	}
}

func TestMonitorRefusesBadSettings(t *testing.T) {
	s := openStore(t, demo)
	for _, set := range []HealthSettings{{}, {Window: 20, DegradedMissing: 21}, {Window: 20, DegradedMissing: 10, RecoveredMissing: 10}} {
		if _, err := s.MonitorWatches(ctx, runStart, set); err == nil {
			t.Errorf("MonitorWatches(%+v) succeeded", set)
		}
	}
}

// A watch notice, a baseline notice and a notice that lists watch IDs each
// read only as themselves.
func TestNoticePayloadsCoexist(t *testing.T) {
	watch, err := json.Marshal(WatchNotice{WatchID: "W-1", Condition: ConditionCallerIdentity, State: NoticeDegraded,
		Operation: records, Missing: 10, Window: 20, At: runStart})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := json.Marshal(BaselineNotice{Feed: "api", WindowStart: runStart, WindowEnd: runStart.Add(10 * time.Minute),
		Reason: BaselineTooManyRows})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		payload         []byte
		watch, baseline bool
	}{
		{watch, true, false},
		{baseline, false, true},
		{[]byte(`["W-1"]`), false, false},
	} {
		d := Delivery{Kind: KindNotice, Payload: tc.payload}
		if _, ok := d.WatchNotice(); ok != tc.watch {
			t.Errorf("WatchNotice(%s) = %t", tc.payload, ok)
		}
		if _, ok := d.BaselineNotice(); ok != tc.baseline {
			t.Errorf("BaselineNotice(%s) = %t", tc.payload, ok)
		}
	}
	if _, ok := (Delivery{Kind: KindPage, Payload: watch}).WatchNotice(); ok {
		t.Error("a page reads as a watch notice")
	}
}
