package cases

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// sendNotices claims every notice that is due at the time and records its
// acceptance. It returns the payloads.
func sendNotices(t *testing.T, s *Store, at time.Time) []string {
	t.Helper()
	var payloads []string
	for {
		var payload string
		err := s.db.QueryRow(`SELECT payload FROM deliveries WHERE kind = 'notice' AND status = 'pending' ORDER BY id LIMIT 1`).Scan(&payload)
		if err != nil {
			return payloads
		}
		d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
		if err != nil || !ok || d.Kind != KindNotice || string(d.Payload) != payload {
			t.Fatalf("claim = %+v, %v, %v; want the notice", d, ok, err)
		}
		if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_n"}, at); err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, payload)
	}
}

// requireCancelled checks that the page of NW-42 is cancelled, and that
// health and the watch list do not count it.
func requireCancelled(t *testing.T, s *Store, id int64) {
	t.Helper()
	sendNotices(t, s, exportStart.Add(time.Hour))
	pages := casePages(t, s)
	if len(pages) != 1 || pages[0].Status != DeliveryFailed || pages[0].LastError != CancelledHeldDelivery {
		t.Errorf("pages = %+v, want the held page cancelled", pages)
	}
	h, err := s.Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if h.FailedDeliveries != 0 || !h.OldestFailedDeliveryAt.IsZero() || !h.OldestPendingDeliveryAt.IsZero() {
		t.Errorf("health = %+v, want no failed and no pending delivery", h)
	}
	if w := watchFromList(t, s, id); w.PendingPages != 0 || w.DeliveryWarning() != "" {
		t.Errorf("watch = %+v, warning %q; want none", w, w.DeliveryWarning())
	}
	if d, ok, err := s.ClaimDelivery(ctx, exportStart.Add(time.Hour), time.Minute); err != nil || ok && d.Kind != KindNotice {
		t.Errorf("claim = %+v, %v, %v; want no page", d, ok, err)
	}
}

// A page waits for a new approval, and then the operator disconnects the
// watch. The disconnect cancels the page.
func TestDisconnectCancelsHeldPage(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, _, _ := s.ClaimDelivery(ctx, at, time.Minute)
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	c, err := s.DisconnectWatch(ctx, w.ID, "sara", at)
	if err != nil {
		t.Fatal(err)
	}
	if c.Cancelled != 1 || c.PendingPages != 0 {
		t.Errorf("disconnect = %+v, want 1 cancelled and none pending", c)
	}
	requireCancelled(t, s, w.ID)
}

// The operator disconnects the watch while its page is in flight, and the
// notifier then refuses the page. The refusal cancels it.
func TestRefusalAfterDisconnectCancelsPage(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, _, _ := s.ClaimDelivery(ctx, at, time.Minute)
	if c, err := s.DisconnectWatch(ctx, w.ID, "sara", at); err != nil || c.Cancelled != 0 || c.PendingPages != 1 {
		t.Fatalf("disconnect = %+v, %v; want the page in flight pending", c, err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, s, w.ID)
	if n := count(t, s, "deliveries WHERE kind = 'notice'"); n != 0 {
		t.Errorf("notices = %d, want none for a disconnected watch", n)
	}
}

// After the upgrade, a disconnected watch from before recipient versions
// has a pending page that no approval can release. ReviewHolds cancels it.
func TestUpgradeCancelsHeldPageOfDisconnectedWatch(t *testing.T) {
	path, db := legacyDatabase(t, 7)
	at := formatTime(minute)
	for _, q := range []string{
		`INSERT INTO watches (id, source, service, environment, operation, credential_ref, outcome, mapping_version, mode,
			start_after, created_by, created_at, enabled_by, enabled_at, disconnected_by, disconnected_at, updated_at)
			VALUES (1, 'fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/items/:id/export.csv', 'int_7f3a', 'success',
				1, 'paused', 0, 'jon', ?, 'jon', ?, 'jon', ?, ?)`,
		`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state, first_seen,
			last_seen, opened_at, updated_at, watch_id, watch_matches)
			VALUES (42, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'detected', ?, ?, ?, ?, 1, 1)`,
		`INSERT INTO deliveries (incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, created_at, updated_at, kind)
			VALUES (42, 1, 'primary', 'pending', 'critical', 'Watch W-1: 1 match.', ?, 'https://x/NW-42', 0, ?, ?, ?, 'page')`,
	} {
		args := make([]any, strings.Count(q, "?"))
		for i := range args {
			args[i] = at
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.ReviewHolds(ctx, minute)
	if err != nil || r.Cancelled != 1 || r.Notice != nil {
		t.Fatalf("ReviewHolds() = %+v, %v; want 1 cancelled and no notice", r, err)
	}
	requireCancelled(t, s, 1)
}

// A watch from before recipient versions gets one notice after the
// upgrade, also when Watchman reviews the holds again. A refused approval
// of another watch is a new hold, so it gets one more notice, which names
// both watches.
func TestNoticeOncePerHold(t *testing.T) {
	s := openStore(t, demo)
	legacy := addWatch(t, s, exportRule)
	enableWatch(t, s, legacy)
	if _, err := s.db.Exec(`UPDATE watches SET approved_route = '', approved_version = '' WHERE id = ?`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		r, err := s.ReviewHolds(ctx, watchNow)
		if err != nil {
			t.Fatal(err)
		}
		if (r.Notice != nil) != (i == 0) {
			t.Errorf("review %d: notice = %+v", i+1, r.Notice)
		}
		if r.Notice != nil && r.Notice.Symptom != "Notice: 1 watch needs a new test page: W-1." {
			t.Errorf("notice = %+v", r.Notice)
		}
	}
	if got := sendNotices(t, s, watchNow); len(got) != 1 || got[0] != `["W-1"]` {
		t.Errorf("notice payloads = %q, want one for W-1", got)
	}

	other := exportRule
	other.CredentialRef = "int_other"
	w := addWatch(t, s, other)
	enableWatch(t, s, w)
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", changedVersion, WarningRecipientsChanged, watchNow); err != nil || ok {
		t.Errorf("refusal of another version = %t, %v; want nothing recorded", ok, err)
	}
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil || !ok {
		t.Fatalf("refusal = %t, %v", ok, err)
	}
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil || ok {
		t.Errorf("a repeated refusal = %t, %v; want nothing recorded", ok, err)
	}
	if r, err := s.ReviewHolds(ctx, watchNow); err != nil || r.Notice != nil {
		t.Errorf("review after the refusal = %+v, %v; want no notice", r, err)
	}
	notices, err := s.queryDeliveries(ctx, s.db, `SELECT `+deliveryColumns+` FROM deliveries WHERE kind = 'notice' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	if len(notices) != 2 || notices[1].Symptom != "Notice: 2 watches need a new test page: W-1, W-2." ||
		!strings.HasSuffix(notices[1].Key(), "/notice/"+strconv.FormatInt(notices[1].ID, 10)+"/primary") {
		t.Errorf("notices = %+v, want two, the second for W-1 and W-2", notices)
	}
	if got := watchFromList(t, s, w.ID); got.DeliveryWarning() != WarningRecipientsChanged {
		t.Errorf("warning before any case = %q", got.DeliveryWarning())
	}

	// A new approval ends the hold. A later refusal is a new hold.
	sendNotices(t, s, watchNow)
	acceptTestPage(t, s, w, changedVersion)
	if _, err := tryEnable(s, w.ID, "jon", watchNow); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", changedVersion, WarningRecipientsChanged, watchNow); err != nil || !ok {
		t.Fatalf("second refusal = %t, %v", ok, err)
	}
	if n := count(t, s, "deliveries WHERE kind = 'notice'"); n != 3 {
		t.Errorf("notices = %d, want 3", n)
	}
}

// A watch that was never enabled has no approval and holds nothing: the
// case file of its case goes out without one, as for every other case.
func TestCaseFileOfObserveOnlyWatchGoesOut(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	record(t, s, completions("export", 1, export, vendorKey, 200, exportStart), exportStart.Add(time.Second))
	evaluateAll(t, s, exportStart.Add(time.Second), 100)
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 1 {
		t.Fatalf("incidents = %+v, %v", incs, err)
	}
	if _, err := s.Resolve(ctx, incs[0].ID, "sara", "checked", "email", exportStart); err != nil {
		t.Fatal(err)
	}
	if got := watchFromList(t, s, w.ID); got.PageHold() != "" || got.DeliveryWarning() != "" || got.PendingCaseFiles != 1 {
		t.Errorf("watch = %+v, hold %q; want no hold", got, got.PageHold())
	}
	e, ok, err := s.ClaimDelivery(ctx, exportStart, time.Minute)
	if err != nil || !ok || e.Kind != KindExport || e.NamesApproval() {
		t.Errorf("claim = %+v, %v, %v; want the case file without an approval", e, ok, err)
	}
	if r, err := s.ReviewHolds(ctx, exportStart); err != nil || r.Notice != nil || r.Cancelled != 0 {
		t.Errorf("ReviewHolds() = %+v, %v; want nothing", r, err)
	}
}

// The case file of a watch case waits with its page while the approval is
// refused, and goes out with the new approval.
func TestHeldCaseFileGoesOutWithNewApproval(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, _, _ := s.ClaimDelivery(ctx, at, time.Minute)
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_p", Route: "resend", RecipientVersion: testedVersion}, at); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, at); err != nil || !ok {
		t.Fatalf("refusal = %t, %v", ok, err)
	}
	if _, err := s.Resolve(ctx, d.IncidentID, "sara", "checked", "email", at); err != nil {
		t.Fatal(err)
	}
	for {
		next, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if next.Kind != KindNotice {
			t.Fatalf("claim = %+v, want only the notice while the approval is refused", next)
		}
		if err := s.MarkAccepted(ctx, next, Receipt{Provider: "resend", ProviderRef: "re_n"}, at); err != nil {
			t.Fatal(err)
		}
	}
	if got := watchFromList(t, s, w.ID); got.PendingCaseFiles != 1 || got.DeliveryWarning() != WarningRecipientsChanged {
		t.Errorf("watch = %+v", got)
	}

	acceptTestPage(t, s, w, changedVersion)
	c, err := tryEnable(s, w.ID, "sara", at)
	if err != nil || c.Released != 1 {
		t.Fatalf("enable again = %+v, %v", c, err)
	}
	e, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || e.Kind != KindExport || e.ApprovedRoute != "resend" || e.ApprovedVersion != changedVersion || !e.NamesApproval() {
		t.Errorf("claim = %+v, %v, %v; want the case file with the new approval", e, ok, err)
	}
	if !ApprovalUnchecked(e, Receipt{Provider: "resend", ProviderRef: "re_e"}) || ApprovalUnchecked(e, Receipt{RecipientVersion: changedVersion}) {
		t.Error("ApprovalUnchecked does not follow the receipt's version")
	}
}
