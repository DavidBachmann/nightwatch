package cases

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// queueWatchPage stores one export by the vendor key and evaluates, so the
// enabled export watch queues its page.
func queueWatchPage(t *testing.T, s *Store) Delivery {
	t.Helper()
	record(t, s, completions("export", 1, export, vendorKey, 200, exportStart), exportStart.Add(time.Second))
	evaluateAll(t, s, exportStart.Add(time.Second), 100)
	pages := casePages(t, s)
	if len(pages) != 1 || pages[0].Status != DeliveryPending {
		t.Fatalf("pages = %+v, want one pending page", pages)
	}
	return pages[0]
}

func watchFromList(t *testing.T, s *Store, id int64) Watch {
	t.Helper()
	list, err := s.Watches(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range list {
		if w.ID == id {
			return w
		}
	}
	t.Fatalf("no watch %s in the list", WatchID(id))
	return Watch{}
}

func TestEnableNeedsRecipientVersion(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	_, tp, err := s.QueueWatchTestPage(ctx, w.ID, "", "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := s.ClaimDelivery(ctx, watchNow, time.Minute)
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_1"}, watchNow); err != nil {
		t.Fatal(err)
	}
	if _, err := tryEnable(s, w.ID, "jon", watchNow); !errors.Is(err, ErrNoTestPage) || !strings.Contains(err.Error(), "no recipient version") {
		t.Errorf("enable with a receipt without version: %v", err)
	}
	if got, _ := s.Watch(ctx, w.ID); got.Mode != WatchObserveOnly || got.TestPageID != tp.ID || got.ApprovedVersion != "" {
		t.Errorf("watch after the refusal = %+v", got)
	}
	if _, err := s.SetWatchMode(ctx, w.ID, WatchEnabled, "jon", watchNow); err == nil || !strings.Contains(err.Error(), "EnableWatch") {
		t.Errorf("SetWatchMode(enabled) = %v, want a pointer to EnableWatch", err)
	}
}

// Enabling records the approval, and every claim of a page of the watch
// carries it. A page of no watch carries none.
func TestEnableRecordsApproval(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	c := enableWatch(t, s, w)
	if c.Watch.ApprovedRoute != "resend" || c.Watch.ApprovedVersion != testedVersion || c.Watch.ApprovalRefused != "" ||
		c.TestPage == nil || c.TestPage.RecipientVersion != testedVersion {
		t.Fatalf("enable = %+v", c)
	}
	queueWatchPage(t, s)
	d, ok, err := s.ClaimDelivery(ctx, exportStart.Add(time.Second), time.Minute)
	if err != nil || !ok || d.ApprovedRoute != "resend" || d.ApprovedVersion != testedVersion {
		t.Errorf("claim = %+v, %v, %v; want the page with the approval", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_2", Route: "resend", RecipientVersion: testedVersion},
		exportStart.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	if pages[0].Route != "resend" || pages[0].RecipientVersion != testedVersion {
		t.Errorf("stored page = %+v, want the receipt's route and version", pages[0])
	}

	tp, err := s.QueueTestPage(ctx, exportStart.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err = s.ClaimDelivery(ctx, exportStart.Add(3*time.Second), time.Minute)
	if err != nil || !ok || d.ID != tp.ID || d.ApprovedRoute != "" || d.ApprovedVersion != "" {
		t.Errorf("claim of a plain test page = %+v, %v, %v", d, ok, err)
	}
}

// The notifier refuses a page because the recipients changed. The page
// stays pending and the outbox holds it, also after a restart. A new
// approval releases it, and it goes out once.
func TestRefusedPageWaitsForNewApproval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	page := queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || d.ID != page.ID {
		t.Fatalf("claim = %+v, %v, %v", d, ok, err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); !errors.Is(err, ErrNotPending) {
		t.Errorf("a second hold of the same attempt = %v, want ErrNotPending", err)
	}
	n, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || n.Kind != KindNotice || string(n.Payload) != `["W-1"]` || n.CaseID() != "" {
		t.Fatalf("claim after the refusal = %+v, %v, %v; want the notice for W-1", n, ok, err)
	}
	if err := s.MarkAccepted(ctx, n, Receipt{Provider: "resend", ProviderRef: "re_n"}, at); err != nil {
		t.Fatal(err)
	}

	check := func(s *Store, when string) {
		t.Helper()
		pages := casePages(t, s)
		if len(pages) != 1 || pages[0].Status != DeliveryPending || pages[0].Attempts != 0 ||
			!strings.Contains(pages[0].LastError, "recipients_changed") {
			t.Errorf("%s: pages = %+v, want one pending page with the refusal", when, pages)
		}
		if incs, err := s.Incidents(ctx); err != nil || len(incs) != 1 || incs[0].State != StateDetected {
			t.Errorf("%s: incidents = %+v, %v", when, incs, err)
		}
		got := watchFromList(t, s, w.ID)
		if got.ApprovalRefused != WarningRecipientsChanged || got.DeliveryWarning() != WarningRecipientsChanged || got.PendingPages != 1 {
			t.Errorf("%s: watch = %+v, warning %q", when, got, got.DeliveryWarning())
		}
		if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
			t.Errorf("%s: claim = %+v, %v, %v; want the page held", when, d, ok, err)
		}
	}
	check(s, "after the refusal")
	s.Close()
	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check(s, "after a restart")

	// A new test page reaches the new recipients, and enabling the enabled
	// watch again approves them for future pages. The held page stays
	// private until an operator releases it.
	acceptTestPage(t, s, w, changedVersion)
	c, err := tryEnable(s, w.ID, "sara", at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Changed || c.Previous != WatchEnabled || c.Released != 0 || c.Watch.ApprovedVersion != changedVersion ||
		c.Watch.ApprovalRefused != "" || c.Watch.EnabledBy != "sara" || c.Watch.HeldPages != 1 ||
		c.Watch.DeliveryWarning() != WarningHeldBacklog {
		t.Errorf("enable again = %+v", c)
	}
	if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Fatalf("claim after the new approval = %+v, %v, %v; want the page private", d, ok, err)
	}
	r, err := s.ReleaseHeld(ctx, w.ID, ReleaseKinds{Pages: true}, "sara", at.Add(time.Minute))
	if err != nil || r.Released != 1 || r.Watch.HeldPages != 0 || r.Watch.DeliveryWarning() != "" {
		t.Fatalf("release = %+v, %v", r, err)
	}
	d, ok, err = s.ClaimDelivery(ctx, at.Add(time.Minute), time.Minute)
	if err != nil || !ok || d.ID != page.ID || d.ApprovedVersion != changedVersion || d.Attempts != 1 {
		t.Fatalf("claim after the release = %+v, %v, %v", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_3", Route: "resend", RecipientVersion: changedVersion},
		at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim after the page went out = %+v, %v, %v; want nothing", d, ok, err)
	}
	if again, err := tryEnable(s, w.ID, "sara", at.Add(time.Hour)); err != nil || again.Changed {
		t.Errorf("enable with the same approval = %+v, %v; want no change", again, err)
	}
	if n := count(t, s, "deliveries WHERE kind = 'notice'"); n != 1 {
		t.Errorf("notices = %d, want 1", n)
	}
}

// A page claimed under an old approval comes back refused after the
// operator approved new recipients. The refusal must not block the new
// approval, and the page joins the private backlog: it was queued under
// the old one.
func TestLateRefusalJoinsBacklog(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, _, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	acceptTestPage(t, s, w, changedVersion)
	if _, err := tryEnable(s, w.ID, "sara", at); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	got := watchFromList(t, s, w.ID)
	if got.ApprovalRefused != "" || got.ApprovedVersion != changedVersion || got.HeldPages != 1 ||
		got.DeliveryWarning() != WarningHeldBacklog {
		t.Errorf("watch = %+v, want the new approval without a refusal and the page in the backlog", got)
	}
	if next, ok, err := s.ClaimDelivery(ctx, at.Add(time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim = %+v, %v, %v; want the page private", next, ok, err)
	}
	if r, err := s.ReleaseHeld(ctx, w.ID, ReleaseKinds{Pages: true}, "sara", at); err != nil || r.Released != 1 {
		t.Fatalf("release = %+v, %v", r, err)
	}
	next, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || next.ID != d.ID || next.ApprovedVersion != changedVersion {
		t.Errorf("claim = %+v, %v, %v; want the page under the new approval", next, ok, err)
	}
}

// The notifier refuses the page of an open case for recipients A. The
// operator tests recipients B and enables future pages only. A fresh match
// on the still open case pages B once, and that page counts only the match
// after the new approval: not the matches that A's page reported, nor one
// stored before the approval. A's page stays private, also after a restart.
func TestNewApprovalPagesTheOpenCaseOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	old := queueWatchPage(t, s)
	at := exportStart.Add(time.Second)
	d, _, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, at); err != nil {
		t.Fatal(err)
	}
	sendNotices(t, s, at)

	// Matches while the watch holds its pages update the case and queue no
	// second page for A.
	held := exportStart.Add(time.Minute)
	record(t, s, completions("held", 2, export, vendorKey, 200, held), held)
	evaluateAll(t, s, held, 100)
	// A match that the evaluation has not read when the operator enables.
	record(t, s, completions("late", 1, export, vendorKey, 200, held.Add(time.Second)), held.Add(time.Second))
	if pages := casePages(t, s); len(pages) != 1 {
		t.Fatalf("pages while held = %d, want A's page only", len(pages))
	}

	acceptTestPageOn(t, s, w, "resend", changedVersion, held.Add(30*time.Second))
	enabledAt := exportStart.Add(2 * time.Minute)
	c, err := tryEnable(s, w.ID, "sara", enabledAt)
	if err != nil {
		t.Fatal(err)
	}
	if c.Released != 0 || c.LateMatches != 1 || c.Watch.HeldPages != 1 || c.Recovery == nil ||
		c.Recovery.TestPages != 1 || c.Recovery.BacklogChoice != BacklogKeptPrivate || !c.Recovery.HeldSince.Equal(at) {
		t.Fatalf("enable for future pages = %+v, recovery %+v", c, c.Recovery)
	}
	s.Close()
	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	fresh := exportStart.Add(3 * time.Minute)
	for i := range 2 {
		at := fresh.Add(time.Duration(i) * time.Minute)
		record(t, s, completions(fmt.Sprint("fresh", i), 1, export, vendorKey, 200, at), at)
		evaluateAll(t, s, at, 100)
	}
	incs, err := s.Incidents(ctx)
	if err != nil || len(incs) != 1 || incs[0].State == StateResolved || incs[0].WatchMatches != 6 {
		t.Fatalf("incidents = %+v, %v; want the one open case with 6 matches", incs, err)
	}
	pages := casePages(t, s)
	if len(pages) != 2 || pages[0].ID != old.ID || pages[0].ApprovedVersion != testedVersion {
		t.Fatalf("pages = %+v; want A's page and one new page", pages)
	}
	page := pages[1]
	want := "Watch W-1 matched.\n1 match for " + export + " on fictionalco-api (production), at " + fresh.Format("15:04:05") +
		" UTC on " + fresh.Format("2006-01-02") + "."
	if page.ApprovedRoute != "resend" || page.ApprovedVersion != changedVersion || page.Symptom != want ||
		!page.ObservedAt.Equal(fresh) || page.Severity != "critical" {
		t.Errorf("new page = %+v; want B's approval and only the match after it: %q", page, want)
	}

	d, ok, err := s.ClaimDelivery(ctx, fresh.Add(time.Hour), time.Minute)
	if err != nil || !ok || d.ID != page.ID {
		t.Fatalf("claim = %+v, %v, %v; want the new page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_b", Route: "resend",
		RecipientVersion: changedVersion}, fresh.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := s.ClaimDelivery(ctx, fresh.Add(2*time.Hour), time.Minute); err != nil || ok {
		t.Errorf("claim = %+v, %v, %v; want A's page private", d, ok, err)
	}
	if got := watchFromList(t, s, w.ID); got.HeldPages != 1 || got.DeliveryWarning() != WarningHeldBacklog {
		t.Errorf("watch = %+v, warning %q; want A's page in the backlog", got, got.DeliveryWarning())
	}
}

func TestHoldDeliveryNeedsApproval(t *testing.T) {
	s := openStore(t, demo)
	tp, err := s.QueueTestPage(ctx, watchNow)
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := s.ClaimDelivery(ctx, watchNow, time.Minute)
	if err := s.HoldDelivery(ctx, d, WarningRecipientsChanged, watchNow); err == nil {
		t.Error("HoldDelivery held a test page")
	}
	d.Kind, d.ApprovedVersion = KindPage, testedVersion
	if err := s.HoldDelivery(ctx, d, "not_in_channel", watchNow); err == nil {
		t.Error("HoldDelivery took an unknown code")
	}
	if got, _, _ := s.TestPage(ctx, tp.ID); got.Attempts != 1 {
		t.Errorf("test page attempts = %d, want 1", got.Attempts)
	}
}
