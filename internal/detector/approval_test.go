package detector

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

func (n *notifierStub) setCheckDown(down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.checkDown = down
}

// Enabling waits for the notifier's answer. Without it the watch stays as
// it was.
func TestEnableNeedsNotifierCheck(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	h.notifier.setCheckDown(true)
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusServiceUnavailable)
	if !strings.Contains(body, "did not confirm the tested recipients") {
		t.Errorf("refusal = %s", body)
	}
	if ws, _ := h.store.Watches(ctx); len(ws) != 1 || ws[0].Mode != cases.WatchObserveOnly {
		t.Errorf("watches = %+v, want W-1 observe only", ws)
	}
	h.notifier.setCheckDown(false)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusOK)
	h.notifier.mu.Lock()
	checks := h.notifier.checks
	h.notifier.mu.Unlock()
	if len(checks) != 2 || checks[1].Route != "slack" || checks[1].RecipientVersion != stubVersion {
		t.Errorf("approval checks = %+v, want two for route slack", checks)
	}
}

func TestDeliveryWarningText(t *testing.T) {
	w := cases.Watch{ID: 3, Mode: cases.WatchEnabled, ApprovedRoute: "resend", ApprovedVersion: stubVersion,
		ApprovalRefused: cases.WarningRecipientsChanged}
	if dw := deliveryWarning(w, "", heldCounts{pages: 1}); dw != nil {
		t.Errorf("warning without a code = %+v", dw)
	}
	dw := deliveryWarning(w, w.PageHold(), heldCounts{pages: 2})
	if dw.Code != cases.WarningRecipientsChanged || dw.HeldPages != 2 ||
		!strings.Contains(dw.Text, "The recipients of route resend changed") || !strings.Contains(dw.Text, "2 pages wait") ||
		!strings.Contains(dw.Text, "nightwatch watch test W-3, then enable the watch again with nightwatch watch enable W-3") {
		t.Errorf("warning = %+v", dw)
	}
	w.DisconnectedAt = exportAt
	if dw := deliveryWarning(w, w.PageHold(), heldCounts{pages: 1}); !strings.Contains(dw.Text, "disconnected") || strings.Contains(dw.Text, "watch enable") {
		t.Errorf("warning of a disconnected watch = %q", dw.Text)
	}
}

// A disconnect cancels the page that waits for a new test page. Health, the
// coverage view and the watch list then show no waiting page.
func TestDisconnectClearsHeldPage(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.enableExportWatch()
	db, err := sql.Open("sqlite", h.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE watches SET approved_route = '', approved_version = ''`); err != nil {
		t.Fatal(err)
	}
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	if body := h.health(); body["held_deliveries"] != float64(1) || body["oldest_pending_delivery_age_seconds"] != nil {
		t.Fatalf("health = %v, want the page held and out of the pending age", body)
	}

	var r WatchReceipt
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/W-1/disconnection", `{"actor": "sara"}`,
		http.StatusOK)), &r); err != nil {
		t.Fatal(err)
	}
	if r.Cancelled != 1 || r.PendingPages != 0 || r.Watch.DeliveryWarning != nil {
		t.Errorf("disconnect = %+v, want the page cancelled", r)
	}
	if body := h.health(); body["oldest_pending_delivery_age_seconds"] != nil || body["failed_deliveries"] != float64(0) ||
		body["held_deliveries"] != float64(0) {
		t.Errorf("health = %v, want no pending, held or failed delivery", body)
	}
	var list WatchList
	if err := json.Unmarshal([]byte(h.get("/v1/watches")), &list); err != nil {
		t.Fatal(err)
	}
	if dw := list.Watches[0].DeliveryWarning; dw != nil {
		t.Errorf("watch warning = %+v", dw)
	}
	if cov := h.coverageJSON(); len(cov.DeliveryWarnings) != 0 {
		t.Errorf("coverage warnings = %+v", cov.DeliveryWarnings)
	}
	if v := h.caseJSON("/v1/incidents/NW-42"); v.DeliveryWarning != nil || len(v.Deliveries) != 1 ||
		v.Deliveries[0].LastError != cases.CancelledHeldDelivery {
		t.Errorf("case view = warning %+v, deliveries %+v", v.DeliveryWarning, v.Deliveries)
	}
}

// A watch that an operator enabled before the detector recorded recipient
// versions has none after the upgrade. The detector sends one notice with the
// recovery steps, also when it checks again. Its page waits, the views say
// why, and its old test page cannot enable it again. A new test page can.
func TestWatchEnabledBeforeVersionsDoesNotPage(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.enableExportWatch()
	db, err := sql.Open("sqlite", h.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`UPDATE watches SET approved_route = '', approved_version = ''`,
		`UPDATE deliveries SET route = '', recipient_version = '' WHERE kind = 'test'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	// The detector starts after the upgrade, and checks again later.
	for range 2 {
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
	}
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[1].Kind != notify.KindNotice || !slices.Equal(msgs[1].WatchIDs, []string{"W-1"}) || msgs[1].CaseID != "" {
		t.Fatalf("notifier messages = %+v, want the first test page and one notice for W-1", msgs)
	}
	if !strings.Contains(h.logs.String(), "notice queued") {
		t.Error("the log does not say that a notice was queued")
	}

	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	h.w.checkApprovals(ctx)
	h.w.deliverDue(ctx)
	if _, msgs := h.notifier.calls(); len(msgs) != 2 {
		t.Fatalf("notifier messages = %+v, want no page and no second notice", msgs)
	}
	var list WatchList
	if err := json.Unmarshal([]byte(h.get("/v1/watches")), &list); err != nil {
		t.Fatal(err)
	}
	if dw := list.Watches[0].DeliveryWarning; dw == nil || dw.Code != cases.WarningNoRecipientVersion || dw.HeldPages != 1 ||
		!strings.Contains(dw.Text, "enabled before the detector recorded which recipients") {
		t.Errorf("watch warning = %+v", dw)
	}
	if v := h.caseJSON("/v1/incidents/NW-42"); v.DeliveryWarning == nil || v.DeliveryWarning.Code != cases.WarningNoRecipientVersion {
		t.Errorf("case warning = %+v", v.DeliveryWarning)
	}
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusConflict)
	if !strings.Contains(body, "names no recipient version") {
		t.Errorf("enable with the old test page = %s", body)
	}

	h.clock.Advance(90 * time.Minute)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	var r WatchReceipt
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode",
		`{"actor": "jon", "mode": "enabled", "release": true}`, http.StatusOK)), &r); err != nil {
		t.Fatal(err)
	}
	if r.Released != 1 || r.Watch.DeliveryWarning != nil || r.Watch.RecipientVersion != stubVersion {
		t.Errorf("enable with a new test page = %+v", r)
	}
	if rc := r.Recovery; rc == nil || rc.UnpagedSeconds != 90*60 || rc.TestPages != 1 || rc.BacklogChoice != cases.BacklogReleased ||
		rc.RecoveryActions != 3 {
		t.Errorf("recovery = %+v, want 90 minutes without paging and 3 actions: the test page, the enabling and the release", rc)
	}
	h.w.deliverDue(ctx)
	_, msgs = h.notifier.calls()
	if len(msgs) != 4 || msgs[3].CaseID != "NW-42" || msgs[3].Route != "slack" || msgs[3].RecipientVersion != stubVersion {
		t.Errorf("notifier messages = %+v, want the page last, with the new approval", msgs)
	}
}
