package watchman

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// newExportHarness returns a live harness whose Watchman emails case files
// on resolve, with the notifier config that change edits.
func newExportHarness(t *testing.T, change func(*notifier.Config)) (*harness, *liveNotifier) {
	t.Helper()
	live := newLiveNotifier(t)
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		c.Notifier.URL, c.Notifier.Export = live.proxy.URL, config.ExportEmail
	})
	live.clock = h.clock
	live.start(live.config(h, change))
	return h, live
}

// attachments counts the case file emails that the provider accepted.
func attachments(calls []providerCall) int {
	n := 0
	for _, c := range calls {
		if c.attachment {
			n++
		}
	}
	return n
}

// slackPages lists the case IDs of the pages that the provider posted to
// Slack.
func slackPages(calls []providerCall) []string {
	var out []string
	for _, c := range calls {
		if c.channel != "" {
			out = append(out, c.path)
		}
	}
	return out
}

// resolve resolves a case through the operator API.
func (h *harness) resolve(caseID string) string {
	h.t.Helper()
	return h.mustOperator(http.MethodPost, "/v1/incidents/"+caseID+"/resolution", `{"reason": "Checked"}`, http.StatusOK)
}

// watchOf returns the watch with the ID from the watch list.
func watchOf(t *testing.T, body, id string) WatchView {
	t.Helper()
	var list WatchList
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	for _, v := range list.Watches {
		if v.WatchID == id {
			return v
		}
	}
	t.Fatalf("no watch %s in the list", id)
	return WatchView{}
}

// Pages go to Slack. W-1 pages through Slack and once approved the email
// recipients for its case files; W-2 only observes. The operator then
// changes only the Resend recipients. Neither case file goes out, also
// after a restart, and W-1 keeps paging through Slack.
func TestCaseFilesStayPrivateWithoutEmailApproval(t *testing.T) {
	h, live := newExportHarness(t, func(c *notifier.Config) { c.Primary = notifier.ProviderSlack })
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon", "route": "resend"}`,
		http.StatusAccepted))
	h.w.deliverDue(ctx)
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/case-files", `{"actor": "jon"}`, http.StatusOK))
	answers = append(answers, h.testAndEnable()...)
	if v := watchOf(t, h.get("/v1/watches"), "W-1"); v.ApprovedRoute != "slack" || v.CaseFileVersion == "" {
		t.Fatalf("W-1 = %+v, want Slack paging and approved case files", v)
	}
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches",
		addWatchBody(func(b map[string]any) { b["credential_ref"] = "int_other" }), http.StatusCreated))

	live.start(live.config(h, func(c *notifier.Config) {
		c.Primary, c.Resend.To = notifier.ProviderSlack, []string{secondPager}
	}))
	h.w.checkApprovals(ctx)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.recordObservations(runObservations("other", 1, exportOp, "int_other", exportAt.Add(time.Second)))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	answers = append(answers, h.resolve("NW-42"), h.resolve("NW-43"))
	h.w.deliverDue(ctx)

	check := func(when string) {
		t.Helper()
		h.clock.Advance(time.Hour)
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
		calls := live.provider.recorded()
		if n := attachments(calls); n != 0 {
			t.Errorf("%s: %d case files sent, want none", when, n)
		}
		exports := ofKind(h.deliveries(), cases.KindExport)
		if len(exports) != 2 || exports[0].Status != cases.DeliveryPending || exports[1].Status != cases.DeliveryPending {
			t.Errorf("%s: case files = %+v, want both pending and private", when, exports)
		}
		list := h.get("/v1/watches")
		if dw := watchOf(t, list, "W-1").DeliveryWarning; dw == nil || dw.Code != cases.WarningCaseFilesRefused || dw.HeldCaseFiles != 1 {
			t.Errorf("%s: W-1 warning = %+v", when, dw)
		}
		if dw := watchOf(t, list, "W-2").DeliveryWarning; dw == nil || dw.Code != cases.WarningCaseFilesUnapproved ||
			!strings.Contains(dw.Text, "nightwatch watch test W-2 -route resend") {
			t.Errorf("%s: W-2 warning = %+v", when, dw)
		}
		coverage := h.get("/v1/coverage")
		var cov CoverageResponse
		if err := json.Unmarshal([]byte(coverage), &cov); err != nil || len(cov.DeliveryWarnings) != 2 {
			t.Errorf("%s: coverage warnings = %+v, %v", when, cov.DeliveryWarnings, err)
		}
		answers = append(answers, list, coverage, h.get("/v1/incidents/NW-42"), h.get("/v1/incidents/NW-43"))
	}
	check("after the change")
	h.restartWatchman()
	check("after a restart")

	// W-1 still pages through Slack: one page for NW-42 and one for the next
	// case, NW-44.
	h.recordObservations(runObservations("again", 1, exportOp, vendorKey, exportAt.Add(time.Hour)))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	calls := live.provider.recorded()
	if pages := slackPages(calls); len(pages) != 3 {
		t.Errorf("Slack messages = %d, want the test page and two pages of W-1", len(pages))
	}
	pages := ofKind(h.deliveries(), cases.KindPage)
	if len(pages) != 2 || pages[0].Status != cases.DeliveryAccepted || pages[1].Status != cases.DeliveryAccepted ||
		pages[1].Route != "slack" {
		t.Errorf("pages = %+v, want both accepted on route slack", pages)
	}
	if n := attachments(calls); n != 0 {
		t.Errorf("%d case files sent, want none", n)
	}
	requireNoRecipients(t, h, live, answers)
}

// A case file waits because the recipients changed. The operator approves
// the new recipients for future pages only: a fresh match pages, the old
// case file stays private, also after a restart, and the watch shows it.
// An explicit release then sends it once.
func TestFutureOnlyEnableKeepsBacklogPrivate(t *testing.T) {
	h, live := newExportHarness(t, nil)
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.testAndEnable()...)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	answers = append(answers, h.resolve("NW-42"))

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.w.deliverDue(ctx)
	if exports := ofKind(h.deliveries(), cases.KindExport); len(exports) != 1 || exports[0].Status != cases.DeliveryPending ||
		!strings.Contains(exports[0].LastError, "recipients_changed") {
		t.Fatalf("case files = %+v, want the case file held by the refusal", exports)
	}

	more, r := h.reapprove("sara", false)
	answers = append(answers, more...)
	if r.Released != 0 || r.Watch.DeliveryWarning == nil || r.Watch.DeliveryWarning.Code != cases.WarningHeldBacklog ||
		r.Watch.DeliveryWarning.HeldCaseFiles != 1 {
		t.Fatalf("enable for future pages = %+v", r)
	}
	h.recordObservations(runObservations("fresh", 1, exportOp, vendorKey, exportAt.Add(time.Hour)))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	check := func(when string) {
		t.Helper()
		h.clock.Advance(time.Hour)
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
		calls := live.provider.recorded()
		if n := attachments(calls); n != 0 {
			t.Errorf("%s: %d case files sent, want none", when, n)
		}
		var fresh []providerCall
		for _, c := range calls {
			if strings.HasPrefix(c.subject, "NW-43 ") {
				fresh = append(fresh, c)
			}
		}
		if len(fresh) != 1 || !slices.Equal(fresh[0].to, []string{secondPager}) {
			t.Errorf("%s: pages of NW-43 = %d, want one to the new recipients", when, len(fresh))
		}
		list := h.get("/v1/watches")
		if dw := watchOf(t, list, "W-1").DeliveryWarning; dw == nil || dw.Code != cases.WarningHeldBacklog ||
			dw.HeldCaseFiles != 1 || !strings.Contains(dw.Text, "nightwatch watch release W-1") {
			t.Errorf("%s: warning = %+v, want the private backlog", when, dw)
		}
		caseBody := h.get("/v1/incidents/NW-42")
		var cv CaseView
		if err := json.Unmarshal([]byte(caseBody), &cv); err != nil || cv.DeliveryWarning == nil || cv.DeliveryWarning.HeldCaseFiles != 1 {
			t.Errorf("%s: case view warning = %+v, %v", when, cv.DeliveryWarning, err)
		}
		if body := h.health(); body["held_deliveries"] != float64(1) {
			t.Errorf("%s: health = %v, want one held delivery", when, body)
		}
		answers = append(answers, list, caseBody)
	}
	check("after the enabling")
	h.restartWatchman()
	check("after a restart")

	release := h.mustOperator(http.MethodPost, "/v1/watches/W-1/release", `{"actor": "sara"}`, http.StatusOK)
	answers = append(answers, release)
	if err := json.Unmarshal([]byte(release), &r); err != nil || r.Released != 1 || r.Watch.DeliveryWarning != nil {
		t.Fatalf("release = %+v, %v", r, err)
	}
	h.w.deliverDue(ctx)
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)
	calls := live.provider.recorded()
	var files []providerCall
	for _, c := range calls {
		if c.attachment {
			files = append(files, c)
		}
	}
	if len(files) != 1 || !slices.Equal(files[0].to, []string{secondPager}) {
		t.Errorf("case files sent = %d, want one to the new recipients", len(files))
	}
	if exports := ofKind(h.deliveries(), cases.KindExport); len(exports) != 1 || exports[0].Status != cases.DeliveryAccepted {
		t.Errorf("case files = %+v, want one accepted", exports)
	}
	answers = append(answers, h.get("/v1/watches"))
	requireNoRecipients(t, h, live, answers)
}
