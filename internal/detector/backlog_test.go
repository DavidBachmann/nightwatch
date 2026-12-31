package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// newExportHarness returns a live harness whose detector emails case files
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
	h.restartDetector()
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
	h.restartDetector()
	check("after a restart")

	release := h.mustOperator(http.MethodPost, "/v1/watches/W-1/release", `{"actor": "sara", "case_files": true}`, http.StatusOK)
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

// slackPosts lists the Slack messages that name the case.
func slackPosts(calls []providerCall, caseID string) []providerCall {
	var out []providerCall
	for _, c := range calls {
		if c.channel != "" && strings.Contains(c.text, caseID+" ") {
			out = append(out, c)
		}
	}
	return out
}

// W-1 pages through Slack and sends case files by email. The operator
// changes the Slack channel and the email recipients, so the page of NW-42
// and its case file wait. The operator approves the new channel for future
// pages only, and then the new email recipients for case files, with a
// release. Only the case file goes out, to the new email recipients. The
// Slack page stays private, also after a restart, and a fresh match pages
// the new channel.
func TestCaseFileReleaseLeavesSlackPageHeld(t *testing.T) {
	h, live := newExportHarness(t, func(c *notifier.Config) { c.Primary = notifier.ProviderSlack })
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon", "route": "resend"}`,
		http.StatusAccepted))
	h.w.deliverDue(ctx)
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/case-files", `{"actor": "jon"}`, http.StatusOK))
	answers = append(answers, h.testAndEnable()...)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)

	live.start(live.config(h, func(c *notifier.Config) {
		c.Primary, c.Slack.ChannelID, c.Resend.To = notifier.ProviderSlack, secondChannel, []string{secondPager}
	}))
	h.w.deliverDue(ctx)
	answers = append(answers, h.resolve("NW-42"))
	h.w.deliverDue(ctx)
	if pages, exports := ofKind(h.deliveries(), cases.KindPage), ofKind(h.deliveries(), cases.KindExport); len(pages) != 1 ||
		pages[0].Status != cases.DeliveryPending || len(exports) != 1 || exports[0].Status != cases.DeliveryPending {
		t.Fatalf("pages %+v and case files %+v, want one of each held", pages, exports)
	}

	more, r := h.reapprove("sara", false)
	answers = append(answers, more...)
	dw := r.Watch.DeliveryWarning
	if r.Released != 0 || dw == nil || dw.HeldPages != 1 || dw.HeldCaseFiles != 1 || dw.PageRelease == nil ||
		dw.PageRelease.Route != "slack" || dw.CaseFileRelease != nil {
		t.Fatalf("enable for future pages = %+v, warning %+v; want the page held under the new Slack approval", r, dw)
	}
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "sara", "route": "resend"}`,
		http.StatusAccepted))
	h.w.deliverDue(ctx)
	if v := watchOf(t, h.get("/v1/watches"), "W-1"); v.TestPageRoute != cases.ExportRoute {
		t.Errorf("test page route = %q, want resend for the CLI's question", v.TestPageRoute)
	}
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/case-files", `{"actor": "sara", "release": true}`, http.StatusOK)
	answers = append(answers, body)
	if err := json.Unmarshal([]byte(body), &r); err != nil || r.Released != 1 || r.Watch.DeliveryWarning == nil ||
		r.Watch.DeliveryWarning.HeldPages != 1 || r.Watch.DeliveryWarning.HeldCaseFiles != 0 {
		t.Fatalf("case files approved with a release = %+v, %v; want only the case file released", r, err)
	}

	check := func(when string) {
		t.Helper()
		h.clock.Advance(time.Hour)
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
		calls := live.provider.recorded()
		var files []providerCall
		for _, c := range calls {
			if c.attachment {
				files = append(files, c)
			}
		}
		if len(files) != 1 || !slices.Equal(files[0].to, []string{secondPager}) {
			t.Errorf("%s: case files sent = %d, want one to the new email recipients", when, len(files))
		}
		if posts := slackPosts(calls, "NW-42"); len(posts) != 0 {
			t.Errorf("%s: %d Slack posts of NW-42, want the page private", when, len(posts))
		}
		if pages := ofKind(h.deliveries(), cases.KindPage); len(pages) != 1 || pages[0].Status != cases.DeliveryPending {
			t.Errorf("%s: pages = %+v, want the page of NW-42 pending", when, pages)
		}
		list := h.get("/v1/watches")
		if dw := watchOf(t, list, "W-1").DeliveryWarning; dw == nil || dw.Code != cases.WarningHeldBacklog || dw.HeldPages != 1 {
			t.Errorf("%s: warning = %+v, want the held page", when, dw)
		}
		answers = append(answers, list)
	}
	check("after the case-file release")
	h.restartDetector()
	check("after a restart")

	h.recordObservations(runObservations("again", 1, exportOp, vendorKey, exportAt.Add(time.Hour)))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if posts := slackPosts(live.provider.recorded(), "NW-43"); len(posts) != 1 || posts[0].channel != secondChannel {
		t.Errorf("Slack posts of NW-43 = %+v, want one to the new channel", posts)
	}
	requireNoRecipients(t, h, live, answers)
}

// The notifier refuses the page of open case NW-42, because the
// recipients changed from A to B. The operator sends a test page to B and
// enables future pages only. A fresh match before the case closes pages B
// once, and that page tells only of the fresh match: not of the match that
// A's page reported, nor of the two that came while paging was off. A's
// page stays private. The test runs plain, across a detector restart, and
// with the evidence service down and the investigator failing.
func TestNewRecipientsGetOnlyNewActivity(t *testing.T) {
	for _, v := range []struct {
		name             string
		restart, noModel bool
	}{{"plain", false, false}, {"across a restart", true, false}, {"without inference", false, true}} {
		t.Run(v.name, func(t *testing.T) {
			h, live := newLiveHarness(t)
			if v.noModel {
				h.evidence.setDown(true)
				h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusServiceUnavailable)
				})
			}
			answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
			answers = append(answers, h.testAndEnable()...)
			h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
			h.w.evaluateWatches(ctx)
			live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
			h.w.deliverDue(ctx)

			h.clock.Advance(30 * time.Minute)
			h.recordObservations(runObservations("held", 2, exportOp, vendorKey, exportAt.Add(30*time.Minute)))
			h.w.evaluateWatches(ctx)
			h.w.deliverDue(ctx)
			h.dispatch()

			h.clock.Advance(time.Hour)
			more, r := h.reapprove("sara", false)
			answers = append(answers, more...)
			if rc := r.Recovery; r.Released != 0 || rc == nil || rc.TestPages != 1 || rc.BacklogChoice != cases.BacklogKeptPrivate ||
				rc.RecoveryActions != 3 || rc.UnpagedSeconds != int64(90*time.Minute/time.Second) {
				t.Fatalf("enable for future pages = %+v, recovery %+v; want 3 actions after 90 minutes without paging", r, rc)
			}
			if v.restart {
				h.restartDetector()
			}
			fresh := exportAt.Add(2 * time.Hour)
			for i, at := range []time.Time{fresh, fresh.Add(time.Minute)} {
				h.recordObservations(runObservations(fmt.Sprint("fresh", i), 1, exportOp, vendorKey, at))
				h.w.evaluateWatches(ctx)
				h.w.deliverDue(ctx)
				h.dispatch()
			}
			h.clock.Advance(time.Hour)
			h.w.checkApprovals(ctx)
			h.w.deliverDue(ctx)

			var pages []providerCall
			for _, c := range live.provider.recorded() {
				if strings.HasPrefix(c.subject, "NW-42 ") {
					pages = append(pages, c)
				}
			}
			want := "Critical: Watch W-1 matched\n1 match for " + exportOp + " on fictionalco-api (production), at " + fresh.Format("15:04:05")
			if len(pages) != 1 || !slices.Equal(pages[0].to, []string{secondPager}) || !strings.Contains(pages[0].text, want) {
				t.Errorf("pages of NW-42 = %+v, want one to B about the fresh match only: %q", pages, want)
			}
			ds := ofKind(h.deliveries(), cases.KindPage)
			if len(ds) != 2 || ds[0].Status != cases.DeliveryPending || ds[1].Status != cases.DeliveryAccepted ||
				ds[1].RecipientVersion != r.Watch.RecipientVersion {
				t.Errorf("pages = %+v, want A's page held and one accepted page for B", ds)
			}
			list := h.get("/v1/watches")
			answers = append(answers, list, h.get("/v1/incidents/NW-42"))
			wv := watchOf(t, list, "W-1")
			if wv.OpenCase == nil || wv.OpenCase.CaseID != "NW-42" || wv.OpenCase.Matches != 5 {
				t.Errorf("open case = %+v, want NW-42 open with 5 matches", wv.OpenCase)
			}
			if dw := wv.DeliveryWarning; dw == nil || dw.Code != cases.WarningHeldBacklog || dw.HeldPages != 1 ||
				dw.PageRelease == nil || dw.PageRelease.Route != "resend" || dw.PageRelease.TestPage != r.TestPage.DeliveryID {
				t.Errorf("warning = %+v, want A's page held with B as the release target", dw)
			}
			if v.noModel {
				if calls := h.investigator.received(); len(calls) != 0 {
					t.Errorf("investigator calls = %d, want none", len(calls))
				}
			}
			requireNoRecipients(t, h, live, answers)
		})
	}
}
