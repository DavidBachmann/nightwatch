package watchman

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// The consent test for evidence notices. The recipients of route resend
// change from A to B after the watch's test page, so the watch's delivery
// is held. Under A the watch then degrades, pages for a match and closes
// its case, so an evidence notice, a page and a case file wait. In the
// first run the watch recovers under A too, so a recovery notice waits as
// well. Jón tests B and enables with -keep-private. No notice, page or
// case file from before reaches B, also after a restart. In the second
// run the watch is still degraded, so B gets exactly one current warning.
// A fresh match by the watched credential then pages B once, with the
// investigator failing every call. Recovery takes 3 actions (watch test,
// watch enable, the -keep-private choice), and paging is off for the 2
// hours between the refusal and the enabling.
func TestKeepPrivateKeepsHistoricalEvidenceFromNewRecipients(t *testing.T) {
	for _, tc := range []struct {
		name      string
		recovered bool
	}{
		{"recovered", true},
		{"still degraded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, live := newExportHarness(t, nil)
			h.evidence.setDown(true)
			h.failInvestigator()
			h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
			h.testAndEnable()
			live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
			heldAt := h.clock.Now()
			h.w.checkApprovals(ctx)
			h.w.deliverDue(ctx)

			at := exportAt
			h.evidenceRun(markedCompletions("anon", 10, "", at))
			h.evidenceRun(markedCompletions("match", 1, watchedCredential, at.Add(time.Second)))
			h.mustOperator(http.MethodPost, "/v1/incidents/NW-42/resolution", `{"actor": "jon", "reason": "Checked"}`, http.StatusOK)
			wantHeld := 1
			if tc.recovered {
				h.evidenceRun(markedCompletions("other", 20, otherCredential, at.Add(2*time.Second)))
				wantHeld = 2
			}
			h.clock.Advance(time.Hour)
			h.w.deliverDue(ctx)

			// The history: nothing about the watch's evidence, its page or
			// its case file went out.
			requireNothingHistorical := func(when string) {
				t.Helper()
				calls := live.provider.recorded()
				if n, p, f := len(watchNoticeCalls(calls)), len(pageCalls(calls)), attachments(calls); n+p+f != 0 {
					t.Fatalf("%s: provider got %d watch notices, %d pages and %d case files, want none", when, n, p, f)
				}
			}
			requireNothingHistorical("while held")
			_, e := h.coverageEvidence()
			if e.HeldNotices != wantHeld {
				t.Errorf("held notices while held = %d, want %d", e.HeldNotices, wantHeld)
			}

			// Before the approval, the watch shows each kind that waits.
			h.clock.Advance(time.Hour)
			dw := watchList(t, h.get("/v1/watches")).Watches[0].DeliveryWarning
			if dw == nil || dw.Code != cases.WarningRecipientsChanged || dw.HeldPages != 1 || dw.HeldCaseFiles != 1 ||
				dw.HeldNotices != wantHeld || !strings.Contains(dw.Text, "evidence notice") {
				t.Fatalf("delivery warning before the approval = %+v", dw)
			}

			_, r := h.reapprove("jon", false)
			rc := r.Recovery
			if rc == nil || rc.TestPages != 1 || rc.BacklogChoice != cases.BacklogKeptPrivate || rc.RecoveryActions != 3 ||
				!rc.HeldSince.Equal(heldAt) || rc.UnpagedSeconds != int64((2*time.Hour)/time.Second) || r.Released != 0 {
				t.Errorf("recovery = %+v, released %d; want 3 actions after 2 hours without paging", rc, r.Released)
			}
			if dw := r.Watch.DeliveryWarning; dw == nil || dw.Code != cases.WarningHeldBacklog || dw.HeldNotices != wantHeld ||
				dw.HeldPages != 1 || dw.HeldCaseFiles != 1 {
				t.Errorf("delivery warning after -keep-private = %+v", dw)
			}

			settle := func() {
				h.w.monitorWatches(ctx)
				h.w.deliverDue(ctx)
				h.clock.Advance(time.Hour)
				h.w.deliverDue(ctx)
			}
			settle()
			current := watchNoticeCalls(live.provider.recorded())
			check := func(when string) {
				t.Helper()
				calls := live.provider.recorded()
				if p, f := len(pageCalls(calls)), attachments(calls); p+f != 0 {
					t.Fatalf("%s: provider got %d pages and %d case files, want none", when, p, f)
				}
				notices := watchNoticeCalls(calls)
				switch {
				case tc.recovered && len(notices) != 0:
					t.Fatalf("%s: provider got %d watch notices, want none about the old episode", when, len(notices))
				case !tc.recovered && (len(notices) != 1 || notices[0].text != degradedText(10, 11) ||
					!slices.Equal(notices[0].to, []string{secondPager})):
					t.Fatalf("%s: watch notices = %+v, want one current warning to B", when, notices)
				}
			}
			check("after the enabling")

			h.restartWatchman()
			h.w.checkApprovals(ctx)
			settle()
			check("after a restart")
			if n := len(watchNoticeCalls(live.provider.recorded())); n != len(current) {
				t.Errorf("watch notices after a restart = %d, want %d", n, len(current))
			}

			fresh := markedCompletions("fresh", 1, watchedCredential, at.Add(time.Minute))
			h.evidenceRun(fresh)
			pages := pageCalls(live.provider.recorded())
			if len(pages) != 1 || !strings.HasPrefix(pages[0].subject, "NW-43 ") || !slices.Equal(pages[0].to, []string{secondPager}) {
				t.Fatalf("pages = %+v, want one page of the fresh case to B", pages)
			}
			var accepted []string
			for _, d := range ofKind(h.deliveries(), cases.KindPage) {
				if d.Status == cases.DeliveryAccepted {
					accepted = append(accepted, d.CaseID())
				}
			}
			if !slices.Equal(accepted, []string{"NW-43"}) {
				t.Errorf("accepted pages = %v, want only the fresh one", accepted)
			}
			if n := attachments(live.provider.recorded()); n != 0 {
				t.Errorf("provider got %d case files, want none", n)
			}
			if n := len(h.investigator.received()); n != 0 {
				t.Errorf("the investigator got %d calls, want none: a watch case needs no model", n)
			}
			var cov CoverageResponse
			if err := json.Unmarshal([]byte(h.get("/v1/coverage")), &cov); err != nil || len(cov.WatchEvidence) != 1 ||
				cov.WatchEvidence[0].HeldNotices != wantHeld {
				t.Errorf("coverage = %+v, %v; want the old notices still held", cov.WatchEvidence, err)
			}
		})
	}
}
