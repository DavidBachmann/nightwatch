package watchman

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// storedNoticePayloads returns the stored payloads of the evidence notices
// under recipient version, in queue order.
func (h *harness) storedNoticePayloads(version string) []string {
	h.t.Helper()
	db, err := sql.Open("sqlite", h.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT payload FROM deliveries WHERE kind = 'notice' AND watch_id IS NOT NULL
		AND approved_version = ? ORDER BY id`, version)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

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
			// B's current warning names the watch, the operation and the
			// degraded state, and holds no count or time from A's requests,
			// in the message and in the stored payload.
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
				case tc.recovered:
				case len(notices) != 1 || notices[0].text != withheldDegradedText || !slices.Equal(notices[0].to, []string{secondPager}):
					t.Fatalf("%s: watch notices = %+v, want one current warning to B without counts", when, notices)
				default:
					payloads := h.storedNoticePayloads(r.Watch.RecipientVersion)
					if len(payloads) != 1 || payloads[0] != `{"watch_id":"W-1","condition":"caller_identity","state":"degraded",`+
						`"operation":"GET /v1/records","missing":0,"window":0,"since_approval":true}` {
						t.Fatalf("%s: payloads under B = %q", when, payloads)
					}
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

			// New traffic under B. The window still holds A's requests, so the
			// next notice counts only the requests since the approval.
			var next string
			wantPayload := cases.WatchNotice{WatchID: "W-1", Condition: cases.ConditionCallerIdentity, Operation: recordsOp,
				SinceApproval: true}
			if tc.recovered {
				anon := markedCompletions("b-anon", 10, "", at.Add(2*time.Minute))
				h.evidenceRun(anon)
				next = "Monitoring degraded · W-1\n\n10 of the 11 successful requests to GET /v1/records since your approval " +
					"lack caller identity. The feed is connected, but this watch cannot tell whether the watched credential made " +
					"those requests. Check the application's authentication logging."
				wantPayload.State, wantPayload.Missing, wantPayload.Window, wantPayload.At = cases.NoticeDegraded, 10, 11, anon[9].Time
			} else {
				// The watch recovers while 2 of A's requests without caller
				// identity are still in the window.
				named := markedCompletions("b-named", 16, watchedCredential, at.Add(2*time.Minute))
				h.evidenceRun(named)
				next = "Warning threshold cleared · W-1\n\nThe warning threshold has cleared: at " + named[15].Time.Format("2006-01-02 15:04") +
					" UTC, none of the 17 successful requests to GET /v1/records since your approval lacked caller identity. " +
					"This notice leaves out requests from before your approval. " +
					"The feed is connected. nightwatch coverage shows the gap until no recent request lacks caller identity."
				wantPayload.State, wantPayload.Window, wantPayload.At = cases.NoticeRecovered, 17, named[15].Time
				if _, e := h.coverageEvidence(); e.Checks[0].Missing != 2 || e.Checks[0].Window != 20 {
					t.Errorf("coverage after the recovery = %+v, want 2 of A's requests still in the window", e.Checks[0])
				}
			}
			wantJSON, err := json.Marshal(wantPayload)
			if err != nil {
				t.Fatal(err)
			}
			notices := watchNoticeCalls(live.provider.recorded())
			if len(notices) != len(current)+1 || notices[len(notices)-1].text != next ||
				!slices.Equal(notices[len(notices)-1].to, []string{secondPager}) {
				t.Fatalf("watch notices after traffic under B = %+v, want one more notice that counts only B's requests", notices)
			}
			if p := h.storedNoticePayloads(r.Watch.RecipientVersion); len(p) != len(current)+1 || p[len(p)-1] != string(wantJSON) {
				t.Errorf("payloads under B = %q, want the last one %s", p, wantJSON)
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
