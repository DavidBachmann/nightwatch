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
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// failInvestigator makes the investigator fail every call, as when
// inference is disconnected.
func (h *harness) failInvestigator() {
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
}

// requireGap fails unless the check shows the gap that opened at start
// and still lasts.
func requireGap(t *testing.T, when string, e WatchEvidenceReport, missing, window int, start time.Time) {
	t.Helper()
	requireEvidence(t, when, e, cases.EvidenceGap, missing, window)
	if c := e.Checks[0]; c.MissingStart == nil || !c.MissingStart.Equal(start) || c.MissingEnd != nil {
		t.Errorf("%s: gap = %v to %v, want since %s", when, c.MissingStart, c.MissingEnd, start)
	}
}

// A fresh watch for one credential: its test page is accepted, it is
// enabled, one successful request without caller identity arrives and the
// traffic stops. Coverage shows the gap at once, as 1 of the last 1 with
// its start, and tells Jón to check the authentication logging. No notice
// goes out. Identity returns, and the watched credential's next request
// pages once, with the evidence service down and the investigator failing
// every call. Jón takes 2 setup actions (watch test, watch enable) and 1
// read-only check (coverage). Recovery takes no Nightwatch action: the fix
// is in the application's logging.
func TestOneRequestWithoutIdentityShowsAGapAtOnce(t *testing.T) {
	h, live := newLiveHarness(t)
	h.evidence.setDown(true)
	h.failInvestigator()
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()

	anon := markedCompletions("anon", 1, "", exportAt)
	h.evidenceRun(anon)
	h.clock.Advance(time.Hour)
	h.w.monitorWatches(ctx)
	h.w.deliverDue(ctx)
	body, e := h.coverageEvidence()
	answers := []string{body}
	requireGap(t, "after one request without identity", e, 1, 1, anon[0].Time)
	c := e.Checks[0]
	wantText := "1 of the last 1 successful requests to GET /v1/records lacks caller identity (100%). " +
		"The gap started at " + anon[0].Time.Format("2006-01-02 15:04") + " UTC. " +
		"This watch cannot tell whether the watched credential made that request. " +
		"Check the application's authentication logging now. The detector sends a notice at 10 of the last 20. " +
		"The gap closes when none of the last 20 lacks caller identity."
	if c.MissingPercent != 100 || c.Gaps != 0 || c.LastGapStart != nil || c.Text != wantText {
		t.Errorf("check after one request without identity = %+v", c)
	}
	if n := len(watchNoticeCalls(live.provider.recorded())); n != 0 {
		t.Errorf("provider got %d watch notices, want none before the degraded count", n)
	}
	if ns := ofKind(h.deliveries(), cases.KindNotice); len(ns) != 0 {
		t.Errorf("notices = %+v, want none", ns)
	}

	named := markedCompletions("named", 1, watchedCredential, exportAt.Add(2*time.Hour))
	h.evidenceRun(named)
	calls := live.provider.recorded()
	pages := pageCalls(calls)
	if len(pages) != 1 || !strings.HasPrefix(pages[0].subject, "NW-42 ") || !slices.Equal(pages[0].to, []string{firstPager}) {
		t.Fatalf("pages = %+v, want one page of NW-42 to the tested recipients", pages)
	}
	if ps := ofKind(h.deliveries(), cases.KindPage); len(ps) != 1 || ps[0].Status != cases.DeliveryAccepted {
		t.Errorf("page deliveries = %+v, want one accepted", ps)
	}
	if n := len(watchNoticeCalls(calls)); n != 0 {
		t.Errorf("provider got %d watch notices, want none", n)
	}
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireGap(t, "after the named request", e, 1, 2, anon[0].Time)
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("the investigator got %d calls, want none: a watch case needs no model", n)
	}
	texts := map[string]string{"the page": pages[0].text}
	for i, a := range answers {
		texts[fmt.Sprintf("coverage answer %d", i+1)] = a
	}
	requireNoMarkers(t, texts)
}

// otherRouteReads returns n successful reads of GET /v1/guests by cred.
func otherRouteReads(prefix string, n int, cred string, at time.Time) []observe.Observation {
	obs := markedCompletions(prefix, n, cred, at)
	for i := range obs {
		obs[i].Operation = "GET /v1/guests"
	}
	return obs
}

// Nine requests without caller identity and one by the watched credential,
// ten times, with a detector restart after the fifth round. The detector warns
// once, at the tenth request without identity, and coverage shows the
// missing share. Requests with identity to another operation never end the
// episode. 20 requests by the watched credential end it with one recovery
// notice, and coverage keeps the earlier gap and episode.
func TestIntermittentLossAcrossARestartWarnsOnce(t *testing.T) {
	h, live := newLiveHarness(t)
	h.evidence.setDown(true)
	h.failInvestigator()
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	h.lossRounds("loss", 5, watchedCredential, exportAt)
	h.restartDetector()
	h.lossRounds("more", 5, watchedCredential, exportAt.Add(time.Minute))

	calls := live.provider.recorded()
	notices := watchNoticeCalls(calls)
	if len(notices) != 1 || notices[0].text != degradedText(10, 11) {
		t.Fatalf("watch notices = %+v, want one at the tenth request without identity", notices)
	}
	accepted := 0
	for _, d := range ofKind(h.deliveries(), cases.KindNotice) {
		if d.Status == cases.DeliveryAccepted {
			accepted++
		}
	}
	if accepted != 1 {
		t.Errorf("accepted notices = %d, want 1", accepted)
	}
	if n := len(pageCalls(calls)); n != 1 {
		t.Errorf("provider got %d pages, want the page of the case", n)
	}
	firstAnon := exportAt
	degradedAt := exportAt.Add(time.Second)
	_, e := h.coverageEvidence()
	requireEvidence(t, "after 90 of 100 without identity", e, cases.EvidenceDegraded, 18, 20)
	if c := e.Checks[0]; c.MissingPercent != 90 || c.Gaps != 1 || c.LastGapStart == nil || !c.LastGapStart.Equal(degradedAt) ||
		c.LastGapEnd != nil || c.MissingStart == nil || !c.MissingStart.Equal(firstAnon) || c.MissingEnd != nil {
		t.Errorf("check after 100 requests = %+v", c)
	}

	h.evidenceRun(otherRouteReads("guests", 30, watchedCredential, exportAt.Add(2*time.Minute)))
	_, e = h.coverageEvidence()
	requireEvidence(t, "after 30 reads of another route", e, cases.EvidenceDegraded, 18, 20)
	if n := len(watchNoticeCalls(live.provider.recorded())); n != 1 {
		t.Fatalf("provider got %d watch notices after traffic on another route, want 1", n)
	}

	back := markedCompletions("back", 20, watchedCredential, exportAt.Add(3*time.Minute))
	for i := range back {
		h.evidenceRun(back[i : i+1])
	}
	notices = watchNoticeCalls(live.provider.recorded())
	if len(notices) != 2 || notices[1].subject != "Warning threshold cleared - W-1" {
		t.Fatalf("watch notices = %+v, want one recovery notice", notices)
	}
	_, e = h.coverageEvidence()
	requireEvidence(t, "after 20 with identity", e, cases.EvidenceOK, 0, 20)
	// The 17th leaves 2 without identity among the last 20, and the 19th
	// none.
	if c := e.Checks[0]; c.Gaps != 1 || c.LastGapStart == nil || !c.LastGapStart.Equal(degradedAt) || c.LastGapEnd == nil ||
		!c.LastGapEnd.Equal(back[16].Time) || c.MissingStart == nil || !c.MissingStart.Equal(firstAnon) ||
		c.MissingEnd == nil || !c.MissingEnd.Equal(back[18].Time) {
		t.Errorf("history after the recovery = %+v", c)
	}
	if n := len(pageCalls(live.provider.recorded())); n != 1 {
		t.Errorf("provider got %d pages, want the one page of the open case", n)
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("the investigator got %d calls, want none", n)
	}
}

// The owner's recovery sequence: 20 requests without caller identity,
// then 18 by the watched credential, and the traffic stops. The recovery
// notice and coverage agree: the warning threshold has cleared, but 2 of
// the last 20 still lack caller identity and stay unattributed. After a
// restart, 2 more requests close the gap. Coverage keeps the gap and its
// 20 requests without identity, and no second recovery notice goes out.
func TestRecoveryLeavesEarlierRequestsUnattributed(t *testing.T) {
	h, live := newLiveHarness(t)
	h.evidence.setDown(true)
	h.failInvestigator()
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	h.w.monitorWatches(ctx)

	anon := markedCompletions("anon", 20, "", exportAt)
	h.evidenceRun(anon)
	named := markedCompletions("named", 18, watchedCredential, exportAt.Add(time.Second))
	h.evidenceRun(named)
	h.clock.Advance(time.Hour)
	h.w.monitorWatches(ctx)
	h.w.deliverDue(ctx)

	notices := watchNoticeCalls(live.provider.recorded())
	if len(notices) != 2 || notices[1].text != recoveredText(named[17].Time, 2, 20) {
		t.Fatalf("watch notices = %+v, want the degraded and the recovery notice", notices)
	}
	_, e := h.coverageEvidence()
	requireGap(t, "after 18 with identity", e, 2, 20, anon[0].Time)
	c := e.Checks[0]
	wantText := "The warning threshold cleared at " + named[17].Time.Format("2006-01-02 15:04") + " UTC, but 2 of the last 20 " +
		"successful requests to GET /v1/records lack caller identity (10%). Those requests stay unattributed: this watch " +
		"cannot tell whether the watched credential made those requests. The gap started at " +
		anon[0].Time.Format("2006-01-02 15:04") + " UTC. The gap closes when none of the last 20 lacks caller identity."
	if c.Text != wantText || c.GapMissing != 20 || c.LastGapEnd == nil || !c.LastGapEnd.Equal(named[17].Time) {
		t.Errorf("check after 18 with identity = %+v", c)
	}

	h.restartDetector()
	more := markedCompletions("more", 2, watchedCredential, exportAt.Add(2*time.Second))
	h.evidenceRun(more)
	h.clock.Advance(time.Hour)
	h.w.monitorWatches(ctx)
	h.w.deliverDue(ctx)
	if n := len(watchNoticeCalls(live.provider.recorded())); n != 2 {
		t.Errorf("provider got %d watch notices after the gap closed, want still 2", n)
	}
	_, e = h.coverageEvidence()
	requireEvidence(t, "after 20 with identity", e, cases.EvidenceOK, 0, 20)
	c = e.Checks[0]
	if c.MissingStart == nil || !c.MissingStart.Equal(anon[0].Time) || c.MissingEnd == nil || !c.MissingEnd.Equal(more[1].Time) ||
		c.GapMissing != 20 || c.Gaps != 1 || !strings.Contains(c.Text, "The last gap, from "+anon[0].Time.Format("2006-01-02 15:04")+
		" UTC to "+more[1].Time.Format("2006-01-02 15:04")+" UTC, held 20 requests without caller identity. They stay unattributed.") {
		t.Errorf("check after the gap closed = %+v", c)
	}
}

// The enable receipt says what wakes the recipients and what only coverage
// shows, with the configured counts.
func TestEnableReceiptSaysWhatWakesTheRecipients(t *testing.T) {
	live := newLiveNotifier(t)
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		c.Notifier.URL = live.proxy.URL
		c.WatchHealth = config.WatchHealth{Window: 30, DegradedMissing: 12, RecoveredMissing: 3}
	})
	live.clock = h.clock
	live.start(live.config(h, nil))
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	answers := h.testAndEnable()
	var r WatchReceipt
	if err := json.Unmarshal([]byte(answers[1]), &r); err != nil {
		t.Fatal(err)
	}
	want := AlertingView{Wakes: []string{"A match pages the approved recipients once per case.",
		"A notice goes to them when 12 of the last 30 successful requests to GET /v1/records lack caller identity."},
		Check: "A gap from the first successful request without caller identity sends no message. Check nightwatch coverage for it."}
	if r.Alerting == nil || !slices.Equal(r.Alerting.Wakes, want.Wakes) || r.Alerting.Check != want.Check {
		t.Errorf("alerting = %+v, want %+v", r.Alerting, want)
	}
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "observe_only"}`, http.StatusOK)
	if strings.Contains(body, `"alerting"`) {
		t.Errorf("an observe-only receipt names alerting: %s", body)
	}
}
