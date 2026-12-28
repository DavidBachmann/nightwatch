package watchman

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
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
		"Check the application's authentication logging now. Watchman sends a notice at 10 of the last 20. " +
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
// ten times, with a Watchman restart after the fifth round. Watchman warns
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
	h.restartWatchman()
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
	if len(notices) != 2 || notices[1].subject != "Monitoring recovered · W-1" {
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
